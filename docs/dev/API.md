# HTTP API & Wire Reference

The wire reference for the **`vultrino web`** server (default `127.0.0.1:7879`).
Every route, auth requirement, request/response shape, object, enum, and error
code here is verified against `src/web/server.rs` (route registration),
`src/web/api.rs` (JSON handlers), `src/web/routes.rs` (HTML panel), and the type
definitions in `src/lib.rs` / `src/auth/` / `src/policy/` / `src/approval/`.

> This is the consolidated route table for the shipped binary, but it is not yet
> complete: `POST /mcp`, the `/api/v1/capabilities` routes, `GET /api/v1/tenant-mode`,
> `GET /api/v1/would-deny-reports`, `GET /api/v1/auth/agent`,
> `POST /api/v1/auth/agent/consume`, `POST /api/v1/approval-tokens` (and its revoke),
> `GET /api/v1/policies`, `GET /api/v1/tokens` and `PUT /api/v1/roles/{id}` are
> registered but not described here; `build_router` in `src/web/server.rs` is the
> authoritative list. It supersedes the
> older `docs/src/api/http.md` where they differ (that doc lists a header-based
> proxy and `GET /api/v1/credentials/{alias}` routes that the current server does
> not register). The admin surface also has a task-oriented guide at
> `docs/src/api/admin.md`.

## Base URL & transport

- Base: `http://127.0.0.1:7879` (override with `vultrino web --bind`).
- All JSON API routes are under `/api/v1/`.
- The server speaks plaintext HTTP; **terminate TLS at a reverse proxy** for
  network exposure (see [SECURITY.md](SECURITY.md)).

## Authentication

Three auth modes across the surface:

| Surface | Auth | Header |
|---------|------|--------|
| JSON API: execute, approval poll, agent channel feeds, list credentials | API key **or** use token | `Authorization: Bearer vk_…` or `Authorization: Bearer vut_…` |
| JSON API: admin (policies, tokens, roles, credentials write, halt, sessions, metrics, events, workload grants) | API key with `admin` permission only — **use tokens rejected** | `Authorization: Bearer vk_admin…` |
| Metered LLM proxy (`POST /llm…`) | API key **or** use token (the same bearer used for `/mcp`) | `Authorization: Bearer vk_…` / `vut_…` |
| Workload token exchange (`POST /api/v1/workload/exchange`) | a signed `vwa_` workload assertion — **not** an API key | `Authorization: Bearer vwa_…` |
| Runtime control lease (`GET /api/v1/runtime/control`) | the MCP **use token** minted by an exchange | `Authorization: Bearer vut_…` |
| HTML admin panel (`/login`, `/dashboard`, `/credentials`, …) | session cookie (login form) + CSRF token on writes | — |
| Health, OOB approval decision link | none (the OOB link is authorized by a capability token in the URL) | — |

A bearer prefixed `vut_` is recognized as a **use token**; anything else is
validated as an **API key**. The admin extractor (`AdminApiAuth`) runs **before**
the request body is parsed, so an unauthenticated admin call gets `401`/`403`, not
a `422` body error.

## Public / authenticated JSON routes

### `GET /api/v1/health` — no auth

Cheap, static liveness check — hardcoded, no dependency probe. This is what the
k8s **startup** probe's vault-decrypt boot gate depends on; it deliberately stays
dependency-free so a transient dependency blip can't restart a singleton pod.

```json
{ "status": "ok", "version": "0.1.0", "meter_lost_total": 0, "meter_gap_pending": 0 }
```

`meter_lost_total` counts event appends that failed since the process started and
`meter_gap_pending` counts failed appends whose `meter.lost` gap marker has not been
written yet (see [METERING.md](METERING.md)). Both are in-memory counters; `status`
stays `ok` while the process is alive, because a restart does not repair a full disk.

### `GET /api/v1/ready` — no auth

Dependency-aware **readiness** probe, distinct from `/api/v1/health` above: a
short (3s) per-check timeout, checking `storage.health_check()` (vault
readable), the outbox intent-staging backlog (`pending_event_count` — a HARD
read failure fails closed; a nonzero backlog is reported but is the documented
*degraded*, not down, signal and does not alone 503), and that the `AuthManager`
lock is acquirable. All checks are read-only — no vault WRITE probe (that would
contend with the fd-locked vault). `200` takes the pod in; `503` takes it out of
the Service's endpoints (without restarting it, unlike a failing liveness check).

```json
{ "status": "ready", "outbox_pending": 0, "meter_gap_pending": 0 }
```

```json
{ "status": "not_ready", "failing_components": ["storage: Storage file does not exist"] }
```

### `POST /api/v1/execute` — the credential broker (API key or use token)

Run an action with a credential; Vultrino injects the secret. The typed endpoint
shapes `http.request` params; for other actions use the MCP server.

Request body (`ExecuteApiRequest`):

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `credential` | string | yes | Credential alias. |
| `method` | string | yes | HTTP method (upper-cased server-side). |
| `url` | string | yes | Target URL (must be a public host — SSRF guard). |
| `action` | string | no | Canonical `plugin.action` or a govder action label. Omitted/blank → `http.request`. |
| `headers` | object | no | Extra request headers. |
| `body` | any | no | Request body (JSON). |
| `query` | object | no | Query params. |

Inbound workload identity (V10/R6): if the `[identity]` resolver is configured and
the request carries its header, the resolved subject refines the principal.

**Response `200` (`ExecuteApiResponse`):**

```json
{ "status": 200, "headers": { "content-type": "application/json" }, "body": "…upstream body…" }
```

`body` is a string (UTF-8 lossy of the upstream bytes, after egress scrub).

**Response `202` — approval required (the action did NOT run):**

```json
{
  "outcome": "pending_approval",
  "approval_id": "appr_…",
  "message": "This action requires human approval before it runs. … Poll GET /api/v1/approvals/{id} …",
  "summary": "http.request on deploy-hook",
  "expires_at": "2026-06-20T11:30:00Z"
}
```

**Errors:** `401 missing_api_key` / `invalid_api_key` / `invalid_token`;
`403 token_unusable` (revoked/expired/exhausted use token);
`400 execute_error` (policy denied, credential not found, SSRF block, plugin error;
the message carries the reason);
`403 llm_credential_channel_only` (the credential backs an LLM-proxy capability and is
usable only through `/llm`; refused after the scope and tenant checks and before policy,
approval, use-token consumption or any upstream call).

### `GET /api/v1/approvals/{id}` — poll/recover an approved action

Authenticate with the **same** bearer that opened the approval (a caller may only
poll its own approvals; ownership is checked before any execution). A completed
decision actively runs the action. Polling recovers the narrow decision-committed
crash window through the same durable **at-most-once** claim and returns the result.

**Response `200`** carries `approval_id`, `status` (`pending` | `escalated` |
`approved` | `denied` | `expired`; lowercase), `summary`, `executed`, and a per-status
`message`. An approved action whose run failed has `executed: true` and an `error`
(message "Approved, but the action failed to execute.") instead of `result`. When
approved + executed successfully:

```json
{
  "approval_id": "appr_…",
  "status": "approved",
  "executed": true,
  "message": "Approved and executed.",
  "result": { "status": 200, "body": "…" }
}
```

Dual-control (M-of-N) progress (`required_approvals`, `approvals_received`,
`approvals_remaining`) is included while the request is still open.

**Errors:** `401` (missing/invalid bearer); `403 not_authorized` (different
principal); `403 token_revoked`; `404 approval_not_found`.

### `GET /api/v1/approval-notifications` — agent-scoped pending feed

This is the narrow input for Telegram, Slack, and similar channel adapters.
Authentication must resolve to an explicit `(tenant, agent_label)` pair. The
channel API key or use token must carry both fields. Only that tenant-agent
pair's open, non-expired approvals are returned, newest first, with a limit of 100:

```json
{
  "approvals": [{
    "approval_id": "appr_…",
    "status": "pending",
    "summary": "Append LinkedIn draft",
    "created_at": "2026-08-20T10:00:00Z",
    "expires_at": "2026-08-27T10:00:00Z"
  }]
}
```

The projection deliberately omits request parameters, credential material, and
decision tokens. A channel adapter should link `approval_id` to the authenticated
product UI; the channel message itself does not authorize a decision.

### `GET /api/v1/approval-results` — agent-scoped terminal feed

Returns up to 100 newest denied/expired outcomes and approved actions with a
durable execution result for the authenticated `(tenant, agent_label)` pair.
Before returning, approved but unexecuted rows belonging to that exact pair are
recovered through the same durable at-most-once claim used by the decision route.
This allows a channel adapter to deliver the result after process restarts and
independently of the original request bearer.

### `GET /api/v1/credentials` — list (API key, `read`)

```json
{ "credentials": [ { "id": "9b1f…-uuid", "alias": "github-api", "credential_type": "api_key", "description": "…" } ] }
```

Filtered to credentials the caller's role scope allows. **Secrets are never
returned.** Requires the `read` permission.

**Known spelling wart on this route only.** `credential_type` here is rendered from the
Rust `Debug` name lowercased, not from the canonical serde tag used everywhere else. So a
multi-word type reads back run together: `googleserviceaccount` for
`google_service_account`, and likewise `basicauth`, `hmacapikey`, `apikey`, `ecdsakey`,
`sshpassword`, `privatekey`. Create, the `Display` impl and the `CredentialData` tag all
use the canonical spelling. Do not use this field as a round-trip input.

`id` is the server-side UUID, and it is the key **every id-addressed credential route
uses** — `DELETE /api/v1/credentials/{id}` resolves the id map and never the alias index,
so an alias sent there is a `404`. The alias is the *execution* index (what a capability
and a use token name). This list is the only place a client that did not create the
credential can learn the id, which is what makes an out-of-band rotation (delete + create,
since there is no credential UPDATE) possible at all.

## Admin JSON routes (API key with `admin` only)

All require `Authorization: Bearer vk_…` whose role holds `Permission::Admin`. Use
tokens are rejected with `403 not_admin`. The create, `PUT`-at-id and halt routes listed
under Idempotency honor an optional `Idempotency-Key` header (see below); other
mutating routes ignore it. Status codes: `401` (missing/invalid key),
`403` (valid key without `admin`, or a use token), `400` (invalid body),
`404` (no such resource), `409` (duplicate / in-flight idempotency / body
mismatch), `201`/`200` on success.

**Tenant partition of admin keys.** An admin key is either **global** (operator,
`tenant == None`) or **tenant-scoped** (`tenant == Some(t)`). A tenant-scoped key
is confined to its own tenant on the routes listed below, with the exceptions in the
last bullet:

- **Operator-only routes** — no tenant field on the resource, or a label-addressed
  action: policy CRUD and list (`GET /api/v1/policies`, a read-gated route that
  is still refused to a tenant-scoped key), capability writes and list
  (`/api/v1/capabilities[/{id}]`), the session list (`GET /api/v1/sessions`), role CRUD, the event outbox (`/events`, `/events/dead`,
  `/events/{seq}/replay`), and agent `halt`/`unhalt`. A tenant-scoped key gets
  `403 operator_key_required`; use the global operator key.
- **Tenant-scoped routes** — resource carries a tenant: use-token revoke,
  approval-token revoke, credential create/delete, and token/credential/approval-
  token mint. A tenant-scoped key self-serves its **own** tenant (or an
  untenanted/shared resource); a cross-tenant id returns `404` (no oracle) and a
  mint for a **different** tenant returns `403 cross_tenant_denied`. The tenant is
  re-checked under the storage lock.
- **Tenant-filtered list** - `GET /api/v1/tokens` returns a tenant-scoped key (admin or
  read-only) only the tokens tagged with exactly its own tenant, sorted by id; an
  untenanted token is not listed, and a tenant with no tokens gets `200 {"tokens":[]}`.
  This differs from the "own or untenanted" rule for writes above.
- The **global operator key is unrestricted** across tenants.
- **Not partitioned:** `GET /api/v1/credentials` is filtered by the key's role
  credential scopes, not by tenant. Treat a tenant-scoped key as operator-trusted on
  this read route.

### Policies

| Method | Path | Body / result |
|--------|------|---------------|
| `POST` | `/api/v1/policies` | Body `PolicyUpsertRequest`; `201` canonical policy (id generated). |
| `PUT` | `/api/v1/policies/{id}` | Same body; `200` create-or-replace at this id. |
| `DELETE` | `/api/v1/policies/{id}` | `200 {"deleted": id}` / `404 policy_not_found`. |

`PolicyUpsertRequest`:

```json
{
  "name": "gh-allow",
  "credential_pattern": "github-*",
  "principal_pattern": "refund-bot",      // optional (V4)
  "rules": [ { "condition": { "url_match": "https://api.github.com/*" }, "action": "allow" } ],
  "default_action": "deny",               // "allow" | "deny" | "prompt"
  "kill": false                           // optional (V6): authoritative unconditional Deny
}
```

A write hot-reloads the engine on the web process. An invalid `credential_pattern`
glob → `400 invalid_policy`; a misconfigured SpendCap or a `RateLimit` policy
whose default is not deny → `400`; a `deny` or `prompt` rule whose `url_match`
pattern (at any depth of its condition) draws a canonical-matching warning (`*`
right after or inside a host, `*` in the host, a meaning change, an unparseable
pattern) → `400 invalid_policy` naming the rule and the pattern (an `allow` rule
is refused only when the warned pattern sits under an odd number of `not`, where a
dead pattern would allow every URL; other allow rules are stored and warned). If a reload after the write meets a stored policy refused on load
(a `RateLimit` policy with a non-deny default), the write answers an error and
the live set is unchanged (see CONFIGURATION.md). A `kill: true`
policy short-circuits ahead of any allow rule. Each write emits a `policy.changed`
event.

### Use tokens

| Method | Path | Body / result |
|--------|------|---------------|
| `POST` | `/api/v1/tokens` | `201 { token, warning, metadata }` — **plaintext shown once**. |
| `POST` | `/api/v1/tokens/{id}/revoke` | `200 { revoked: true, metadata }` / `404 token_not_found`. Refuses new calls with the token. It does not cancel a held action the token requested: once approved, that action still runs. Halt the agent to stop it. |

`TokenCreateRequest`:

```json
{
  "name": "deploy-once",
  "credential_scope": "github-*",       // required (use "*" for any)
  "action_scope": "http.request",       // optional glob; omit for any action
  "max_uses": 1,                        // optional; omit for unlimited
  "require_approval": false,
  "expires_in_secs": 600,               // optional (1 .. ~10y)
  "agent_label": "refund-bot",          // optional (V4) — feeds principal_pattern
  "strictness": "direct",               // optional (V8): "direct" | "checkpoint"
  "owner_identity": "user@corp",        // optional (V10)
  "tenant": "team-a"                    // optional (V11)
}
```

`strictness` overrides `max_uses`/`require_approval`: `direct` = single-use +
require_approval + dual_control; `checkpoint` = require_approval (multi-use).

### `GET /api/v1/posture`: live posture report (operator key)

What this process enforces right now, for the deploy-time posture verifier in feir-os
(`deploy/vps/deploy.sh verify-posture`). Needs a global (untenanted) admin key; a tenant-scoped key gets 403.
Read-only. The body holds booleans, counts, identifiers, build provenance and secret fingerprints only, never a key, a rule or a
credential: `schema`, `plane`, `build` (`version`, `rustc`, `git_sha`, `git_dirty`), `approvals`
(`enabled`, `enforce_separation_of_duty`), `approver_identity` (`govder_configured`, `key_configured`,
`key_distinct_from_govder_key`, `shared_key_escape`), `engine` (`default_deny`, `tenants_in_observe_mode`,
`unlisted_tenant_mode`), `policies` (`total`, `rate_limit_default_not_deny`: ids of enforced policies that have a
`RateLimit` condition and a non-deny default), `vault.format_version` (the version this binary writes; a vault is
migrated when it is opened), `meter` (`append_failures_total`, `gap_pending`, `gap_markers_emitted`,
`last_failure_at`: failed outbox appends, see [METERING.md](METERING.md)), `rate_card` (`require_priced_model`,
`configured`, `sha256`: the fingerprint of the rate-card file as read at start, the same digest leria reports for the file; `file_sha256`: the file as last read successfully (it differs from `sha256` after the file changed, when coverage is the intersection of the two); `entries`;
`last_error`: set when a changed file could not be used and the previous card still serves; the path is never reported),
`identity` (`inbound_header_configured`, `signature_key_configured`), `egress`
(`upstream_proxy_configured`, `plugin_ambient_proxy_honoured`, `upstream_proxy_ca_configured`),
`averin` (`enabled`, `mode`, `d8_complete_evidence`, `seal_refusals`, `refusal_window_secs`,
`refusal_burst`, `refusal_records_per_hour`, `api_key_configured`, `d8_evidence_floor`,
`d8_evidence_floor_effective`), `outbox` (the retention fields listed under Event outbox replay),
and `secret_fingerprints`: an object from relationship name to a list of keyed
fingerprints of the shared secrets this process holds, for `vultrino-outbox-poll` and `vultrino-approval-push` (the
`[outbox] hmac_secret`, one value fingerprinted once per relationship), `workload-assertion` (one fingerprint per verifier secret the workload exchange accepts, the same
list it verifies with, so a rotation overlap reports both; present only while the exchange is configured),
`tenant-assertion` (the secret it signs
calls to govder with) and `approver-key` (the key that verifies the broker's signed approver decisions; absent when
that key is not usable). A fingerprint is the first 16 bytes of HMAC-SHA256 keyed by the secret over
`feir-secret-alignment/v1:<relationship>`: not the secret, but only as private as the secret is strong. An unset
secret omits its relationship. feir-os's verifier compares the pairs across planes so a misaligned secret fails a
deploy instead of surfacing later as refusals.

It cannot see other processes: whether a second vultrino shares the vault is checked by the verifier on the host.
`git_sha` is the commit the build script saw (`VULTRINO_BUILD_SHA` overrides it; an archive build reports `unknown`).

### Roles

| Method | Path | Body / result |
|--------|------|---------------|
| `POST` | `/api/v1/roles` | `{ name, permissions[], credential_scopes?, description? }` → `201` role / `409 role_exists`. |
| `DELETE` | `/api/v1/roles/{id}` | `200 {deleted}` / `404` / `403 predefined_role` / `409 role_in_use`. |

`permissions` are from: `read`, `write`, `update`, `delete`, `execute`, `admin`
(an unknown permission → `400`). The three predefined roles (`admin`,
`read-only`, `executor`) cannot be deleted.

### Credentials (write; secret material is write-only)

| Method | Path | Body / result |
|--------|------|---------------|
| `POST` | `/api/v1/credentials` | `{ alias, metadata?, data }` → `201` credential metadata / `409 credential_exists`. |
| `DELETE` | `/api/v1/credentials/{id}` | `200 {deleted}` / `404`. Propagates an OAuth2/STS downstream revoke first. |

`data` is the tagged `CredentialData` (see [Objects](#objects)). The create
response carries **metadata only** — the secret is never echoed.

### Agent halt / sessions (V6)

| Method | Path | Result |
|--------|------|--------|
| `POST` | `/api/v1/agents/{label}/halt` | `200 HaltOutcome` (revoked tokens, kill-policy id, in-flight sessions, callbacks fired) / `400 halt_failed`. |
| `DELETE` | `/api/v1/agents/{label}/halt` | `200 { agent_label, halt_lifted }`. |
| `GET` | `/api/v1/sessions` | `200 { sessions: [...], process_scope: true }` - in-flight executions in **this** process. Operator-only: a tenant-scoped key gets `403 operator_key_required`. |

`label` must be a literal identifier (`[A-Za-z0-9._-]`, ≤128) — globs are rejected.
The halt also revokes every use token matching the target's `agent_label` (or token
id) — the principal-scoped bulk-revocation leg a decision plane's W2 kill drives.

### Workload grant templates (exchange provisioning)

Author/remove the exchange templates the `vwa_` workload exchange mints tokens from.

| Method | Path | Body / result |
|--------|------|---------------|
| `PUT` | `/api/v1/workload-grants/{agent}` | Body `WorkloadGrantTemplate`; `200 {stored, agent_label}`. |
| `DELETE` | `/api/v1/workload-grants/{agent}?tenant=<t>` | `200 {removed, revoked_tokens}`. Idempotent. |

`WorkloadGrantTemplate` binds the identity an exchange assertion must present
(`tenant`, `agent_label`, `issuer`, `subject`, `audience`) to the scopes each minted
token carries: `mcp_credential_scope` / `mcp_action_scope` (+ optional `mcp_max_uses`,
`mcp_require_approval`) for the MCP token, and a `model_channels` map (each a
`{credential_scope, action_scope}`) for the per-channel model tokens. `ttl_secs`
must be in **30..3600** and the `{agent}` path segment must equal `agent_label`
(else `400 invalid_workload_grant`). **`DELETE` revokes every token previously
minted for `(tenant, agent_label)`** and removes the template; it is idempotent so a
decision plane can safely retry deprovision cleanup.

### `GET /api/v1/approvals` — list approvals (product aggregator, A3)

Admin-gated **and** tenant-scoped: the acting key must carry a `tenant` — a
global (untenanted) admin key gets `403 tenant_required` and must use the HTML
admin console instead. Returns the requests visible to the acting key's tenant
(own + untenanted/shared), pending first then most recent, matching the panel's
ordering. Optional `?status=` filter (`pending` | `escalated` | `approved` |
`denied` | `expired`; an unrecognized value matches nothing).

```json
{ "approvals": [ { "id": "appr_…", "status": "pending", … } ], "truncated": false, "returned": 3 }
```

Each item is an `ApprovalSummary` (see [Objects](#objects)). The list is capped
at `MAX_APPROVALS_LIST` (500) after sorting, so the cap keeps the most relevant
rows; `truncated: true` means more exist than were returned (narrow by
`?status=` or page as the API grows pagination).

### Metrics (V12)

`GET /api/v1/metrics` → point-in-time, per-process read-back:

```json
{
  "unauthorized_attempts": 3,
  "tenant_scope": "team-a",
  "approvals": { "total": 12, "by_status": {"pending": 2, "approved": 9, "denied": 1}, "dual_control_awaiting": 1 },
  "approval_latency_secs": { "count": 10, "avg": 45, "p50": 30, "p95": 120, "max": 300 },
  "outbox": { "delivered": 41, "failed": 2, "dead_lettered": 0, "last_delivered_sequence": 41 }
}
```

Approval counts are scoped to the acting admin key's tenant (a tenant admin sees
its own + untenanted; a global admin sees all). The durable history is the event
outbox, not this snapshot. `outbox.*` are per-process, in-memory delivery
counters (reset on restart), incremented by the background delivery loop — a
failed delivery attempt now also `warn!`-logs (subject/sequence/attempts/error)
and a dead-letter transition `error!`-logs, both previously silent.

### Event outbox replay (V9)

| Method | Path | Result |
|--------|------|--------|
| `GET` | `/api/v1/events?after=N&limit=M` | Events with `sequence > after`, in order, gap-free within the retained window (the cap can prune older events, see below). `limit` default 100, capped 1000. |
| `GET` | `/api/v1/events/dead` | The dead-letter queue (up to 1000). |
| `POST` | `/api/v1/events/{sequence}/replay` | Requeue a dead-lettered event; `200 {requeued}` / `404 not_dead_lettered`. |
| `POST` | `/api/v1/events/dead/replay` | Bulk-requeue EVERY currently dead-lettered event (up to the same 1000-event page); best-effort per event. `200 {requeued: [seq, …], failed: [seq, …], total: N}`. |

`/events` response (each event carries the same `delivery_body` envelope a push
delivery uses, plus its `Govder-Signature` when a signing secret is configured):

```json
{
  "events": [
    { "body": { "sequence": 42, "subject": "…", "event": "meter.observed", "payload": {…}, "created_at": "…" },
      "signature": "sha256=…" }
  ],
  "next_cursor": 42,
  "meter_gap_pending": 0,
  "oldest_sequence": 1,
  "last_sequence": 42
}
```

`oldest_sequence` (null when nothing is retained) is the lowest retained sequence and
`last_sequence` the highest ever assigned. The outbox keeps at most
`[outbox] max_retained_events` events and prunes the oldest beyond that, delivered or not, so
a poller whose cursor is below `oldest_sequence - 1`, or whose page is empty while
`last_sequence` is above its cursor, may have lost events. Like `meter_gap_pending` these are
unsigned hints, taken from the same cache read as the page; they are unsigned, and the signed hole
is authoritative. Vultrino cannot tell whether a poller read an event:
`cap_pruned_undelivered_total` counts events the push target had not acked (in poll-only mode,
every prune), not events no poller read. `GET
/api/v1/posture` (`outbox`) and `GET /api/v1/metrics` (`outbox`) report `max_retained_events`,
`retained_events`, `oldest_sequence`, `last_sequence`, `cap_pruned_total`,
`cap_pruned_undelivered_total`, `cap_blocked_total` (GC passes where an uncleared staged intent
stopped the cap) and `snapshot_loaded` (counters are per process). `snapshot_loaded` is `false`
when the outbox file could not be read; the other outbox fields are then not to be trusted.

`meter_gap_pending` is the number of failed event appends not yet announced by a
`meter.lost` marker. A poller must not treat an idle page as caught up while it is
non-zero. It is on the envelope, not inside a signed body.

`next_cursor` is what a consumer persists for the next poll. See
[METERING.md](METERING.md) for the `meter.observed` payloads.

## Idempotency (mutating admin routes)

Send an `Idempotency-Key` header. While the first call is in flight, a repeat gets
`409 idempotency_in_progress`; the same key with a **different** body gets `409
idempotency_key_reused`. Non-success responses release the reservation so the
client can retry. Records are retained 24h.

What a repeat with the **same key + same body** does depends on the route's class:

| Class | Routes | Repeat behavior |
|---|---|---|
| **At-most-once create** | `POST /policies`, `POST /capabilities`, `POST /tokens`, `POST /approval-tokens`, `POST /roles`, `POST /credentials` | **Replays** the original `2xx` without acting again (a retried token mint never issues a second credential; the id is server-generated or the name/alias is create-only). |
| **Convergent write** | `PUT /policies/{id}`, `PUT /capabilities/{id}`, `PUT /roles/{name}`, `POST /agents/{label}/halt` | **Re-applies the body** and returns the fresh result. The target is a caller-supplied deterministic id, so a second application only converges. |

Convergence on the `PUT`-at-id class is deliberate and load-bearing. A replayed
`2xx` claims "your declared state is enforced"; if anything changed the object in
between (another admin, a `DELETE`, a reload-failure rollback, an in-between
wider version) that claim is false, and the failure has a **fail-open** direction
— a superseded *wider* policy left enforced under a narrowed tier, or a lifted
kill policy never re-installed. A caller therefore cannot brick its own
enforcement state by deriving `Idempotency-Key`s from request content. The cost
is that each applied repeat emits its own `policy.changed`/`capability.changed`
outbox event; consumers that want to collapse repeats compare `content_hash`.
Mints keep at-most-once because their plaintext is shown exactly once.

> **At-least-once on crash.** Reserve → operate → record-completion are three
> separate atomic writes, not one transaction. A crash after the operation
> persists but before completion is recorded means a retry (after the ~60s stale
> window) re-runs the operation. It is exactly-once only absent a mid-op crash.
> A replayed token mint returns metadata + a note, **not** the plaintext (the
> vault never retains it).

### `POST /api/v1/approvals/{id}/decision` — approve or deny over JSON (admin `vk_`)

The JSON counterpart to the HTML console decision (A4), for the per-tenant product
aggregator. Authenticate with an admin `vk_` key. Body:
`{ "approve": true|false, "approver": "subject", "note": "…" }`. `approver` is
required and must remain non-blank after trimming; an absent or blank identity
returns `400 missing_approver_identity` before any sign-off is recorded.

The feir-os broker additionally sends `approver` (its immutable authenticated
ticket subject) and `approver_class`, plus an `X-Govder-Tenant-Assertion` signed
over the exact tenant, method, path, query, Host, and raw JSON body. When that
header is present Vultrino requires a valid, unexpired assertion (server-capped
at five minutes) before recording `verified:<subject>`; any mismatch fails `401`
and records nothing. The assertion is verified with
`VULTRINO_APPROVAL_ASSERTION_SECRET`; when that key is not configured, or equals
`GOVDER_TENANT_ASSERTION_SECRET`, a request carrying the header is refused
`403 verified_approvals_disabled` and records nothing (unless the dev/test
escape `VULTRINO_ALLOW_SHARED_APPROVAL_KEY=1` is set, see CONFIGURATION.md).
Without the header the identity remains
`agg:<acting-key-id>:<claimed-operator>`, and one key may contribute at most one
positive slot to a multi-person recipe. A bearer key alone therefore cannot
manufacture two approvers, while one verified broker can transport two distinct
authenticated subjects.

It is **tenant-partitioned**: the approval must be `visible_to_tenant` for the acting
key's tenant or the route returns `404` (never revealing a cross-tenant approval's
existence), and a **global (untenanted) admin key is rejected `403`** before any lookup —
it has no business deciding a specific tenant's approval. The decision goes through the
same atomic `decide_approval` verb the HTML handlers use (dual-control `M`-of-`N` still
applies). See `src/web/api.rs` `api_decide_approval`.

## Delegate approval decisions (plan 031)

A delegate agent decides an approval it was granted authority over via a `vap_`
approval token, minted from a govder `DelegationGrant` — a separate bearer
scheme from the admin `vk_` decision route above.

### `POST /api/v1/approvals/{id}/delegate-decision` — approve or deny via a `vap_` token

Authenticate with `Authorization: Bearer vap_…`. Body:

```json
{ "approve": true, "note": "optional free-text" }
```

The request is evaluated against govder's D3 human floors
(`evaluate_delegate_decision`) before the decision is recorded — vultrino never
decides delegate authority locally. On success the sign-off records
`approver_kind = delegate-agent` and the token's `delegation_grant_ref`; an
approval within the grant's veto window carries `veto_until` (a human may still
veto it before that deadline elapses).

**Response `200`:**

```json
{
  "id": "appr_…",
  "status": "approved",
  "executed": false,
  "required_approvals": 1,
  "approvals_received": 1,
  "delegation_grant_ref": "grant_…",
  "veto_until": "2026-07-08T00:05:00Z"
}
```

**Errors:** `401 missing_token` / `invalid_token`; `403 not_approval_token`
(bearer isn't `vap_`); `403 token_unusable` (revoked/expired token);
`404 approval_not_found`; `409 approval_not_decidable` (already decided);
`403 tenant_required` / `403 requester_required` (approval/token missing tenant
or the requester's `agent_label`, both fail-closed); `403
delegate_decision_denied` (govder's D3 floors rejected the verdict — e.g. an
irreversible action, which is human-only); `503 govder_not_configured` (govder
integration not set up — see [CONFIGURATION.md](CONFIGURATION.md)); `503
govder_unavailable` / `govder_invalid_response` (govder call failed or returned
an out-of-bounds veto window — fail-closed).

## Workload token exchange (connector M1)

A framework-native runtime (e.g. a LangChain agent) exchanges a signed workload
assertion for the short-lived use tokens it then presents to `/mcp` and `/llm`.
The endpoint is **gated off** unless `VULTRINO_WORKLOAD_EXCHANGE_ENABLED` is set,
and needs a ≥32-byte `VULTRINO_WORKLOAD_ASSERTION_SECRET` configured. The shipped
`vultrino web` command validates and snapshots that verifier before vault access
or listener bind; it refuses to start when the enabled exchange is misconfigured.

### `POST /api/v1/workload/exchange` — mint runtime tokens (`vwa_` assertion)

Authenticate with `Authorization: Bearer vwa_<payload>.<sig>` — an HMAC-SHA256
`vwa_` assertion whose payload carries `kind` (`oidc`|`spiffe`), `iss`, `sub`,
`aud`, `tenant`, `agent_label`, `jti`, and `exp`. On success mints an MCP token
plus one model token per `model_channels` entry (all with TTL ≤ 3600s); a partial
mint failure revokes every token already minted.

**Response `200`:**

```json
{
  "mcp_token": "vut_…",
  "model_tokens": { "default": "vut_…" },
  "expires_at_unix": 1750000000,
  "metadata": { "mcp": { … }, "models": [ { … } ] }
}
```

**Deny semantics:**

| Status | Code | When |
|--------|------|------|
| `404` | `feature_disabled` | `VULTRINO_WORKLOAD_EXCHANGE_ENABLED` is not set. |
| `503` | `exchange_unconfigured` | An embedded server was constructed with an enabled but invalid verifier snapshot. The production `vultrino web` command refuses this state at startup. |
| `401` | `invalid_workload_identity` | Missing Bearer, forged/tampered signature, expired/overlong `exp`, bad `kind`, or empty `jti`. |
| `403` | `grant_not_found` | No template authored for `(tenant, agent_label)`. |
| `403` | `identity_binding_mismatch` | `iss`/`sub`/`aud`/`tenant`/`agent_label` do not match the stored template. |
| `409` | `assertion_replay` | The `jti` was already exchanged (durable, cross-process, fd-locked). |
| `503` | `grant_store_unavailable` / `replay_store_unavailable` | Grant/replay store I/O failure. |
| `429` | `live_generation_cap` | At least `max_live_generations` (optional template field, default 4, minimum 1) live generations already exist for this `(tenant, agent_label)`. A generation is the set of tokens one exchange minted (the MCP token plus one per model channel); it counts while any of its tokens is unrevoked and unexpired. A live use token bound to the agent without a generation id (minted outside the exchange or before this version) counts as one generation. The number of model channels does not change how many re-exchanges fit. Expired tokens do not count, so the cap clears as they expire (within one TTL for exchange-minted tokens). |
| `500` | `invalid_stored_grant` | The stored template for `(tenant, agent_label)` could not be parsed. |
| `500` | `storage_error` | A minted token could not be stored (tokens already minted in this exchange are revoked, best-effort). |

### `GET /api/v1/runtime/control` — non-consuming liveness lease

Authenticate with the exchange's **MCP use token** (`Authorization: Bearer vut_…`).
A framework runtime polls this to learn whether its authority still holds; the poll
does **not** consume a use. `200 {"active": true, "agent_label", "tenant"}` while
live. A revoked/expired token or a halted principal returns `409 runtime_cancelled`
(so W2 revocation/expiry and W3 principal-kill both terminate the lease); a missing
token → `401 missing_runtime_token`, an unknown token → `401 invalid_runtime_token`.

## Metered LLM proxy (connector M1, decision 5)

A harness points its model `base_url` at Vultrino so the provider key never enters
the harness/model request; a trusted connector injects it only on the bound upstream
request, and token spend is metered (V13). Authenticate with the same `vut_`/`vk_`
bearer used for `/mcp`.

| Method | Path | Notes |
|--------|------|-------|
| `POST` | `/llm` | Provider URL is the bound capability's `provider_base` verbatim (no extra path). |
| `POST` | `/llm/{*path}` | The OpenAI-style route the client appends (e.g. `/v1/chat/completions`) is joined onto `provider_base`. |
| `POST` | `/llm/channels/{channel}` / `/llm/channels/{channel}/{*path}` | Explicit model-channel selection (cross-provider fallback). |

The bearer resolves to the principal's bound LLM-proxy capability; the request is
driven through the **same enforced path** as a named tool (default-deny policy,
single-use consumption, egress scrub, V13a/V13b metering). Enforcement runs **above**
the buffered-vs-streaming branch, so a `{"stream": true}` request cannot evade it:

- **LLM credentials are `/llm`-only:** a credential that backs an LLM-proxy capability
  is refused on every other dispatch path, so the model allowlist, priced-model gate,
  price-modifier allowlist and output-token ceiling above cannot be skipped by calling
  the same credential elsewhere. `POST /api/v1/execute` answers
  `403 llm_credential_channel_only`; the MCP `http_request` tool and a named tool return
  the same refusal as a tool error. The refusal comes before policy evaluation, approval,
  use-token consumption and any evidence or upstream call, and after the use-token scope
  and tenant checks. The credential is matched by identity (alias or vault id). An
  unreadable catalog or credential lookup refuses too, and an approval on an LLM
  credential is not resumed. To call a provider outside `/llm`, store a
  separate credential that no LLM-proxy capability references.
- **Provider gate:** the capability's protocol must be enabled via its
  `VULTRINO_PROVIDER_*_ENABLED` switch (default-deny) — else `403 provider_feature_disabled`.
- **Model allowlist:** when the capability restricts models, the body's `model` must
  be allowed (an allowlisted channel with no parseable `model` fails closed) — else
  `403 permission_error`.
- **Output-token clamp:** under a configured per-call ceiling, any of `max_tokens` /
  `max_completion_tokens` / `max_output_tokens` present in the body are clamped, and
  `n`/`best_of`/legacy prompt-array multiplicity is pinned so the ceiling can't be
  multiplied around. When the body names NONE of those fields, one is set to the
  ceiling — `max_output_tokens` for OpenAI Responses traffic (protocol
  `openai-responses`, or an upstream path ending in `/responses`), `max_tokens` for
  every other routed protocol (chat/completions, Azure OpenAI, Anthropic, NVIDIA).
  The Responses API does not read `max_tokens`, so injecting the wrong field would
  leave the per-call ceiling unenforced on a Responses request that omits its own
  limit.
- **Anthropic workspace (operator-owned, every path):** an org-level Anthropic key
  (one not scoped to a single workspace) needs an `anthropic-workspace-id` header.
  The workspace is stored on the credential as the `anthropic_workspace_id` metadata
  key (`wrkspc_` plus 8 to 64 ASCII letters or digits; any other value is refused when
  it is set). Before dispatch, Vultrino removes any `anthropic-workspace-id` the caller
  sent (any case) and writes the credential's value, or none if the credential has
  none. This holds on `/llm`, `POST /api/v1/execute`, the MCP `http_request` tool and
  approval replay alike, because it is applied where every path reaches the plugin. A
  caller therefore cannot pick a workspace with the same bearer on any of them.

- **OpenAI organization and project (operator-owned, every path):** a key that spans
  several organizations or projects is scoped by the `openai-organization` and
  `openai-project` headers. They are stored on the credential as the
  `openai_organization_id` (`org-` plus 8 to 64 ASCII letters or digits) and
  `openai_project_id` (`proj_` plus 8 to 64 ASCII letters or digits) metadata keys; any
  other value is refused when it is set. Before dispatch, Vultrino removes any
  `openai-organization` or `openai-project` the caller sent (any case, including on
  `/llm`, where they are no longer forwarded) and writes the credential's values, or
  none. This holds on `/llm` (buffered and streamed), `POST /api/v1/execute`, the MCP
  `http_request` tool and approval replay. A stored value that fails its check answers
  `/llm` with 500 and a message naming the metadata key, before any upstream call.

- **Reasoning effort (gateway-owned):** when the capability sets
  `llm.reasoning_effort` (one of `none`, `minimal`, `low`, `medium`, `high`),
  Vultrino WRITES it into the body, **overwriting a client-supplied value of any
  type** — top-level `reasoning_effort` for Chat Completions traffic, nested
  `reasoning.effort` (other `reasoning` keys preserved) for Responses traffic. The
  shape is chosen from the resolved upstream path first (`…/chat/completions` vs
  `…/responses`), falling back to the capability's `llm.protocol`. Reasoning tokens
  bill as OUTPUT tokens, so the effort is spend and belongs to the gateway, like the
  clamp above and the forced `include_usage` below; it is also a hard compatibility
  requirement on some models (OpenAI refuses function tools on Chat Completions for
  `gpt-5.6-luna` at any effort above `none`). The field is only accepted on
  `llm.protocol` `openai-chat` or `openai-responses`, and only with one of the five
  values: any other value or protocol is rejected at capability create/replace with
  `400`, never silently ignored. Unset, the body is untouched.
- **Streaming:** `{"stream": true}` is forwarded incrementally as
  `text/event-stream` when `[llm_proxy] streaming_enabled` is on (default); when off,
  the stream flags are stripped and the turn is served buffered. Bounded by stream
  idle/total timeouts and byte/line caps.

Errors are shaped like an OpenAI API error (`{"error": {"type", "message"}}`):
`401 invalid_request_error` (bad bearer), `403 permission_error` / `provider_feature_disabled`
(denied), `400 invalid_request_error` (non-JSON body or a credential-like query param),
`502 api_error` (upstream failure — detail is logged, never echoed, since the scrub
has not run on an error path).

## Objects & enums

### `CredentialData` (tagged by `type`, `src/lib.rs`)

The `data` field of a credential. Recognized types and their fields:

| `type` | Fields (secrets in **bold**) |
|--------|------------------------------|
| `api_key` | **`key`**, `header_name` (default `Authorization`), `header_prefix` (default `Bearer `) |
| `basic_auth` | `username`, **`password`** |
| `oauth2` | `client_id`, **`client_secret`**, **`refresh_token`?**, **`access_token`?**, `expires_at?`, `token_url`, `scopes[]` |
| `google_service_account` | `client_email`, **`private_key`** (PKCS#8 PEM), `private_key_id`, `token_uri` (default `https://oauth2.googleapis.com/token`), `scopes[]`, **`access_token`?**, `expires_at?` |
| `hmac_api_key` | `api_key`, **`api_secret`**, `header_name` (default `X-MBX-APIKEY`), `recv_window` (default 5000) |
| `ecdsa_key` | **`private_key`**, `api_address?`, `testnet` |
| `ssh_password` | `host`, `port` (22), `user`, **`password`** |
| `postgres` | `host`, `port` (5432), `database`, `user`, **`password`**, `sslmode` (default `prefer`) |
| `private_key` | **`key_pem`**, **`passphrase`?** |
| `certificate` | `cert_pem`, **`key_pem`** |
| `aws_sig_v4` | `access_key_id`, **`secret_access_key`**, **`session_token`?**, `region`, `service` (default `bedrock-runtime`) |
| `url_token` | **`token`** (substituted for a literal `{credential}` in the request URL; no auth header is injected) |
| `custom` | a map of named **secrets** |

### `Permission` (`src/auth/types.rs`)

`read`, `write`, `update`, `delete`, `execute`, `admin`. Predefined roles:
`admin` (all), `read-only` (`read`), `executor` (`read`+`execute`).

### `PolicyAction` / `PolicyDecision`

Config/wire action: `allow` | `deny` | `prompt`. Engine decision:
`Allow` | `Deny(reason)` | `Prompt`.

### `ApprovalStatus`

`Pending`, `Escalated`, `Approved`, `Denied`, `Expired`.

### `ApprovalSummary` (`GET /api/v1/approvals`, `src/web/api.rs`)

The reduced, machine-friendly projection of an approval for the JSON list API
(ISO-8601 timestamps; no internal params/token bookkeeping).

| Field | Type | Notes |
|-------|------|-------|
| `id` | string | `appr_<uuid>`. |
| `status` | string | lowercase `ApprovalStatus`. |
| `summary` | string | Human one-liner describing the gated action. |
| `action` | string | Business-verb label (V8) when present, else the canonical `plugin.action`. |
| `credential` | string | Credential alias the action would use. |
| `agent_label` | string? | Requesting principal's agent label, if any. |
| `requested_by` | string | e.g. `api key "deploy-agent"`. |
| `created_at` / `expires_at` | string | RFC-3339. |
| `required_approvals` / `approvals_received` | u32 | Dual-control (M-of-N) progress. |
| `is_open` | bool | Still pending/escalated and within TTL — a decision can still be recorded. |
| `tenant` | string? | `null` = untenanted (shared, visible to every admin). |
| `approver_kind` | string? | `human` or `delegate-agent` once a terminal decision is recorded. |
| `delegation_grant_ref` | string? | Govder `DelegationGrant` id when decided by a delegate agent. |
| `decided_by` | string? | Channel/identity that decided the approval. |
| `veto_until` | string? | RFC-3339 end of the delegate-decision veto window, when open. |
| `risk_tier` | string | Govder risk tier (`Low`\|`Medium`\|`High`\|`Extreme`) from the same mapping the delegate-decide D3 floor evaluates against. Always emitted. |
| `irreversible` | bool | Trusted irreversibility stamp (D3 floor input). Always emitted. |

### Approval notifier webhook

The configured `[approvals.webhook]` receives `approval.requested` and
`approval.escalated` JSON. Its nested `approval` object includes `id`, `status`,
`summary`, `agent_label`, `credential`, `action`, `criticality`, `requested_by`,
timestamps, and `tenant`. `agent_label` is the stable requesting-agent identity a
trusted channel router uses to attribute a specialist request without receiving that
specialist's use token. The `links` object contains `panel_url` and, only for the first
request notification, the one-time approve/deny URLs.

### Event types (`src/outbox.rs`)

`approval.requested`, `approval.approved`, `approval.denied`, `approval.escalated`,
`approval.expired`, `agent.halted`, `policy.changed`, `capability.changed`,
`policy.denied`, `policy.observed_denial`, `credential.rotated`,
`credential.revoked`, `meter.observed`, `meter.lost` (gap marker for failed appends; see
[METERING.md](METERING.md)), `evidence.receipt_gap` (an Observe-mode action ran but
its evidence receipt did not reach Averin; subject = the use token id; payload = token id, project,
request id, use sequence number, reason code, clipped detail, `at`, `outcome`; never params. Like every
event it is pruned after `[outbox] retention_secs` once delivered, and by the `max_retained_events` cap
whether or not delivered, so it survives the shorter of the two windows (about an hour at the default
cap on a busy host) and an undelivered gap beyond the cap is dropped; a consumer must store it: govder does).
The payload also carries `kind` (`receipt`, or `refusal` for a gateway refusal record that was not sealed,
with the refused agent as the subject and as `agent_id` (a refusal gap carries no `token_id` or use sequence number) and reasons `refusal_seal_failed` or `refusal_budget_overflow`) and
`outcome` (`action_ran_without_receipt` for a receipt gap, `refused_not_sealed` for a refusal gap: nothing ran).

Admin audit (observability item 4 / #17) — ids-only `{actor, target_id, verb}`
payload (see `admin_audit_payload`), emitted best-effort after a successful
admin mutation (never fails the mutation itself): `credential.created`,
`credential.deleted` (distinct from `credential.revoked` above, which fires
only for a propagated OAuth2 downstream revoke, not every delete),
`role.changed` (`verb`: created/replaced/deleted), `token.changed` (`verb`:
created/revoked, use-tokens), `key.changed` (`verb`: created/revoked, admin API
keys — emitted by the session-authenticated `/keys` web routes, since there is
no JSON `/api/v1/keys` admin surface).

## Error response format

JSON API errors are:

```json
{ "error": "Human-readable message", "code": "machine_code" }
```

(some admin handlers nest the same `{code, error}` shape inside the body). Common
codes by status: `400 invalid_*` / `execute_error`; `401 missing_api_key` /
`invalid_api_key` / `invalid_token`; `403 permission_denied` / `not_admin` /
`not_authorized` / `token_unusable` / `token_revoked`; `404 *_not_found`;
`409 *_exists` / `idempotency_in_progress` / `idempotency_key_reused`;
`500 storage_error` / `reload_error`.

## HTML admin panel routes (session auth)

Served alongside the JSON API for human operators: `/login`, `/dashboard` (`/`),
`/credentials[/new][/{id}/delete]`, `/roles[…]`, `/keys[…]`, `/tokens[…]`,
`/approvals[/{id}/approve|deny|decide]`, `/audit`, `/api/stats`, and `/static/*`.
Login is rate-limited and uses constant-time comparison; write forms require a
CSRF token. The `/approvals/{id}/decide` GET+POST pair backs the signed
out-of-band approval link (the GET renders a confirmation; the POST records the
decision, authorized by the capability token in the link).
