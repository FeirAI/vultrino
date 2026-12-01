# Kill Switches & Halt (V6)

When an agent misbehaves you need to **stop it now**, not at the end of its run. Vultrino's halt is a layered kill switch with a deliberately-documented set of *achievable* semantics — it does not pretend to preempt work a harness gives it no way to preempt.

## Revoking a token is not a halt

Revoking a use token (CLI, admin UI or `POST /api/v1/tokens/{id}/revoke`) refuses every new call that presents it. It does **not** cancel a held action the token requested. Once that action is approved, before or after the revoke, it still runs: the stored one-shot approval is the authority to run it, not the token. This is deliberate. Tokens expire and are rotated all the time, routine rotation retires the old token through the same revoke call, and an approval has to outlive the token that asked for it.

A halt does stop that work. An approval records the halt state it was admitted under, and the claim to execute refuses an agent that was halted after the approval was admitted, even if the halt has been lifted since. So when the goal is to stop an agent, halt it.

## Halting an agent

```bash
# Admin API: requires a global (operator) admin key; a tenant-scoped admin
# key is refused, for halt and for lifting a halt. Convergent: a repeat under the same
# Idempotency-Key RE-ASSERTS the halt rather than replaying it.
curl -XPOST https://vultrino.example.com/api/v1/agents/bot-7/halt \
  -H "Authorization: Bearer vk_admin_..."
```

The response summarizes the three legs:

```json
{
  "agent_label": "bot-7",
  "revoked_tokens": ["vut_..."],
  "deny_policy_id": "halt:bot-7",
  "policy_active": true,
  "in_flight": [ { "session_id": "...", "credential": "...", "action": "...", "started_at": "..." } ],
  "callbacks_fired": 1,
  "kill_fence": { "live": true, "epoch": 1 }
}
```

`kill_fence.live` is `true` only when the stored kill policy was read back from the vault under its lock (`epoch` is then at least 1); govder confirms the kill leg only on that.

Lift a halt with `DELETE /api/v1/agents/{label}/halt` (the kill policy is removed; **already-revoked tokens stay revoked** — revocation is permanent, so mint fresh tokens to resume the agent).

## What halt actually does — the three legs

1. **Revoke the agent's use tokens.** Storage-authoritative and re-checked under the vault lock on **every** gated call, so it takes effect *immediately and across processes* (web + MCP).
2. **Install an authoritative per-agent kill policy** (`principal_pattern` = the halt target). The target is matched against the principal's **agent label *or* its key/token id**, so it covers both label-bound use-token agents (`/api/v1/agents/refund-bot/halt`) and an API-key agent that carries no label (halt it by its key id, `/api/v1/agents/vk_<id>/halt`). It is a **kill** policy: unlike an ordinary per-agent Deny, it is evaluated *before* every other policy, so an `allow` rule that happens to be ordered first can never let a halted agent slip through. It is persisted and propagates to other processes via the policy refresh. (The halt target must be a literal identifier — `*?[]` globs are rejected — so a halt can't accidentally deny a whole fleet. The kill policy is a normal stored policy: it is visible in, and removable via, the policy admin API, in addition to `DELETE …/halt`.)

> If the immediate in-process engine reload fails (rare), the halt still returns `200` with `"policy_active": false`: any of the agent's tokens have already been revoked (immediate, cross-process) and the kill policy is persisted, so it activates within the refresh window. The halt is effective within the kill-SLA regardless. (Token revocation matches the target against a token's agent label *or* its id, so a halt-by-id revokes that token too; an agent that authenticates only by API key has no token to revoke and relies on the kill policy.)
3. **Fire registered abort callbacks** for the agent's in-flight sessions.

## Achievable semantics (read this before relying on it)

- **Deny-the-next-gated-call** is the baseline guarantee, and it is solid: within the kill-SLA, the halted agent's next attempt to use *any* credential is denied — on every path (MCP and HTTP), on every process. On the process that serves the admin API the kill policy is live immediately; other processes pick it up within the policy-refresh window (a few seconds), while token revocation is immediate everywhere.
- **True preemption of in-flight work** is only possible where the *harness* exposes an abort/pause primitive. Vultrino can't reach into an agent runtime it doesn't control. Register a [`HaltCallback`](#abort-callbacks) for harnesses that do expose one; without it, an action already mid-flight runs to completion (its result is still subject to egress controls), and the halt takes hold on the *next* gated call.

## The session registry

Vultrino records in-flight gated executions so a halt can report — and a callback can act on — what an agent is doing right now:

```bash
curl https://vultrino.example.com/api/v1/sessions -H "Authorization: Bearer vk_admin_..."
```

> The registry is **in-memory and per-process** (the same model as the rate-limit counters): it resets on restart, and in a web+MCP deployment each process only sees the executions *it* is running. The cross-process kill legs (token revoke + kill policy) are not subject to this limitation.

## Abort callbacks

A harness integration registers a `HaltCallback` on the server; on halt it is fired with the agent's in-flight sessions, so an integration that can signal the agent runtime (cancel a task, close a session) can preempt rather than wait for the next gated call. With no callback registered, halt is purely deny-next-gated-call plus token revocation.
