# Response engine

Traps > Response (`/admin/response`) decides what happens when a decoy trips. It is one pipeline for every trip, so manual bans, local blocks and fleet-wide blocks share the same guards, records and undo.

## Pipeline

1. **Trip.** A honeytoken used in Palisade's own auth path (including a credential a bait kit or decoy service planted), or a medium-strength event from a decoy service.
2. **Tier.**
   - Tier 1: a planted token or sign-in used, over a completed connection.
   - Tier 2: a planted link fetched, bait fetched from a decoy, a deep maze crawl or a wrong password on the fake sign-in. Link previews and mail scanners follow links, so a link is never tier 1.
   - Tier 3: port and banner hits, weak events. Never acted on.
3. **Policy.** Each tier maps to `alert`, `button` (the passkey Ban 4h), `local` (block on this server) or, for tier 1 only, `fleet`. Defaults: tier 1 `local`, tier 2 `alert`.
4. **Guards.** A protected source drops to the button, with the reason shown.
5. **Caps.** At most 10 new automatic blocks a minute, 200 in force and 20 an hour caused by one decoy. In live mode a cap trips the breaker: one hour at the button and a severity 5 `response.breaker` notification. Resuming early needs a passkey.
6. **Record.** Every decision is stored (migration 0021, newest 20,000 kept), with the trip it came from.
7. **Apply** (live only). The address goes into `inet palisade_ban` with a kernel timeout through the existing `palisade-firewall-ban` unit, so it lapses even if Palisade stops. `fleet` also adds a CrowdSec decision, which every bouncer pulling that LAPI applies.

## Protected (never blocked automatically)

Loopback, link-local, multicast and reserved space; private, CGNAT and ULA ranges unless you allow them; this server's own addresses, default gateway and DNS resolvers; `PUBLIC_URL`'s address; every agent's and decoy service's last address; `TRUSTED_PROXIES`; any address an admin had a session or signed in from in the last 24 hours; and your own entries (an address or range, with an optional expiry).

The Ban button can still ban some of these, after a passkey, except the admin's own address, loopback, trusted proxies and agents.

## Duration

One address at a time, never a range. 4 hours, then 24 hours, then 7 days for an address blocked again within 30 days. The ceiling can be set to 24 hours. Undone blocks do not count toward the next one. Permanent blocks are never automatic.

## Modes

- **Simulate** (default): records what it would block, blocks nothing.
- **Live**: needs 14 days of simulate (once) and a passkey. The policy can't be changed while live; switch to simulate first.
- **Off**: records nothing. The Decoys page Ban button still works.

Turning the engine down, undoing one block and **Undo the last hour** need only a normal admin sign-in, because lifting a block is the safe direction. Undo lifts a local block within a minute; CrowdSec decisions that Palisade added for that address are deleted. A block counts as undone only when every place it blocks was lifted; until then it stays listed as in force and undo can be tried again.

If anything the guards need can't be read (the policy, protected list, agents, decoys, admins' addresses, breaker or earlier blocks), nothing is blocked: the decision says what was missing and offers the Ban button.

Hosts set up before this release have a ban unit that systemd limits to 5 starts in 10 seconds, so undoing many blocks is slow there. Run `host-setup` again; the page says when it is needed.

## Fleet-wide

`fleet` needs `CROWDSEC_LAPI_URL`, `CROWDSEC_READ_ONLY=false` and the Advanced switch. Without them it falls back to `local` and says why. A host opts in by running a bouncer against that LAPI; CrowdSec's own allowlists apply as usual.

Not in this release: per-agent blocks pushed over the agent link (with an agent-side `AUTOBLOCK` setting) and a drift check of each host's set. Hosts without a CrowdSec bouncer are protected by the engine only on this server.

## Audit and notifications

Audit actions: `RESPONSE_BLOCK`, `RESPONSE_BREAKER`, `RESPONSE_MODE`, `RESPONSE_POLICY`, `RESPONSE_PROTECT`, `RESPONSE_UNPROTECT`, `RESPONSE_UNDO`, `RESPONSE_PANIC`, `RESPONSE_BAN`, `RESPONSE_BREAKER_RESET`. Notifications: `response.blocked` (severity 4) and `response.breaker` (severity 5), both in the Intrusion category.
