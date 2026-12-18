# 0001: Honeytokens checked in Palisade's own auth path, with a passkey "Ban 4h"

Status: proposed (beta 1, W9). Date: 2026-12-18.

## Context

The operator signed off on decoys (p-decoy-scope C) and on the trip response "alert with one-tap Ban 4 h (passkey)" (p-trip-action A), with a configurable response engine to come later (W14). Honeytokens come first because they need no new container and no new attack surface: Palisade already has an auth path every credential goes through.

## Decision

1. **Four kinds**, minted per host on Admin > Decoys: an API token (`pal_…`), an agent token (`pal_agent_…`), a sign-in (user name and password) and a link (`/backup/…`, `/exports/…` and similar). Each looks exactly like the real thing and is unique per mint, so no two hosts share a fingerprint and the alert names the host that leaked.
2. **Checked only by Palisade.** The bearer-token check (API and agent), local and LDAP sign-in, and the unknown-page handler look the value up in an in-memory set of SHA-256 hashes. No outside canary service sees them (the TruffleHog lesson: a shared backend is itself a fingerprint).
3. **Indistinguishable answers.** A honeytoken gets the same status and body as any wrong credential or unknown page. Recording runs in a background worker fed by a bounded queue (`try_send`, dropped when full), so neither the answer nor its timing changes.
4. **Nothing secret is stored.** Only the lookup hash and a short hint (a token's first characters, the user name, the path). The planted values are shown once, on the response that made them. Sign-in decoys never keep the password; any attempt with the user name trips, unless a real account has since taken that name.
5. **Bounded.** One recorded use per token and address a minute, one alert per token and address in 10 minutes, at most 120 recorded uses a minute in all, 5000 rows kept, 50 live decoys per host.
6. **Alert** through the existing channels: an ERROR log line (`honeytoken.tripped`), an audit entry (`HONEYTOKEN_TRIPPED`, also on the Timeline), and a severity-5 `honeytoken.tripped` notification in the Intrusion category. With `PUBLIC_URL` set the notification links to the trip on the Decoys page.
7. **Ban 4h, one passkey.** Each recorded use has a "Ban 4h" button. It needs a fresh passkey (the existing `/integrity/confirm` step-up) and bans only that use's address, for exactly 4 hours:
   - through **CrowdSec's LAPI** (a manual decision, like `cscli decisions add`) when CrowdSec is configured and `CROWDSEC_READ_ONLY=false`, so every bouncer applies it;
   - otherwise through **Palisade's own nftables set** on this server: a new fixed unit, `palisade-firewall-ban`, adds the address to `inet palisade_ban` (sets `v4`/`v6` with kernel timeouts, dropped on input and forward). It is a separate table, so applying or rolling back a firewall plan never touches bans, and `palisade-firewall-remove` removes it too. The unit accepts only `ip|ip6 ADDRESS SECONDS` (60 s to 7 days).
   - Refused: the admin's own address, loopback, unspecified and multicast, any `TRUSTED_PROXIES` address (it would cut everyone off) and any address an agent last connected from.
8. **Not behind the Advanced switch.** Advanced gates free-form firewall and CrowdSec edits that can lock people out. This action is fixed (one address that just used a decoy, 4 hours, passkey, the guards above), and the operator asked for it to be one tap. `CROWDSEC_READ_ONLY` is still honoured: it only moves the ban to the nft set.

## Consequences

- The nft set is in memory: a reboot clears it (a 4-hour ban losing a few hours is acceptable). CrowdSec bans persist in the LAPI.
- The nft path protects only this server, which is where decoys are used (all checks run here). Behind a reverse proxy on another machine, the nft ban does nothing useful; use CrowdSec there.
- Hosts set up before this change need `host-setup` again for the ban unit and polkit rule; until then the nft ban fails with a clear message and the alert still works.
- Later (W14) the response engine can call the same ban function automatically for tier-1 trips, with its own simulate period, protected list and rate caps.

## Alternatives not taken

- A canary-token SaaS: fingerprintable and an outside dependency.
- Banning inside `inet palisade`: the plan loader replaces that whole table, so bans would vanish on every apply.
- Answering decoys with a fake success: more convincing, but it would need a fake API surface; that belongs to the isolated decoy container (W12), not the real server.
