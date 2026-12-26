# Response engine

Traps > Response (`/admin/response`) decides what happens when a decoy trips. It is one pipeline for every trip, so manual bans, local blocks and fleet-wide blocks share the same guards, records and undo.

## Pipeline

1. **Trip.** A honeytoken used in Palisade's own auth path (including a credential a bait kit or decoy service planted), or a medium-strength event from a decoy service.
2. **Tier.**
   - Tier 1: a planted token or sign-in used, over a completed connection.
   - Tier 2: a planted link fetched, bait fetched from a decoy, a deep maze crawl or a wrong password on the fake sign-in. Link previews and mail scanners follow links, so a link is never tier 1.
   - Tier 3: port and banner hits, weak events. Never acted on.
3. **Policy.** Each tier maps to `alert`, `button` (the passkey Ban 4h), `local` (block on this server, and on the agent host whose decoy tripped if it opted in) or, for tier 1 only, `fleet`. Defaults: tier 1 `local`, tier 2 `alert`.
4. **Guards.** A protected source drops to the button, with the reason shown.
5. **Caps.** At most 10 new automatic blocks a minute, 200 in force and 20 an hour caused by one decoy. In live mode a cap trips the breaker: one hour at the button and a severity 5 `response.breaker` notification. Resuming early needs a passkey.
6. **Record.** Every decision is stored (migration 0021, newest 20,000 kept), with the trip it came from.
7. **Apply** (live only). The address goes into `inet palisade_ban` with a kernel timeout through the `palisade-firewall-ban` unit, so it lapses even if Palisade stops. Agent hosts that opted in get it on their next poll, at once when they are connected. `fleet` also adds a CrowdSec decision when Palisade may write there.
8. **Check.** Every 5 minutes each host's sets are read back and compared with the decisions in force ([drift check](#drift-check)).

## Protected (never blocked automatically)

Loopback, link-local, multicast and reserved space; private, CGNAT and ULA ranges unless you allow them; this server's own addresses, default gateway and DNS resolvers; `PUBLIC_URL`'s address; every agent's and decoy service's last address; `TRUSTED_PROXIES`; any address an admin had a session or signed in from in the last 24 hours; and your own entries (an address or range, with an optional expiry). An IPv6 /64 is protected when any address in it is.

Bans by hand (the CrowdSec page and every **Ban** button) follow the same list, before the passkey prompt and again after it. A range is refused when it overlaps anything protected, and the message names the rule. If the list can't be read, nothing can be banned. The one difference: addresses other admins signed in from are not protected from a ban by hand, so someone using a stolen admin account can be banned. In a container the default gateway is Docker's, so your router is protected by its private range: allowing private ranges also allows banning the router unless you add it to the list.

The Ban button can still ban some of these, after a passkey, except the admin's own address, loopback, trusted proxies and agents.

## Scope and duration

A block covers one IPv4 address or one IPv6 /64, because a single host normally holds a whole /64 and can change address inside it. Nothing wider is ever blocked automatically. Repeats count per /64 too. Two exceptions: Teredo addresses (`2001::/32`) are blocked one by one, since many users share a /64 there, and NAT64 (`64:ff9b::`) is never blocked. The Ban button still bans the one address it shows.

 4 hours, then 24 hours, then 7 days for an address blocked again within 30 days. The ceiling can be set to 24 hours. Undone blocks do not count toward the next one. Permanent blocks are never automatic.

## Modes

- **Simulate** (default): records what it would block, blocks nothing.
- **Live**: needs 14 days of simulate (once) and a passkey. The policy can't be changed while live; switch to simulate first.
- **Off**: records nothing. The Decoys page Ban button still works.

Turning the engine down, undoing one block and **Undo the last hour** need only a normal admin sign-in, because lifting a block is the safe direction. Undo lifts a local block within a minute; CrowdSec decisions that Palisade added for that address are deleted. A block counts as undone only when every place it blocks was lifted; until then it stays listed as in force and undo can be tried again.

If anything the guards need can't be read (the policy, protected list, agents, decoys, admins' addresses, breaker or earlier blocks), nothing is blocked: the decision says what was missing and offers the Ban button.

Hosts set up before this release have a ban unit that systemd limits to 5 starts in 10 seconds, so undoing many blocks is slow there. Run `host-setup` again; the page says when it is needed.

## Agent hosts

An agent host takes part only if its own settings say so. The server cannot turn this on, widen it or read around it.

| Setting on the agent | Effect |
| --- | --- |
| `AUTOBLOCK=off` | Default. No automatic blocks on this host |
| `AUTOBLOCK=local` | Only blocks from trips of decoys planted on this host |
| `AUTOBLOCK=fleet` | Those, and every fleet-wide (tier 1) block |
| `AUTOBLOCK_PROTECT` | Addresses and ranges this host never blocks, whatever the server says |

The host needs the firewall units (`host-setup`) and `/var/lib/palisade/firewall` and the system bus mounted into the agent, with `apparmor=unconfined` in its `security_opt`, as for the Firewall page. `AGENT_ALLOW` does not need `firewall`.

Before it blocks anything the agent checks it again: one IPv4 address or one IPv6 /64, at most 7 days, at most 200 blocks, never its own addresses, gateway, DNS resolvers or the Palisade server, never private, CGNAT or ULA addresses (even if the server allows them) and never `AUTOBLOCK_PROTECT`. If any of these can't be read, it adds nothing new and says why. In a container without host networking the agent sees the container's addresses, so put the host's own public addresses in `AUTOBLOCK_PROTECT`.

The server sends the whole list whenever it changes, with seconds left rather than times. An agent that was offline catches up, an undone block is lifted, and a block is shown as held only once the agent has read it back from the kernel. If the agent loses the server, its blocks lapse on their own.

**To get out of it on a host:** set `AUTOBLOCK=off` and restart the agent; it lifts what it had put there. For an immediate way out run `nft delete table inet palisade_ban`; with AUTOBLOCK still on, the next check puts the blocks back.

Don't set `AUTOBLOCK` on an agent that runs on the Palisade server's own host: both would manage the same sets and lift each other's blocks. The Hosts table shows an error for this server when it finds that.

## Fleet-wide

`fleet` reaches every agent host with `AUTOBLOCK=fleet`. It also goes to CrowdSec when `CROWDSEC_LAPI_URL`, `CROWDSEC_READ_ONLY=false` and the Advanced switch are all set; a host takes part there by running a bouncer against that LAPI, and CrowdSec's own allowlists apply as usual. With neither, it falls back to `local` and says why.

When a planted credential is used from an address that is already blocked only locally, and tier 1 is `fleet`, that block goes fleet-wide for the time it has left (if that is 5 minutes or more). The guards and caps apply as to a new block, but it stays one block with one undo and does not count as a repeat. "Undo the last hour" also undoes the whole block if it went fleet-wide in that hour, even when it is older or was an admin's own ban.

## Drift check

Every 5 minutes (and soon after a start) this server and each agent with AUTOBLOCK read their own `inet palisade_ban` back and compare it with the decisions in force:

- a recorded block that is gone, for example after a reboot, is set again with the time it has left;
- an entry with no decision behind it is lifted, so don't add your own to this table;
- the table's own drop rules are put back if something removed them.

What differed is logged and audited as `RESPONSE_DRIFT` (at most 4 entries an hour per agent), and the Hosts table on the page shows each host's last check. If the decisions or the sets can't be read, nothing is changed. Removing Palisade's firewall also removes this table; blocks still in force come back at the next check, so undo them to lift them for good.

Hosts set up before this version need `host-setup` again. Until then the older ban unit blocks a single address instead of a /64, can't be read back and can't be used by AUTOBLOCK; the page says so.

## Audit and notifications

Audit actions: `RESPONSE_BLOCK`, `RESPONSE_BREAKER`, `RESPONSE_MODE`, `RESPONSE_POLICY`, `RESPONSE_PROTECT`, `RESPONSE_UNPROTECT`, `RESPONSE_UNDO`, `RESPONSE_PANIC`, `RESPONSE_BAN`, `RESPONSE_BREAKER_RESET`, `RESPONSE_DRIFT`. Notifications: `response.blocked` (severity 4) and `response.breaker` (severity 5), both in the Intrusion category.
