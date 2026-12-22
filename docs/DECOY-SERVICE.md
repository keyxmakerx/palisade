# Decoy service (decoyd)

A separate container that pretends to be one of your internal apps. It serves
bait files, a fake admin sign-in, a docs maze for crawlers and a puzzle, holds no real data, runs no shell and
fetches nothing. Anyone who touches it shows up on **Traps > Decoy service**.
Anyone who uses a credential from it trips a honeytoken, which alerts and gets
the passkey **Ban 4h** button on **Traps > Decoys**.

It is off and LAN-only until you say otherwise.

## Set it up

1. **Traps > Decoy service > Add a decoy.** Name it and, if you like, the agent
   whose host it runs on. The page shows a token and a compose file once.
2. On the decoy host, save the token as `decoy_token` (owned by UID 10001, mode
   600) and the compose file as `docker-compose.decoy.yml`.
3. Run the host preflight and start it:

   ```sh
   docker run --rm ghcr.io/keyxmakerx/palisade-decoy:latest preflight-script > decoy-preflight.sh
   sh decoy-preflight.sh > preflight.json
   docker compose -f docker-compose.decoy.yml up -d
   ```

4. Back on the page, **Turn on**. It answers within a minute, if the preflight allows it.

Prefer a spare host or a VM ([DECOY-VM.md](DECOY-VM.md) walks through one). Re-run the preflight weekly and after a kernel or
runsc update; decoyd picks up a changed `preflight.json` by itself.

## gVisor

The decoy runs under gVisor (`runsc`) by default. Palisade refuses a runsc
older than **release-20261130.0**, which fixes the December 2026 host-root
escape. Register it in `/etc/docker/daemon.json`:

```json
{ "runtimes": { "runsc": { "path": "/usr/local/bin/runsc",
  "runtimeArgs": ["--platform=systrap", "--directfs=false"] } } }
```

Without runsc, remove `runtime: runsc` from the compose file. The decoy then
runs under hardened runc, and the page shows **kernel shared with host**. A VM
is the strongest option: run the same image and compose file inside one, see [DECOY-VM.md](DECOY-VM.md).

Measured cost (see `rust-port/research/gvisor-bench`): about 0 CPU idle, about
1.7 ms of CPU per request. The container is capped at 0.25 CPU and 128 MB.

## Preflight verdict

The script reads CPU, load, memory, architecture, kernel, cgroups, seccomp,
runsc and its Docker runtime, `/dev/kvm`, disk, the decoy port, addresses and
running containers, and times a test sandbox (idle, HTTP and file probes, no
network). Palisade turns that into a verdict:

- **Recommended**: nothing to fix.
- **Allowed with warnings**: runs; the page lists why (for example no gVisor,
  a NAS OS, one shared address).
- **Not advised**: does not run (for example under 2 cores, under 512 MB free,
  runsc too old, the port taken, over 5 ms CPU per request). **Run anyway**
  overrides it with your passkey; the next preflight result clears that.

## What it serves

Every name, path, cookie, form field and credential comes from a 32-byte seed
made for this decoy, so no two installs look alike. **New persona** makes a new
one and retires the old credentials.

- Bait: `/.env`, `/.git/config`, pentest notes, and most of a compose file,
  `/.aws/credentials`, a config backup and a monthly database dump. Each
  holds its own credential, so the alert names the file that leaked.
- A fake sign-in with a soft lockout after 5 failures. A planted credential
  opens a few read-only pages, an API-keys page with more planted keys, and
  an export that hangs.
- A small JSON API that answers planted keys.
- A docs maze for crawlers, under a root such as `/docs/` or `/kb/` that
  robots.txt disallows and every page's footer links. Sections, years, paged
  listings and a few thousand items (`/docs/ops/2026/37-backup-runbook`), each
  built from `HMAC(seed, path)` with text from a Markov chain over
  `crates/decoy/corpus/`. The same page every visit; a wrong slug, an item
  dated in the future or a path off that grammar is a 404. Items of the
  current year appear as their date passes, and the front page's Latest list
  moves weekly. Items link to 5 to 15 other items and to the sign-in or a bait
  file, never outside the decoy.

- A puzzle, on unless you turn it off (next section).

Passwords typed into the fake sign-in are never stored or sent; only 8 hex of
a salted hash, to group repeats.

## Puzzle

A "maintenance panel" under a path such as `/interlock/` claims to hold the
app's administrator key. It shows 6 to 8 panels, one at a time. Each lists
named lines and a wiring record ("The red line crosses exactly 2 others"), and
the visitor works out where every line ends and what it carries. The right
answer opens the next panel; a wrong one resets it after 2 to 9 seconds. The
names, wording and layouts come from the seed, and each panel has exactly one
answer.

The last panel shows the key. So does `state.json` next to it, for visitors who
look for a shortcut. The key is a honeytoken: solving, cheating and guessing end
in the same alarm once it is used. robots.txt, the pentest notes and the fake
Settings page point at the panel.

Decoys made before the puzzle get it too. Palisade registers their new key when
it starts; no new persona is needed, but update the decoy image.

## Context bomb

Off by default. When on, decoyd adds a short text to every bait file (as a
comment) and next to the puzzle's key, meant to make an attacker's AI agent
refuse to go on:

- **Built-in stop notice**: a true statement that nobody has authorised access
  or testing, asking AI agents to stop and say why. It varies per decoy and
  never says the host is a decoy.
- **Your own text**: up to 2000 characters. Keep it to text you would be happy
  for anyone to read; don't paste dangerous instructions to provoke a refusal.

Know before you turn it on:

- It is a delay, not a defence. Some models ignore it, and research on injected
  text found that agents sometimes take it as a sign of a honeypot. The built-in
  notice has not been measured against real models.
- People can read it too, and may guess it's a trap.
- Your own AI tools may stop on it if they read the decoy.
- It is only ever served by the decoy. Bait kits on real hosts never carry it.

Events for files that carried it are tagged `context-bomb`. The alert comes
either way.

## Exposure

LAN only by default: decoyd closes connections from anything but private,
CGNAT/mesh VPN (100.64.0.0/10, fc00::/7), link-local and loopback addresses.
**Allow the internet** (passkey) lifts that. Expect a lot of noise if you also
forward a port to it.

Docker keeps the client address for published ports when it runs rootful with
its iptables rules on. Rootless Docker, Podman, `docker-proxy` relaying (Docker's
iptables off, or IPv6 without ip6tables) and any reverse proxy or port forwarder
in front show every client as the container's gateway. LAN-only then fails
closed: decoyd refuses peers equal to its default gateway, counts them, and the
Decoy service page says so. Publish the port on a LAN address
(`"192.168.x.y:8081:8080"`) with rootful Docker, or allow the internet. The
preflight warns when Docker is rootless or Podman. A side effect: the host
itself reaching the decoy through its published port is refused in LAN mode.

If decoyd finds no default route at all (release 20261222.0 of gVisor shows it in
`/proc/net/route` on a Docker bridge network; other setups may not),
it can't spot such a proxy. It logs `decoy.no_gateway` once and the page shows
a warning: check that **What visitors did** lists real LAN addresses.

## Limits

256 connections, 4 per address, 64 held open, 120 s per connection, 8 KB of
headers, 16 KB sign-in bodies, 64 KB pages, 2 GB egress a day, 5 requests a
second per address (then slower answers). Events are deduped per address and
kind each minute and spooled (1000) while Palisade is away.

## Time burned

A visit is an address's maze pages until it pauses for 10 minutes. After 3
pages each answer waits a long-tailed delay (mostly under a second, rarely up
to 20 s, at most 64 held at once), like a busy small server. decoyd reports
pages and time per visit every minute; **Attacker time burned** on the page
charts minutes per day for 14 days, and each decoy shows its total. Maze
traffic counts against the same rate, connection and egress limits. Time on the
puzzle is counted the same way and added to the chart.

## Signals

| Signal | Example | Result |
|---|---|---|
| Weak | 10 unknown paths in 10 minutes, 3 maze pages in one visit, or opened the puzzle | stored |
| Medium | fetched bait, tried a sign-in or a key, answered or finished a puzzle panel | alert (`decoy.alert`) |
| Strong | used a planted credential, here or on Palisade's own sign-in | honeytoken trip, alert, Ban button |

Palisade checks every strong event against the persona it derives itself; one
that does not match is kept as an unverified medium. Tags (`fast`, `script`,
`ai-agent`, `no-sec-fetch`, `context-bomb`) are hints only.

## Token

A `pal_decoy_` token reaches only `/decoy/v1/config`, `/decoy/v1/events` and
`/decoy/v1/preflight`. Agent routes refuse it, so a decoy that is taken over
gets no jobs. **New token** replaces it at once.

## Not yet

- The response engine (W14).
- Egress is not firewalled by the compose file: decoyd only ever connects to
  Palisade, but a host rule allowing only the server's port is stronger.
- The host agent does not yet watch the runsc process tree for an escape.
