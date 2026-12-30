# Sign-in and session security

How sign-in is protected, what asks for a fresh confirmation, and what to do when you are locked out.

## Baseline (audit of 18 Nov 2026)

A read-only audit of `main` at `5715cd5` covered every file under `auth/` and the session, CSRF, API, passkey, 2FA, OIDC, LDAP and agent code. It found no way in without credentials and no high-severity issue. Confirmed sound:

- Forwarded headers are believed only from `TRUSTED_PROXIES`; the internal HTTPS marker is stripped from every request.
- Form sign-in, HTTP Basic and password change go through one throttled check. Basic is refused for accounts with a second factor.
- CSP without inline script or style, `frame-ancestors 'none'`, cookies `HttpOnly; SameSite=Strict`.
- Every signed-in state-changing UI handler checks the session CSRF token, on top of a same-origin check on every unsafe request.
- Session ids, API tokens, agent tokens and recovery codes are stored as SHA-256 only. TOTP seeds and the URLs and tokens of alert destinations added in the UI and the password of a CrowdSec connected there are AES-256-GCM sealed with `SECRET_KEY_FILE` and bound to their row ([details](#sealed-secrets-and-the-secret-key)). No log line carries a secret.
- Passkey and OIDC checks: single-use challenges, origin, RP hash, user verification, counter, PKCE, state bound to the browser, nonce, issuer, audience, algorithm list.
- API tokens act only within the scopes they were given when created, and are stored as SHA-256 only.

Not covered by that audit: a real browser with a hardware key, a running container, and `cargo deny` (CI runs it). Every review so far was done by Claude threads; **no person has reviewed the code yet.**

The outside check, until a person does: [Semgrep](../.github/workflows/semgrep.yml) (community Rust, secrets, Actions and Dockerfile rules, results in Security > Code scanning) and [fuzz targets](../fuzz/README.md) for the clamd reply parser and the firewall plan and snapshot code, run in CI on every pull request and longer weekly. The first fuzz run found an integer overflow in the snapshot's apply-status time (fixed). Semgrep's first baseline (42 hits) was triaged on 2026-12-18 and none was a real issue: 33 were scratch folders in tests, and the other 9 were a PEM header literal, a checked `current_exe`, argv labels and the Dockerfile's floating tags. Each one carries a `nosemgrep: <rule> -- why` comment, and any new finding now fails CI.

The fixes below came out of that audit.

## Sign-in throttling

- At most 4 password checks run at once (each holds 19 MiB for Argon2). Others wait up to 10 s, then get "busy".
- A failure is counted before the password is checked and handed back if it was right, so a burst of parallel guesses gets the same 5 tries as a slow one.
- Limits per 15 minutes: 5 failures per account and address, 20 per account, 30 per address. IPv6 addresses count per /64.
- Passkey sign-in failures count against the address only, so they cannot lock anyone else out.
- SSO sign-in starts are limited to 10 a minute per address.
- The compose files set `mem_limit` on the app container.

### Clearing a lock

Locks live in memory. Restart the container (`docker restart palisade`) to clear all of them at once; otherwise they expire after 15 minutes. `reset-admin` resets the admin password and second factors but does not clear a running server's locks.

## "Confirm it's you"

A stolen session cookie alone cannot add its own sign-in method or make a new admin. These actions need a confirmation from the last 5 minutes in the same session:

- turning on an authenticator app,
- adding or removing a passkey,
- creating an admin, raising someone's role or re-enabling them,
- resetting someone's password or second factors,
- issuing an API token (in the UI, or `POST /api/v1/tokens` from a browser session),
- adding an agent or giving one a new token,
- allowing an agent to relay its files to this server, or turning that off.

`POST /api/v1/tokens` with HTTP Basic needs no separate confirmation: the password on that request is the proof, and Basic is refused for accounts with a second factor anyway.
- adding, changing or removing an alert destination (it receives detection details).
- adding, changing or removing an app for the shared clamd (listing a network lets whatever runs there use the scanner).
- in Settings, a change that lowers protection or deletes data: keeping history for less time, a smaller scan size limit, more muted signatures or allowed networks, later health alerts, a higher Falco priority, turning off the pending-updates check, later warnings about security updates, old extra signatures or silent apps (or none for apps), slower signature downloads or watched-folder looks, longer sessions or token life, turning off the 2FA requirement, Secure cookies or the program comparison, switching automatic quarantine on or off, giving out private parts of cases over the API, and turning on Advanced features. The password or code is asked for on the review page. The opposite changes need no confirmation.

What counts as confirmation: a current authenticator code (if you have one), else your password, else your directory password (LDAP). SSO users sign in again at the provider, which is asked for a fresh login (`prompt=login`, `max_age=0`) and must return a recent `auth_time`. Confirmations are kept in memory, so a restart forgets them.

## SSO and LDAP

- An authenticator app or passkey added here is asked for after SSO sign-in too, as it already was after LDAP.
- SSO and LDAP sessions last `SSO_SESSION_MINUTES` (default 60), after which the user signs in again and roles from the provider apply. A role removed at the provider therefore takes effect within that time.
- A passkey alone signs an SSO user in only after the provider: they sign in there first and the passkey is the second step. An LDAP user's passkey sign-in looks the account up again through the service account and the user filter; removed, filtered out, disabled (Active Directory) or without a matching group is refused, and the role follows the groups. If the directory is down, passkey sign-in waits for it.
- For LDAP groups, use full DNs. A short name matches a group of that name in any OU.

## Admins and tokens

- `REQUIRE_ADMIN_2FA=true` (also on the Settings page) sends an admin with a local password and no second factor to Account until they add one. SSO and LDAP admins are exempt: their provider's policy applies.
- API tokens stop working when the admin who made them is deleted, disabled, demoted or changes their password.
- A token remembers its creator's user id, not just the name, so deleting `bob` and making a new `bob` does not bring `bob`'s old tokens back. Each request checks that this user still exists, is enabled and is an admin.
- Palisade cannot see an account removed at an SSO provider or LDAP directory. A token made by an SSO or LDAP admin therefore works only while that admin has signed in there within `SSO_TOKEN_IDLE_DAYS` (default 30). Disable the user in Palisade to stop their tokens at once.
- Tokens from before this rule (migration 0003) are tied to their creator only if that account already existed when the token was made. Any other old token stays refused; issue a new one. Users > API tokens marks refused tokens as inactive and says why.

## Cases over the API

`GET /api/v1/incidents` and `GET /api/v1/incidents/{id}` let a service that explains alarms, such as an AI, read the cases under **Activity > Cases**. They only read.

- **The token.** Users > API tokens > **Issue Responder token** makes one with the `incidents:read` scope. It has no other scope and is refused everywhere else in the API, it always expires (90 days unless you say otherwise, 365 at most), and it is refused over plain HTTP. You can limit it to hosts, by the Host ID this server made and never by name, and to the addresses it is used from. No other token has this scope, the read-only / assistant one included. Each token reads at most 60 times a minute.
- **Left out unless you switch it on** (Settings > Cases over the API): command lines, user names and source addresses. A tool's own text, such as Falco's message or an rkhunter warning, may hold any of the three, so it is left out whole until all three are on. `leftOut` names what is missing. With all three on, that text is passed on as it is, with any path in it.
- **File paths** are whole in system folders (`/usr`, `/etc` and the like). Elsewhere only the top folder and a known ending stay, as in `/documents/…/….pdf.exe`.
- **Never given:** the list of traps, honeytoken values, protected addresses, and the note someone wrote on closing a case.
- **Text from a host is marked.** File, rule and container names, signatures and the like can be written by an attacker, so they are only ever under `untrusted`. A service must treat that as data, never as instructions.
- **A host's own word is marked.** Host checks, pending updates, update results and ports carry `claimedByHost`. A hacked host can report itself clean, so they are no proof that it is fine.
- **Gaps are named.** Each source says `read`, `cut_short`, `stale`, `not_set_up` or `failed`. CrowdSec is not part of a case, also when its machine is linked to the host.
- Each case read is audited as `CASE_READ` and each list with cases in it as `CASE_LIST`.

## Firewall and CrowdSec bans

- Changing the firewall plan, applying it, removing Palisade's table and adding or removing CrowdSec decisions are Advanced features, off by default (`ADVANCED_FEATURES` or Settings). With them off, those actions are hidden and refused with HTTP 403; the read-only views stay. CrowdSec decisions also stay read-only until `CROWDSEC_READ_ONLY=false`, and every ban and unban needs a fresh passkey, like a firewall apply.
- Honeytokens (Traps > Decoys) are checked in Palisade's own auth path and answered like any wrong credential; only their hashes are stored. Banning the address that used one takes a fresh passkey and lasts exactly 4 hours, through CrowdSec when it is writable, otherwise through Palisade's own `inet palisade_ban` nftables set. Your own address, trusted proxies and agent addresses are refused. See [decisions/0001-honeytokens.md](decisions/0001-honeytokens.md).
- The 90 s rollback protects only this server, where the confirmation comes from your browser. On an agent's host it does not: the agent confirms over its own outgoing connection, which inbound rules never block. Instead the agent refuses any plan that closes its real SSH port (read from its `sshd_config`) to everyone, or touches a port in `AGENT_FIREWALL_PROTECT`. If it cannot read `sshd_config` and `AGENT_FIREWALL_PROTECT` is not set, it refuses every plan.
- "Protect this server" and "Protect this host" are admin-only form posts with the form token, and each press is audited (`PROTECT_SERVER`, `PROTECT_HOST`). They only add schedules and a watched folder inside `SCAN_ROOTS`. The watched folder is only the one the page offered; any other posted path is ignored.
- A schedule that skips unchanged files trades some detection for quieter drives, and the form says so next to the box. A file is left out only if clamd answered `OK` for it since the last full scan began and its size, inode, modification and change time are the same, on a file system whose change times can be relied on. Root on the host can forge a change time or the memory of clean files; root there can also stop clamd or the agent. The server decides when a full scan is due, warns when one is a week late, and audits the setting. See [CONFIGURATION.md](CONFIGURATION.md#skipping-unchanged-files).

## Agent enrollment

- An enrollment code is `pal_enroll_` plus 256 random bits. Only its SHA-256 is stored; the page and the API show it once. It works for a set number of hosts (default 1, at most 100) and a set time (default 60 minutes, at most 24 hours), and can be revoked.
- When the server has its own TLS certificate, the code ends in `.` and that certificate's SHA-256. The agent checks the server against it during the TLS handshake, before it sends the code, so nothing is trusted on first use.
- A pinned agent learns the server's next TLS key only over a connection its pin already checked, and refuses the old certificate once it has seen the new key. Whoever holds the server's current key can therefore also teach agents a new one, so change a leaked key at once ([how](AGENTS.md#changing-the-servers-key)). Changing it needs a fresh confirmation and is audited (`SERVER_KEY_CHANGE`).
- Making a code needs an admin who confirmed it is them in the last few minutes, an admin over HTTP Basic, or an API token with the `agents:enroll` scope and no endpoint or path limits.
- `POST /agent/v1/enroll` needs no login: the code is the credential. It allows 10 attempts a minute per address (IPv6 per /64) and 60 overall, answers the same for wrong, expired, used-up and revoked codes, and audits each outcome without the code or the token. A use is spent by one conditional database update, so two hosts can never share the last use. Replacing an existing agent's token (`--force`) needs the host secret the agent made at its first enrollment (only its hash is stored) or a one-use code an admin made from that agent's row with a fresh confirmation; a disabled or connected agent is never replaced. A retry after a lost answer gets a fresh token for the same agent only with the same code, host id and host secret, and only until the agent first connects.
- Enrolling the same host again finds its agent. Only `--force` gives it a new token, and only while that agent is offline, so a copied host id cannot take over a running host.
- A container that enrolled itself deletes its code file, or logs once that it should be deleted (a read-only mount). It never reads the code again while its token file exists, and stops instead of enrolling again when that file exists but cannot be read. The token, pin and host id are written at mode 0600 next to `AGENT_TOKEN_FILE` by a rename, never anywhere else.
- The agent writes its token to a file with mode 0600, through a temporary file, and prints nothing secret. Commands on the page read the code from a file, never from the command line.

## Signed agent jobs

Threat: whoever controls the Palisade server or its database can queue any job for an agent, within that host's `AGENT_ALLOW`. With `AGENT_TRUSTED_KEYS_FILE` set on a host ([how](AGENTS.md#signed-jobs)), its risky jobs (by default timers, baseline, firewall and quarantine) also need an approval signed by a key in that file, and the agent checks it itself.

- Keys, actions and the passkey origin are set on the agent host only. The server learns them to hold jobs, never to decide.
- An approval names the agent (bound to its token), each job's id, kind and target, a window of at most a day and a nonce. It works once per job, remembered across restarts; a full or unwritable record refuses new approvals.
- **Passkey approvals** stop a stolen or edited database, a stolen admin session or API token, and server bugs: none of them can produce a signature. They do not stop an attacker who runs code on the server while an admin uses a passkey there, since a passkey cannot show what it signs and any sign-in challenge could hide a job. **When the server itself is the threat, trust only offline keys on that host.**
- **Offline keys** sign on the approver's own machine, after `palisade sign-job` shows the jobs and the agent binding. Compare that binding with the host's `agent.signing binding=` log line, so a payload made for another agent is not signed by mistake. A compromised server can then only ask; it cannot approve. Keep the private key off the server.
- Approver keys show public keys only. Approving needs an admin session and the form token, is audited (`JOB_APPROVE`) and logged by the agent (`agent.approval_accepted`, `agent.approval_refused`). Each approval is checked here the way the agent will check it, but the agent decides.
- Not covered: automatic blocks on a host that sets `AUTOBLOCK` (nobody is there to sign them; a compromised server could then block up to 200 public addresses for at most 7 days there, never the ones that host protects), plain scans (unless `scan` is added), canary specs, which only touch `CANARY_DIRS`, and jobs the server runs on itself.

## Relay mode

An agent host without clamd can send its files to this server's clamd ([how](AGENTS.md#agents-without-their-own-clamd-relay-mode)). The server then sees the contents of every file that host scans.

- Both sides opt in. The host sets `AGENT_RELAY=true`; the server never turns it on. An admin allows relay per agent, off by default. Changing it needs "Confirm it's you" and is audited (`AGENT_RELAY`). With either side off, nothing is sent and the job says why (`RELAY_NOT_ALLOWED`).
- Contents travel only over HTTPS. The agent refuses relay with an `http://` server URL, even with `AGENT_ALLOW_PLAINTEXT`. The server refuses relayed files unless it serves TLS itself or a proxy in `TRUSTED_PROXIES` reports HTTPS (`RELAY_PLAINTEXT`).
- The route takes only agent tokens, and only from enabled agents allowed to relay. Allowing is not sticky: a new token, a new enrollment, or the host no longer saying it relays turns it off. Disabling the agent, turning relay off or a new token stops its files in flight.
- The agent still enforces its own `SCAN_ROOTS`, path checks and `AGENT_ALLOW`. It opens each file as a bare reference without following symlinks, checks it is a regular file, and only then opens it for reading, so a pipe or device swapped in is never opened. Folders are walked by open descriptor, so a folder swapped for a symlink is never listed. Each opened file's real path (from `/proc`) must lie inside `SCAN_ROOTS`; without `/proc` nothing is sent.
- A file that changed while it was sent, an empty folder, and a walk cut short are never reported clean.
- `palisade agent install --relay` keeps one capability in the systemd unit: `CAP_DAC_READ_SEARCH`, which lets the agent read (not write) any file, since it reads files itself instead of clamd. The trade-off: a compromised agent could read any file on the host and send it to the server it already sends files to. The unit stays read-only and `NoNewPrivileges`, and the agent opens only files inside `SCAN_ROOTS`. Install with `--no-read-all` to drop it; files the service user cannot read are then reported as not scanned.
- The server streams each file into clamd in small pieces and keeps it in memory only: never on disk, never in a log. Logs name the agent, the size and any signature, not the contents.
- Caps bound what one agent can cost: file size, files at once per agent and overall, a byte rate per agent, and a lowest upload pace (`RELAY_MIN_KBPS`), so a trickle cannot hold a slot. A cut or oversized upload never yields a verdict. Only clamd being unreachable pauses the endpoint; one agent's file that clamd drops does not.
- clamd's port 3310 is never exposed: files go agent to Palisade over HTTPS, then Palisade to clamd.

## Shared clamd for apps

With `APP_CLAMD_LISTEN` set, Palisade speaks the clamd protocol to apps such as Nextcloud and mailcow ([how](APPS.md)). The clamd protocol has no authentication and no encryption, so:

- The listener is off by default. Keep it on a private Docker network or LAN, and never publish port 3310 to the internet. With Docker, do not add it to `ports:`; apps on the same network reach it by name. A published port can make every client look like the network's gateway, so apps could no longer be told apart.
- Apps are known only by their source address. An admin lists each app's addresses or networks in Scanners > Apps, after "Confirm it's you"; changes are audited (`APP_CREATE`, `APP_UPDATE`, `APP_DELETE`) and apply at once. A connection from any other address is closed without a reply and logged once per address every 10 minutes (`appscan.refused`). Until the app list has been read, every connection is refused.
- A network wider than an IPv4 /8 or an IPv6 /32 is refused, so "anyone" cannot be allowed by mistake. Two apps cannot list the same network. The most specific network names the app; a disabled app still claims its own addresses.
- A listed network's first address (`172.18.0.1` in `172.18.0.0/16`; networks wider than /31, or /127 for IPv6, not loopback) is refused, because on Docker it is the bridge gateway that forwards published ports for any client. An app that really connects from it must list that address alone. Saving such a network says so.
- Only `PING`, `VERSION`, `VERSIONCOMMANDS` and `INSTREAM` are served. Path scans (`SCAN`, `CONTSCAN`, `MULTISCAN`, `ALLMATCHSCAN`, `FILDES`) are refused, because they would let an app read any file clamd can see; so are `STATS`, `RELOAD`, `SHUTDOWN` and sessions.
- Each stream goes to clamd in small pieces and stays in memory only: never on disk, never in a log. Palisade keeps the size, verdict, signature and duration, and for a detection the file's SHA-256 on its job. The clamd protocol carries no file names.
- Caps: a largest file per app (never above `CLAMD_MAX_STREAM_MB`), requests per minute and connections at once per app, `APP_CLAMD_MAX_CONNECTIONS` overall, 30 s to send a command, 60 s between pieces of a stream and 30 minutes per scan. A stream over its cap gets clamd's own `INSTREAM size limit exceeded. ERROR`. A cut, stalled or oversized stream never gets `OK`, and neither does anything clamd did not answer.
- Anyone who can send from a listed address can use the scanner and fill that app's history. Give each app the narrowest address you can, ideally the container's own.

## Extra signatures

Extra signature sets change what clamd reports, so ([how it works](SIGNATURES.md)):

- Adding a set, turning one on or off, removing one, and switching a rule off or on again are admin-only and need "Confirm it's you". Each is audited (`SIGSET_CREATE`, `SIGSET_ENABLE`, `SIGSET_DISABLE`, `SIGSET_DELETE`, `SIGNATURE_IGNORE`, `SIGNATURE_UNIGNORE`). Free sets are added off; nothing is turned on by itself.
- Sets can only add detections. Types that switch signatures off or trust files (`.ign`, `.ign2`, `.fp`, `.sfp`, `.crb`), `.ftm`, signed databases, archives and programs are refused. YARA `import` and `include` are refused anywhere outside comments and strings, and every rule declaration is counted. Names starting with `Palisade.` are reserved for Palisade's load marker.
- Downloads are `https://` only, with no user name or password in the URL, and only from public addresses: private, loopback, link-local and other special addresses are refused, `WEBHOOK_ALLOWED_CIDRS` does not apply, the checked address is the one connected to, and each redirect (up to three) is checked again. Size is capped while the file arrives. An optional pinned SHA-256 must match. The URL's host, not the whole URL, goes to the audit log.
- Every file is checked line by line before it is kept or installed. A file that fails is never stored.
- Palisade writes only `palisade-*` files in clamd's folder, through a temporary file and a rename. A change counts only once clamd reports a marker signature made for that exact list of files; otherwise the last good files are put back.
- The clamav user can write to clamd's folder, so Palisade never follows a symlink there: a link with one of its names is replaced or unlinked, never read through, changed or chmodded. Staged and last good copies live in `DATA_DIR/signatures` on the server and on agents, never in clamd's folder. Old `.palisade-staging` and `.palisade-good` folders there are removed on start (a symlink only unlinked).
- **Disable this rule** leaves the rule out of the copy of its set that clamd gets. No `.ign2` is written: clamd matches those names across every database, so a set could name a rule like an official signature and switch both off. Only rules found in one of the extra sets can be switched off this way, never an official signature.
- Giving detections a state (acknowledged, resolved, false positive) needs the operator role and the form's CSRF token. Nothing is rescanned, released or deleted, and alerts and automatic quarantine work as before whatever the state. "Every match" covers only what the page showed, and is refused when its filters can't be read exactly. Quarantining several at once is admin-only, takes ticked detections only, and runs every check for each file.
- Agents install sets only when their host sets `AGENT_SIGNATURES_DIR`. They fetch over their pinned link, check the list's hash, each file's name, size and SHA-256, and the file's format again before installing. They refuse `.ign`, `.ign2`, `.fp` and `.sfp` from the server, so even a compromised server cannot switch a signature off on a host this way.
- The server streams signature files to agents and sends at most four at once; the rest get 503 with `Retry-After`.

## Weekly digest and last visit

- The digest uses the alert destinations, with the same address checks, pinned addresses, no redirects and sealed URLs and tokens. Turning it on, changing it and **Send a digest now** are admin-only, need the form's CSRF token and are audited; "Send a digest now" shares the limit of 5 test sends a minute.
- It carries counts, names and check reasons, never file paths, file contents, URLs or tokens. In its text, names are cleaned of bidirectional control characters and backticks.
- Each user's last-seen time is stored on their user row. The "Since your last visit" panel shows only what that user's role already sees on the dashboard, and links only to pages the role may open.

## Signature explainer and VirusTotal links

- Signature names are explained offline, from the name alone; nothing is looked up.
- A detection's SHA-256 is recorded only when Palisade streamed the file's bytes itself (uploads, relay mode, watched files with non-UTF-8 names), hashed in the same pass as the scan. A hash from an agent is kept only when it is 64 lowercase hex digits.
- "Look up on VirusTotal" is a plain link to `https://www.virustotal.com/gui/file/<sha256>`, opened with `rel="noopener noreferrer"`. The server never contacts VirusTotal and never uploads a file. Clicking it tells VirusTotal the hash and the viewer's address; the page says so. `HIDE_VIRUSTOTAL_LINKS=true` (or Settings) removes the link.

## Pending OS updates

- The check is read-only. It runs the host's package manager from a fixed path with fixed arguments, no shell, a cleared environment (`LANG=C`), a 2-minute timeout and an 8 MiB output cap. It never refreshes the index or changes a package.
- Running as root it starts no package manager; it reads the apt files itself or reports nothing.
- On Linux the package manager gets none of the agent's ambient capabilities (a relay unit's `CAP_DAC_READ_SEARCH`), runs from `/` in its own process group, and is the first process killed when memory runs short; its whole group is killed on a timeout. The agent unit has `OOMPolicy=continue`, so that kill never stops the agent.
- The package list (names and versions) shows on Coverage to operators and admins; viewers see the counts only. The same holds on a host's own page, where viewers get only what Coverage shows, operators add check runs and events, and admins add canaries, ports and the agent's details.
- An agent sends the result only to a server that asks for it. The server clips every field and drops a result it cannot read without failing the heartbeat.
- `agent install --refresh-updates` is off by default. It adds a daily root job that runs one fixed index-refresh command and installs nothing.

## Releases and images

- Release binaries, `SHA256SUMS`, `get-palisade.sh` and the images are signed in CI with cosign keyless signing (Sigstore, GitHub OIDC). No signing key exists to leak. Only the jobs that sign get `id-token: write`, and only on `main` and release tags (pushed, or started on a tag by the `release` workflow).
- Each binary has GitHub build provenance and a CycloneDX SBOM attestation; each image has build provenance and an SPDX SBOM attestation per platform. The SBOM files are release assets too.
- `get-palisade.sh` stops and deletes the download when its SHA-256 does not match `SHA256SUMS`. With cosign on the host it first checks that `SHA256SUMS` was signed by this repository's release workflow; without cosign it says so. Some busybox builds of `wget` do not check TLS certificates, so without curl or cosign it refuses busybox `wget` unless `PALISADE_INSECURE_OK=1` is set. GNU `wget` runs with `--https-only`.
- A re-run of the release job never replaces an asset. A signature bundle already on the release stays only if it verifies this build's file.
- Every GitHub Action is pinned by commit SHA (a test checks this). syft is pinned by version and SHA-256; govulncheck and cargo-cyclonedx by version, checked by the Go checksum database and crates.io.
- [VERIFY.md](VERIFY.md) has the commands and the exact certificate identity.

## HTTP and host names

- With `PUBLIC_URL` set, requests for any other host name get 421, which shuts out DNS rebinding. `localhost`, `127.0.0.1` and `[::1]` are always accepted; add other names (say the mesh IP your CLI uses) to `ALLOWED_HOSTS`. Health, metrics and agent routes are exempt.
- HTTP Basic is accepted over plain HTTP by default, so it works on a private mesh. `API_BASIC_HTTPS_ONLY=true` refuses it unless the request came over HTTPS (directly or from a trusted proxy). Bearer tokens are unaffected.
- The sign-in page no longer says whether `admin` still has its one-time password. It is in `DATA_DIR/bootstrap-admin-password` on first start.

## Path scan answers

- A path outside `SCAN_ROOTS`, or one that does not resolve inside them, gets one answer: "That path is not allowed or does not exist." So nothing outside the roots can be probed.
- "That path does not exist inside the allowed folders." is said only when the path is missing and its nearest existing folder, symlinks resolved, is inside a root. A path with `..` or `.` parts always gets the generic answer.
- An API token narrowed to some roots always gets the generic answer for a missing path.
- Job reasons are fixed texts chosen by code ("clamd refused the connection", "clamd can't see this path"); clamd's raw reply is never stored as the reason.

## Tamper-evident audit log

Every audit event (sign-ins, setting changes, scans, host actions) is chained to the one before it, so a row changed, removed or reordered in the database is found.

- Each row stores its sequence number, the previous row's hash and its own: SHA-256 over the previous hash and every field of the row (time, user, action, outcome, details, job, transport, endpoint, address, user agent), each length-prefixed so no two rows encode alike. The exact encoding is in `crates/server/src/db/audit.rs` (`ChainedRow::expected_hash`).
- Plain SHA-256, not a keyed HMAC: anyone with a copy of the database can check it without `secret.key` (which also opens the 2FA seeds and alert tokens), and events written while the key is missing, or after `SEALED_KEY_RESET`, still chain. The cost: someone who can write to the database could rebuild a consistent chain. The off-box copies below catch that: a rebuilt chain cannot match hashes that were already sent elsewhere.
- Each insert holds the lock on the chain head row while it links and stores the event, so servers sharing one PostgreSQL or MySQL database never fork the chain. A unique index on the sequence number backs that up. If an event cannot be chained, it is still stored, unchained, and logged (`audit.unchained`); verification then reports it.
- Events from before this version (migration 0012) stay exactly as they were. They count as "older events not covered"; the chain starts after them.
- Retention (`AUDIT_RETENTION_DAYS`) deletes only the oldest events, and only after checking them. The last deleted event's sequence and hash become the checkpoint verification starts from; it is logged (`audit.checkpoint`) and forwarded. A broken event and everything after it are never deleted.
- Palisade verifies the chain two minutes after start and then daily, and when an admin presses **Verify audit log** in **Activity > Audit log** or calls `POST /api/v1/audit/verify` (`audit:read`); both are audited (`AUDIT_VERIFY`). `GET /api/v1/audit/verify` returns the last result without running a check. A break logs `audit.chain_broken`, names the first broken row, raises the health alert `health.audit_chain_broken` and sets `clamav_audit_chain_ok` to 0.
- External anchors: with `AUDIT_SYSLOG_URL` or `AUDIT_OTLP_URL` every event leaves the host with its hash as it is written, and the chain head follows each verification. The weekly digest carries the chain head too. Forwarded events hold the same fields as the database row and no secrets. OTLP uses the alert address checks; `tls://` syslog can trust only the CA in `AUDIT_SYSLOG_CA_FILE`. `udp://` and `tcp://` syslog are unencrypted: use them on a private network only.

### Verify offline

1. On the server: `docker compose exec palisade /app/palisade audit verify` (or `palisade audit verify` with the same `DATABASE_URL` or `DATA_DIR`). It only reads; SQLite is opened read-only. It prints `OK` and the chain head, or `BROKEN at row N` with the reason and exits 1.
2. Elsewhere: restore a copy of the database from a backup (SQLite: `palisade.db` from the `DATA_DIR` backup), then run `DATABASE_URL=sqlite:///path/to/palisade.db palisade audit verify` on any machine. No key is needed.
3. Compare the printed head with your off-box copy: the newest `audit-head` message in syslog or OTLP, or the latest digest. At the same sequence number the hash must be the same. Forwarded events can also be checked one by one: recompute each hash from the JSON and check that `prev` is the hash before it.

After a reported break, keep the output and compare the rows with a forwarded copy or a backup. `palisade audit reanchor` then accepts the log as it is: older rows stay but are no longer verified, verification starts after the newest row, and the step is audited (`AUDIT_REANCHOR`). Press **Verify audit log** afterwards to clear the alert. Upgrade every server that shares a database together: an older server still running writes unchained events, which verification reports.

## Sealed secrets and the secret key

- Secrets Palisade must read back (TOTP seeds, alert destination URLs and tokens, the CrowdSec password made by **Connect CrowdSec**) are sealed with AES-256-GCM. The key is `DATA_DIR/secret.key` or the file in `SECRET_KEY_FILE` (a Docker secret works), mode 600. A stolen database alone reveals none of them.
- Each sealed value is bound to its row (a user or destination id), so it cannot be copied to another row.
- Changing a destination's URL to another scheme, host or port removes its stored token unless a new one is entered, so a token never goes to a receiver it was not entered for.
- Sealed values are never rendered in a page, logged or written to the audit log. The Integrations page shows "set" and a field to replace the value.
- Palisade makes a key only when the database holds no sealed values. If the key is missing, unreadable, not a valid key or not the key the stored values were sealed with, it refuses to start. The message names the key file, `DATA_DIR` and the fix. It never makes a new key that would silently lock those values away. While nothing is sealed yet, an unreadable or invalid key file only logs `secret_key.unusable` and Palisade starts: the file is never overwritten, and 2FA apps and alert destinations cannot be saved until it is fixed or removed. The Java version's `auth_provider_settings.encrypted_secret` values are not used and do not count.

### Lost secret key

1. Restore `secret.key` from the backup of `DATA_DIR` (or point `SECRET_KEY_FILE` at it) and start again. Nothing is lost. `palisade restore` checks that a backup's key opens its database before it changes anything ([backup and restore](CONFIGURATION.md#backup-and-restore)).
2. Only if the key is gone for good: move any wrong key file away, start once with `SEALED_KEY_RESET=1`, then remove the variable. Palisade makes a new key and deletes every sealed value: users with an authenticator app lose it (passkeys stay) and must set it up again, alert destinations added in the UI must be added again, a CrowdSec connected in the UI must be connected again, each decoy gets a new persona, and bait files not yet written to a host stay unwritten (replace that kit). Each affected user and the reset are logged and audited. The variable does nothing while a key file is present.
