# Agents

An agent is the same `palisade` binary run with `agent` on another host, next to that host's own clamd. It connects out to the server over HTTPS, so the agent host needs no open port. It scans only its own `SCAN_ROOTS` and does only what its host allows in `AGENT_ALLOW`. Every setting is in [Configuration](CONFIGURATION.md#agents).

## Ways to set one up

| Host | How |
|---|---|
| Any host with Docker | Make an enrollment code in **Hosts > Agents** and use the compose file the page gives. It brings its own clamd. |
| A host without Docker (systemd, OpenRC, or none) | `sudo palisade agent install --server https://SERVER:8080 --code-file enroll-code --roots /data` |
| Anything else | `palisade agent enroll` to get a token, then run `palisade agent` under any supervisor |

### Supported systems

| | |
|---|---|
| CPU | 64-bit x86 (`x86_64`, `amd64`), 64-bit ARM (`aarch64`, `arm64`: Raspberry Pi 3, 4 and 5 with a 64-bit OS, Ampere, Graviton), and 32-bit ARMv7 (`armv7l`) as a binary only |
| Docker image | `ghcr.io/keyxmakerx/palisade:latest` holds `amd64` and `arm64`; Docker picks the right one |
| Binary | One static file per CPU on each [release](https://github.com/keyxmakerx/palisade/releases): no libc, OpenSSL or other library needed, so the same file runs on Debian, Ubuntu, Fedora, RHEL, Alpine, Arch and others |
| Service manager | systemd, OpenRC, or none (runit, s6, supervisord, a container) |

32-bit ARM: the `armv7l` binary is built and started in CI, but the test suite runs on 64-bit only, so prefer a 64-bit OS where the board allows it. There is no 32-bit image (the official clamav image has none either). ARMv6 (`armv6l`: Raspberry Pi Zero and 1) is not supported. A Raspberry Pi with a 32-bit OS but a 64-bit kernel shows `aarch64` in `uname -m` and runs the `aarch64` binary. A clamd with the full signature set needs about 1.5 GB of memory, so on small boards point `--clamd` at a clamd on another host.

You can still add an agent by hand in **Hosts > Agents** and copy its token. Enrollment codes save that step and the hand-copied fingerprint.

Turn on HTTPS on the server first: `TLS_SELF_SIGNED=true` is enough. Over plain HTTP the code and the token would travel unencrypted, so agents refuse it unless `AGENT_ALLOW_PLAINTEXT=true` is set on the agent host (only for a private VPN or mesh).

## Enrollment codes

A code looks like `pal_enroll_<secret>.<fingerprint>`:

- `<secret>` is 256 random bits, base64url. Only its SHA-256 is stored.
- `<fingerprint>` is the SHA-256 of the server's own certificate, 64 hex digits, the same value as `AGENT_SERVER_FINGERPRINT` (colons optional, any case). It is left out when the server has no TLS of its own, for example behind a reverse proxy with a public certificate. Then the agent checks the certificate against public CAs, or `AGENT_CA_FILE`.

The agent checks the server's certificate against the fingerprint during the TLS handshake, before it sends anything. A wrong address or a proxy with another certificate stops there, and the code stays unused.

Make a code in one of three ways:

- **Hosts > Agents > Enrollment codes.** Confirm it's you first (password, authenticator code or SSO sign-in). Pick how many hosts may use it (default 1, at most 100), how long it lasts (default 60 minutes, at most 24 hours), and optionally the agent name and `AGENT_ALLOW`. The page shows the code once, with the commands below.
- **The API.** `POST /api/v1/agent-enrollments` with `{"uses": 1, "ttl_minutes": 60, "name": "nas"}` answers `{"id", "code", "expires_at", "server_url"}`. It needs a token with the `agents:enroll` scope. `GET` lists codes by prefix, `DELETE /api/v1/agent-enrollments/{id}` revokes one.
- **clamctl.** `clamctl agents enroll-code --out enroll-code` writes the code to a new file at mode 0600 and never prints it.

Codes are listed by their first characters with who made them, uses left and expiry. Revoking a code stops it at once; agents already enrolled keep working.

### Getting the code onto the host

Never type the code into a command line: it would stay in your shell history. Save it in a file:

```sh
(umask 077; cat > enroll-code)   # paste the code, press Enter, then Ctrl-D
```

Every command here reads the code from a file (`--code-file enroll-code`) or from stdin (`--code-file -`).

### The address agents use

The page fills in the server address from `AGENT_PUBLIC_URL`, else `PUBLIC_URL`, else the address the browser used. Set `AGENT_PUBLIC_URL` when agents reach the server another way than users do, for example over a VPN address.

### A port for agents only

By default agents use the same port as the pages, so every agent network can reach the sign-in page. `AGENT_LISTEN` opens a second port that answers only `/agent/` and `/install/`: no pages, no API, no sign-in. It uses the same certificate and key, so enrolled agents keep their pin.

1. On the server set `AGENT_LISTEN: 0.0.0.0:8444`, publish it (`- "8444:8444"` under `ports:`) and start it again. New install scripts and codes use the new port.
2. Move the agents: on each host change `AGENT_SERVER_URL` to `https://SERVER:8444` (in `/opt/palisade-agent/docker-compose.yml`, or `/etc/palisade-agent/agent.env` without Docker; only root can open these files, so edit them with sudo) and start the agent again: `sudo docker compose --project-directory /opt/palisade-agent up -d`, or `sudo systemctl restart palisade-agent`. **Hosts > Agents** lists the ones still on the main port. They keep working until step 3.
3. When none is left and all are online, set `AGENT_PORT_ONLY: "true"`. The main port then answers 404 to agents.
4. In your firewall, let agent networks reach only port 8444.

- The port speaks HTTPS when Palisade does (`TLS_SELF_SIGNED` or `TLS_CERT_FILE`). If only a reverse proxy does HTTPS, forward a second address of the proxy to it, such as `https://agents.example.com`, and set `AGENT_PUBLIC_URL` to that.
- Agents that reached Palisade through a proxy's public certificate and now connect directly see Palisade's own one: set `AGENT_SERVER_FINGERPRINT` to the SHA-256 in the server's log.
- With another published port (`"9444:8444"`), set `AGENT_PUBLIC_URL` too, as the pages can't know it.
- Decoy services and API tokens stay on the main port.

### Updating agents

**Hosts > Agents** shows each agent's version, marks the ones older than the server, and lists the commands for their hosts. Update the server first. With Docker: `sudo docker compose --project-directory /opt/palisade-agent pull`, then the same with `up -d` (only root can open that folder), then `host-setup` again where Palisade's host units are in place. Without Docker: [get the new binary](#get-the-binary) and restart the service. Tokens and settings stay.

## Docker

The compose file from the page (and `docker-compose.agent.yml` in this repository) runs the agent and a clamd that sees the same folder. With a code it sets:

```yaml
AGENT_ENROLL_CODE_FILE: /run/secrets/enroll_code
AGENT_TOKEN_FILE: /app/data/agent_token
AGENT_SERVER_FINGERPRINT_FILE: /app/data/server_fingerprint
```

On first start the agent finds no token, enrolls with the code, writes the token, the fingerprint and its host id into the folder of `AGENT_TOKEN_FILE` (each at mode 0600, written to a temporary file in that same folder and then renamed), and carries on. Nothing is written anywhere else, so the container stays `read_only: true`. A bind mount works as well as a volume, for example `/opt/palisade-agent/state:/app/data` with the folder owned by 10001.

After enrolling, the agent deletes the code file if it can. So give each host its own copy of the code file: one file on a shared mount is gone after the first host enrolls, and the others then cannot. A Docker secret is a read-only mount, so there it logs once (`agent.enroll_code_kept`) that you should delete `enroll-code` on the host: a code may have uses left. While the token file exists the agent never reads the code again. If the token file exists but cannot be read, the agent stops with an error instead of enrolling again. Before the first start, let the container read the code: `sudo chown 10001 enroll-code`.

The image runs on `amd64` and `arm64` hosts alike.

The agent waits for the clamav service's healthcheck, which passes once signatures are loaded (a few minutes on the first start). To use a clamd you already run, remove the clamav service and its `depends_on`, and set `CLAMD_ENDPOINT`. That clamd must see the scanned folders by the same paths.

With `network_mode: host`, the agent's own health check uses port 8080 on the host's loopback. If another program has it (CrowdSec listens there by default), the agent works all the same and logs `agent.health_port_taken`, but Docker shows its container as unhealthy; set `LISTEN_ADDR: 127.0.0.1:18080` or another free port.

## Without Docker

### Get the binary

Each release has `palisade-x86_64`, `palisade-aarch64` and `palisade-armv7l`, a `SHA256SUMS` file signed with cosign, and GitHub build provenance. The names match `uname -m`. `get-palisade.sh` from the release downloads the right binary and checks it against `SHA256SUMS`; it needs only `curl` or `wget` and `sha256sum`, `shasum` or `openssl` (Alpine has `wget` and `sha256sum` built in):

```sh
curl -fsSLO https://github.com/keyxmakerx/palisade/releases/latest/download/get-palisade.sh
sh get-palisade.sh            # or: sh get-palisade.sh vX.Y.Z
sudo install -m 0755 "palisade-$(uname -m)" /usr/local/bin/palisade
palisade --version
```

A checksum mismatch deletes the download and stops. A checksum from the same place as the binary catches a broken download, not a tampered one, so the script also checks the signature on `SHA256SUMS` when `cosign` is installed (`PALISADE_REQUIRE_SIGNATURE=1` makes that a must). Without cosign, check where the binary was built with the GitHub CLI:

```sh
gh attestation verify "palisade-$(uname -m)" --repo keyxmakerx/palisade
```

[Verifying releases](VERIFY.md) has the commands to do each step by hand. Each binary still has its own `.sha256` file for older instructions.

For a fixed version, replace `latest/download` with `download/vX.Y.Z`. Every push to `main` also keeps the binaries as build artifacts of the `rust` workflow (without provenance).

### Install the agent

Save the code in `enroll-code`, then:

```sh
sudo palisade agent install --server https://SERVER:8080 --code-file enroll-code --roots /srv/media,/data
```

It enrolls, then writes:

| File | What |
|---|---|
| `/etc/palisade-agent/agent_token` | The token, mode 0600, owned by root |
| `/etc/palisade-agent/server_fingerprint` | The pinned certificate, when the code carried one |
| `/etc/palisade-agent/agent.env` | Settings only (mode 0600): server, roots, clamd, `AGENT_ALLOW`, state folder. No secrets |
| `/etc/systemd/system/palisade-agent.service` | With systemd |
| `/etc/init.d/palisade-agent` | With OpenRC |

It prints the commands that start the service; it never starts anything itself. Run it again and it changes nothing. If a file holds something else (you edited it), it stops and writes nothing; `--force` replaces it and keeps the old one as `.bak`.

Options: `--init auto|systemd|openrc|none` (auto looks for `/run/systemd/system`, then OpenRC), `--clamd` (default: the distribution's usual socket, see below), `--allow` (default `scan,canaries,checks`), `--relay` (no clamd on this host, see [relay mode](#agents-without-their-own-clamd-relay-mode)), `--refresh-updates` (a daily package index refresh, see [pending OS updates](#pending-os-updates)), `--name`, `--bin` (the binary the service runs: it must be owned by root, not writable by group or others, and not under `/tmp`, `/var/tmp`, `/dev/shm` or a home folder; `/usr/local/bin` is the place), and `--prefix DIR` to write under another root (for images and packages).

Without `--code-file` it only writes the service files. Enroll later with:

```sh
sudo palisade agent enroll --server https://SERVER:8080 --code-file enroll-code \
  --token-file /etc/palisade-agent/agent_token --fingerprint-file /etc/palisade-agent/server_fingerprint
```

### systemd

The unit runs the agent as a throwaway user (`DynamicUser=yes`) with no capabilities, `NoNewPrivileges`, `ProtectSystem=strict`, home folders read-only, the scan roots in `ReadOnlyPaths`, a private `/tmp`, a system call filter, `MemoryMax=512M` and `OOMPolicy=continue` (systemd 243 and later). Units written by older versions lack the last one: run the same `agent install` again with `--force` and without `--code-file` (the token stays; the old unit is kept as `.bak`), then `systemctl daemon-reload` and restart the agent. systemd hands the root-owned token to the service as a credential (`LoadCredential`), so the token file never has to be readable by the agent's user. systemd before 247 (RHEL 8, Ubuntu 20.04) has no credentials: there the installer (it reads `systemctl --version`) writes a unit whose root-run `ExecStartPre` copies the token into the service's own `/run/palisade-agent` at mode 0600. State lives in `/var/lib/palisade-agent`.

```sh
sudo systemctl daemon-reload && sudo systemctl enable --now palisade-agent
journalctl -u palisade-agent -f
```

The agent can read only files its user may read: world-readable files, or add `SupplementaryGroups=` with a group that may read them in an override (`systemctl edit palisade-agent`). Quarantine and the managed host checks (`timers`, `baseline`, `firewall`) need more access than this unit gives; use the Docker agent for those.

### OpenRC

The script runs the agent under `supervise-daemon` as the user `palisade-agent`, and copies the token to `/run/palisade-agent` for that user before each start. Create the user once (the install command prints the exact line), then:

```sh
sudo rc-update add palisade-agent default && sudo rc-service palisade-agent start
```

### No service manager

In a container, or with runit, s6 or supervisord, `--init none` writes only `agent.env` and prints the command to run as an unprivileged user that can read the token:

```sh
sh -c 'set -a; . /etc/palisade-agent/agent.env; set +a; exec /usr/local/bin/palisade agent'
```

## Pending OS updates

Every host checks its pending OS updates once an hour (`UPDATES_CHECK_MINUTES`) and sends the result with its heartbeat. The server checks itself the same way. Coverage shows each host's list (package names to operators and admins, counts to everyone) and a row that warns when security updates wait longer than `UPDATES_SECURITY_WARN_DAYS`; Protection status shows the same as information, never as a failure.

The check only reads. It runs the host's own package manager by a fixed path (`apt-get -s`, `dnf`/`yum check-update -C`, `zypper --no-refresh list-updates`, `apk version -l '<'`, `pacman -Qu`, `xbps-install -un`) with no shell, `LANG=C`, a 2-minute timeout and capped output. It never refreshes the package index, so it shows how old the index is and warns when it is older than the warn days. The age comes from the newest of Palisade's refresh stamp (`/var/lib/palisade/updates-refreshed`), apt's own stamps in `/var/lib/apt/periodic` and the time of the apt lists folder; when only index file dates are left it is shown as a guess and never warns, since apt keeps a mirror's own date on files that did not change. The package manager runs in its own process group with no capabilities, from `/`, as the first process the kernel kills when memory runs short; on a timeout the whole group is killed. The unit has `OOMPolicy=continue`, so that kill never stops the agent. Running as root it starts no package manager at all: on Debian and Ubuntu it reads the dpkg status and apt lists itself, elsewhere it says it cannot tell. The agent units run as their own user, so this does not happen with `agent install`. Hosts with another package manager show "not supported here".

dnf, yum and zypper say which updates fix security problems; apt does when the security archive is in the lists. apk, pacman and xbps do not, so there only the count shows.

**In a container** the agent (or the server) sees its own image, not the host. On a Debian or Ubuntu host, mount the package database read-only and it reads the host's updates from the files:

```yaml
volumes:
  - /var/lib/dpkg:/host/var/lib/dpkg:ro
  - /var/lib/apt/lists:/host/var/lib/apt/lists:ro
  - /etc/os-release:/host/etc/os-release:ro
```

Other hosts cannot be read from a container; Coverage says so instead of guessing. Install the agent on the host for those.

**Refreshing the index** is up to the host. Debian, Ubuntu and Fedora usually do it themselves (`apt-daily.timer`, `dnf-makecache.timer`). Otherwise `palisade agent install --refresh-updates` also writes a daily root job that refreshes the index and installs nothing: `palisade-refresh-updates.service` and `.timer` with systemd (enable the timer), or a script in `/etc/periodic/daily` (Alpine) or `/etc/cron.daily` with OpenRC. After each successful refresh it touches `/var/lib/palisade/updates-refreshed`. pacman is refused, since `pacman -Sy` alone leads to partial upgrades.

Older agents simply send no updates; older servers never ask for them.

## clamd must see the same paths

The agent asks its clamd to scan a path, so clamd has to read that path by the same name, with its own user (often `clamav` or `clamscan`). With Docker, mount the folder at the same path in both containers. Without Docker, make sure clamd's user can read the folders, and that any AppArmor or SELinux policy lets it.

## Extra signatures on agents

An agent with its own clamd can load the extra signature sets enabled on the server. The host opts in with `AGENT_SIGNATURES_DIR`; see [Extra signatures](SIGNATURES.md#agents).

## Agents without their own clamd (relay mode)

A clamd needs 1 to 2 GiB of memory, too much for a Raspberry Pi or a 1 GB VM. Such a host can run the agent alone and send its files to the server's clamd instead.

1. On the agent host, set `AGENT_RELAY=true` and leave out clamd: with Docker, uncomment `AGENT_RELAY` in the agent compose file and remove its `clamav` service and the agent's `depends_on: clamav`; without Docker, add `--relay` to `palisade agent install`. `AGENT_SERVER_URL` must be `https://`; the agent refuses relay over plain HTTP even with `AGENT_ALLOW_PLAINTEXT`.
2. The host shows up in **Hosts > Agents** with a **relay** label. Its scans are refused (`RELAY_NOT_ALLOWED`) until an admin confirms it is them and clicks **Allow relay** on that row. The server never turns relay on for a host by itself, and turns it off again when the host gets a new token, enrolls again, or stops saying it relays.

How it works:

- A schedule that [skips unchanged files](CONFIGURATION.md#skipping-unchanged-files) still scans everything on such a host.
- In a container the agent runs as uid 10001 without capabilities, so files only root can read are reported as not scanned. The systemd install below can read them.
- The agent still checks every path against its own `SCAN_ROOTS` and `AGENT_ALLOW`. For a path scan or a schedule it walks the folder itself and sends one regular file at a time. It does not follow symlinks, never opens devices or pipes, and checks that each file it opens really lies inside `SCAN_ROOTS`; for that it needs `/proc`, and without it every file is reported as not scanned. Real-time folders (`REALTIME_PATHS`), the EICAR self-test and the check before a quarantine move go the same way.
- Kernel file systems are skipped: `/proc`, `/sys`, cgroups, `/dev/pts`, debugfs, tracefs, securityfs, pstore, bpf, configfs, efivarfs, selinuxfs, mqueue and hugetlbfs. `/dev` itself only holds devices, which are skipped; files in `/dev/shm` and `/run` are scanned.
- A folder with no files is reported as not scanned, never as clean. A file that changes while it is sent is sent once more, then reported as not scanned. If relay is refused or the server stays away in the middle of a scan, the job keeps what it found (malware found still counts) and names the reason.
- Each file travels over the agent's own pinned HTTPS link to `POST /agent/v1/relay/scan`. The server streams it into its clamd in 64 KiB pieces. Nothing is written to disk and no content is logged. clamd's port 3310 stays closed to the network.
- Files go to the default clamd endpoint, or the one named in `RELAY_ENDPOINT` on the server.
- Files over `RELAY_MAX_FILE_MB` (default 100) are not sent. They show on the job as not scanned (`RELAY_TOO_LARGE`), never as clean.
- The server takes at most `RELAY_AGENT_CONCURRENCY` files at once from one agent (default 2), `RELAY_CONCURRENCY` from all agents together (default 4), and `RELAY_AGENT_RATE_MB` MiB/s from one agent (default 20, `0` for no limit), so relays cannot starve local scans. An upload slower than `RELAY_MIN_KBPS` (default 64 KiB/s) over 30 s is dropped, so a stalled link cannot hold a slot; raise or lower it to fit your slowest link. A busy server answers 429 and the agent waits its turn, for up to 35 minutes.
- Disabling the agent, turning relay off, or giving it a new token stops its files in flight at once.
- When the server's clamd cannot be reached, the server pauses that endpoint as usual and the agent waits and retries, up to `CLAMD_RETRY_MAX_MINUTES`, as it would for its own clamd. One agent's file that clamd drops or sits on does not pause the endpoint for anyone else.
- `palisade agent install --relay` gives the systemd unit read-only access to every file (`CAP_DAC_READ_SEARCH`, the only capability it keeps), because the agent reads files itself instead of clamd. The unit stays read-only (`ProtectSystem=strict`) and `NoNewPrivileges`. Without it, files only root can read are reported as not scanned; install with `--no-read-all` to choose that. The OpenRC script asks for the same capability (OpenRC 0.45 or later); with `--init none`, the user you run it as needs read access.
- The systemd unit gives the agent its own private `/tmp`, `/var/tmp` and `/dev`, so `install` refuses roots there. A root of `/` does not see the host's `/tmp`; scan such folders with the Docker agent or under another supervisor.
- On the dashboard, a relay host's scanner check follows the server's clamd. Prometheus gets `clamav_agent_relay`, `clamav_agent_relay_allowed`, `clamav_agent_relay_files_total`, `clamav_agent_relay_bytes_total` and `clamav_agent_relay_refusals_total`.

What the server learns: the contents of every file the host scans, for as long as the scan takes. Allow relay only for hosts whose files may be seen by this server. See [Security](SECURITY.md#relay-mode).

## Signed jobs

A host can refuse risky jobs unless a person approved them with a key the host itself trusts. Then a stolen or edited database, or a stolen admin session or token, cannot make the agent move, delete or restore files, change the firewall, accept a baseline or switch timers.

**When the server itself is the threat, use offline keys only.** A passkey signs an opaque hash in the browser, on a page the server serves: someone who runs code on the server can show you one set of jobs and have your passkey sign another. `palisade sign-job` reads the jobs on your own machine before it signs. It is off by default and set only on the agent host; the server cannot turn it on, off or widen it.

1. Collect the approvers' public keys in one file. **Hosts > Agents > Approver keys** shows a line for each admin's passkey. For an offline key, run `palisade sign-job --new-key --key approver.pem` on your own machine: it writes the private key (mode 0600) and prints its line. A key file from `openssl genpkey -algorithm ed25519` works too (`palisade sign-job --public --key FILE` prints its line).
2. On the agent host, point `AGENT_TRUSTED_KEYS_FILE` at that file. With passkeys in it, also set `AGENT_APPROVAL_ORIGIN` to the address users open Palisade at. `AGENT_REQUIRE_SIGNED` picks the actions (default `timers,baseline,firewall,quarantine`; plain scans stay unsigned unless you add `scan`). Without Docker: `sudo palisade agent install ... --require-signed-jobs approvers --approval-origin https://palisade.example.com`.
3. The agent logs `agent.signing` with its binding at start. Jobs of those kinds now wait on the server, queued, and **Hosts > Agents** links to the agent's **Approvals** page.

On that page an admin approves every waiting job at once:

- **With a passkey.** The challenge is the SHA-256 of the jobs, so the passkey signs exactly them. The browser must be on `AGENT_APPROVAL_ORIGIN`.
- **With an offline key.** *Prepare payload* shows a payload; run `palisade sign-job --key approver.pem` on your own machine, paste it, read the jobs it lists, check that its `Agent:` binding is the one in the host's `agent.signing binding=` log line, type `yes`, and paste the `pal_sig1.` line it prints back into the page. Works without JavaScript.

The agent checks each approval itself: the signature against its own keys, that it names this agent and this job (id, kind and target), the validity window (2 hours, at most a day, 5 minutes of clock difference), user presence and verification, origin and relying party for passkeys, and that it was not used before (remembered in `DATA_DIR/approvals-used` across restarts; a damaged file stops the agent). Anything else fails the job with `AGENT_UNSIGNED`, `AGENT_APPROVAL_REFUSED` or `AGENT_APPROVAL_EXPIRED`, shown on the job and the Agents page, and logged on the host as `agent.approval_refused` with the reason. Jobs nobody approves within a day are dropped.

What is signed is compact JSON with fields in a fixed order: `{"v":1,"agent":BINDING,"jobs":[{"id","kind","target"}],"nbf":SECONDS,"exp":SECONDS,"nonce":BASE64URL}`, prefixed with `palisade job approval v1` and a newline. The binding is a hash of the agent's token hash, so a new token voids approvals not used yet. The agent accepts only this exact encoding.

Old and new sides keep working together: old agents never ask for approvals and get jobs as before. An agent that asks, talking to a server older than this, refuses those jobs and logs `agent.signing_unsupported`.

## Distribution notes

| Distribution | clamd | Notes |
|---|---|---|
| Debian, Ubuntu | `apt install clamav-daemon`; socket `/run/clamav/clamd.ctl` | On Ubuntu, clamd runs under AppArmor; if scans fail with "Permission denied", check `journalctl -k \| grep apparmor` |
| Fedora, RHEL, Rocky, Alma | `dnf install clamd clamav-update` (EPEL on RHEL); `systemctl enable --now clamd@scan clamav-freshclam` | Uncomment `LocalSocket /run/clamd.scan/clamd.sock` in `/etc/clamd.d/scan.conf`. The unit joins `virusgroup` to reach the socket. For SELinux: `setsebool -P antivirus_can_scan_system 1` |
| Alpine | `apk add clamav-daemon freshclam`; `rc-update add clamd`; `rc-update add freshclam` | OpenRC; socket `/run/clamav/clamd.sock` (check `LocalSocket` in `/etc/clamav/clamd.conf`) |
| Arch | `pacman -S clamav`; `systemctl enable --now clamav-daemon clamav-freshclam` | Socket `/run/clamav/clamd.ctl`; uncomment `LocalSocket` in `/etc/clamav/clamd.conf` if needed |
| Raspberry Pi OS (64-bit) | As Debian | `uname -m` says `aarch64`. clamd needs about 1.5 GB of memory for its signatures, so use a Pi with 2 GB or more, or point the agent at a clamd on another host |
| NixOS | `services.clamav.daemon.enable = true;` | `/etc` is managed by Nix, so `install` cannot write there. Run `palisade agent install --init none --prefix /tmp/pa ...` to see the settings and copy them into a `systemd.services.palisade-agent` entry, or use the Docker agent |

Any other distribution works with `--clamd tcp://127.0.0.1:3310` or the right `unix://` socket.

## Step by step on bare metal

Each recipe assumes the binary is in `/usr/local/bin/palisade` ([Get the binary](#get-the-binary)), the code is saved in `enroll-code`, and `/data` is the folder to scan. Replace `SERVER` with the address from **Hosts > Agents**.

**Debian, Ubuntu, Raspberry Pi OS (64-bit)** (systemd):

```sh
sudo apt install clamav-daemon clamav-freshclam
sudo palisade agent install --server https://SERVER:8080 --code-file enroll-code --roots /data
sudo systemctl daemon-reload && sudo systemctl enable --now palisade-agent
```

**Fedora, RHEL, Rocky, Alma** (systemd; on RHEL enable EPEL first):

```sh
sudo dnf install clamd clamav-update
sudo sed -i 's/^#LocalSocket /LocalSocket /' /etc/clamd.d/scan.conf
sudo freshclam && sudo systemctl enable --now clamd@scan clamav-freshclam
sudo setsebool -P antivirus_can_scan_system 1
sudo palisade agent install --server https://SERVER:8080 --code-file enroll-code --roots /data
sudo systemctl daemon-reload && sudo systemctl enable --now palisade-agent
```

**Alpine** (OpenRC, musl). The binary is static, so it needs no glibc compatibility package:

```sh
sudo apk add clamav-daemon freshclam
sudo freshclam && sudo rc-update add clamd default && sudo rc-service clamd start
sudo rc-update add freshclam default && sudo rc-service freshclam start   # keeps signatures fresh
sudo palisade agent install --server https://SERVER:8080 --code-file enroll-code --roots /data
# run the "Add its user" line the command prints, then:
sudo rc-update add palisade-agent default && sudo rc-service palisade-agent start
```

**Arch** (systemd):

```sh
sudo pacman -S clamav
sudo freshclam && sudo systemctl enable --now clamav-daemon clamav-freshclam
sudo palisade agent install --server https://SERVER:8080 --code-file enroll-code --roots /data
sudo systemctl daemon-reload && sudo systemctl enable --now palisade-agent
```

Then delete `enroll-code`. On Debian and Ubuntu, `clamav-freshclam` starts by itself; on Arch the recipe enables it. Without it, signatures go stale and the dashboard says so. The agent logs `agent.connected` once it reaches the server: `journalctl -u palisade-agent -f` with systemd, syslog (`/var/log/messages` on Alpine) with OpenRC.

On Alpine without `sudo`, use `doas` or a root shell.

## Enrolling the same host again

Each agent remembers a host id: a hash of `/etc/machine-id` on a normal host, or a random id kept next to the token (`host_id`) in a container. At its first enrollment it also makes a random host secret and keeps it next to the host id (`host_secret`, mode 0600); the server keeps only its hash. Enrolling again with the same host id finds the existing agent:

- Without `--force` the server answers that the host is already enrolled, and no use of the code is spent. Keep the token you have.
- With `--force` the agent gets a new token and the old one stops working, but only if it sends the same host secret. The host id alone is not proof: local users can read `/etc/machine-id` and cloned machines share it. The server also refuses while the old agent is still connected (stop it first and wait two minutes) and for a disabled agent.
- If the host lost its `host_secret`, or the agent enrolled with a version before host secrets, use **Re-enroll code** on the agent's row in **Hosts > Agents** (it needs a fresh confirmation). That code works once, only for that agent, and records the host's new secret.
- If the answer to an enrollment was lost (a dropped connection), the agent may simply try again with the same code: while the new agent has not connected yet, the same host id and host secret get a fresh token and no other use is spent.

### Enrollment request

`POST /agent/v1/enroll` takes JSON: `code` (the part before the dot), `host_id` (16 to 64 letters, digits, `-` or `_`), and optionally `name`, `version`, `protocol`, `force` and `host_secret` (32 to 128 characters from the code's alphabet: letters, digits, `-` and `_`). It answers 201 with `agent_id`, `name`, `token` and `allow`; 401 for a wrong, expired, used-up or revoked code; 409 when the host is already enrolled or its agent is still connected; 403 when a forced re-enrollment is refused (wrong or missing host secret, disabled agent), with a `message` that says what to do.

## Changing the server's key

An agent that pins the server (`AGENT_SERVER_FINGERPRINT` or its file) also learns the server's keys: the one in use and the next one, which a server with `TLS_SELF_SIGNED=true` keeps ready in `DATA_DIR/tls/next-key.pem`. It takes them only from a poll answer that came over HTTPS with a certificate its pin already accepts. Agents on plain HTTP, or that use `AGENT_CA_FILE` or public CAs, never learn a key.

To change the key, open **Hosts > Agents > Server key**. It shows how many agents know the next key and names the ones that would be cut off; it refuses while there are any, unless you tick the box. The new key is used at once, without a restart, and a new next key is made. An agent drops the old certificate for good the first time it connects with the new key. `AGENT_SERVER_FINGERPRINT` on the hosts can stay as it is.

- Agents keep the keys in `DATA_DIR/server_pins.json`, so that folder must survive a restart (the ready-made compose files and services do this). An agent that cannot write there is counted as not knowing the key.
- Agents older than this feature, and new ones that have not connected yet, need the new fingerprint by hand after a change. So does everything else that pins the certificate: decoy services, clamctl, and enrollment codes and install commands made before the change.
- If a copy of the server's `DATA_DIR` or a backup leaked, change the key twice, because the copy also holds the next key. Wait until the agents know the new next key before the second change. An agent that may have talked to an impostor should be enrolled again.
- If you restore a backup from before a key change, agents refuse the old key and say so in their log. With that backup's next key still in place, changing the key once brings them back when it is the key they use now. Otherwise delete `server_pins.json` on each agent whose `AGENT_SERVER_FINGERPRINT` matches the restored certificate, or enroll it again.
- With your own certificate (`TLS_CERT_FILE`), agents learn its key, so a renewal that keeps the key does not cut them off. There is no next key to announce, so a renewal with a new key still does.

## When an agent does not show up

- The agent's own log says what is wrong and what to do (`docker compose logs palisade-agent`, `journalctl -u palisade-agent`).
- **Hosts > Agents** shows the last problem on the agent's row, and a **Refused connections** list for attempts no row can show: an unknown or replaced token, a certificate the agent refused (a stale `AGENT_SERVER_FINGERPRINT`), and wrong or used-up enrollment codes. The list lives in memory until the server restarts. Repeats of the same reason from one source are counted on one line, and one source (an address, or an IPv6 /64) keeps at most 3 lines.
- Enrollment attempts are limited to 10 a minute per address (an IPv6 /64 counts as one) and 60 overall; a host over the limit waits a minute.
