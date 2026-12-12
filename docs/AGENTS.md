# Agents

An agent is the same `palisade` binary run with `agent` on another host, next to that host's own clamd. It connects out to the server over HTTPS, so the agent host needs no open port. It scans only its own `SCAN_ROOTS` and does only what its host allows in `AGENT_ALLOW`. Every setting is in [Configuration](CONFIGURATION.md#agents).

## Ways to set one up

| Host | How |
|---|---|
| Any host with Docker | Make an enrollment code in **Admin > Agents** and use the compose file the page gives. It brings its own clamd. |
| A host without Docker (systemd, OpenRC, or none) | `sudo palisade agent install --server https://SERVER:8080 --code-file enroll-code --roots /data` |
| Anything else | `palisade agent enroll` to get a token, then run `palisade agent` under any supervisor |

You can still add an agent by hand in **Admin > Agents** and copy its token. Enrollment codes save that step and the hand-copied fingerprint.

Turn on HTTPS on the server first: `TLS_SELF_SIGNED=true` is enough. Over plain HTTP the code and the token would travel unencrypted, so agents refuse it unless `AGENT_ALLOW_PLAINTEXT=true` is set on the agent host (only for a private VPN or mesh).

## Enrollment codes

A code looks like `pal_enroll_<secret>.<fingerprint>`:

- `<secret>` is 256 random bits, base64url. Only its SHA-256 is stored.
- `<fingerprint>` is the SHA-256 of the server's own certificate, 64 hex digits, the same value as `AGENT_SERVER_FINGERPRINT` (colons optional, any case). It is left out when the server has no TLS of its own, for example behind a reverse proxy with a public certificate. Then the agent checks the certificate against public CAs, or `AGENT_CA_FILE`.

The agent checks the server's certificate against the fingerprint during the TLS handshake, before it sends anything. A wrong address or a proxy with another certificate stops there, and the code stays unused.

Make a code in one of three ways:

- **Admin > Agents > Enrollment codes.** Confirm it's you first (password, authenticator code or SSO sign-in). Pick how many hosts may use it (default 1, at most 100), how long it lasts (default 60 minutes, at most 24 hours), and optionally the agent name and `AGENT_ALLOW`. The page shows the code once, with the commands below.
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

## Docker

The compose file from the page (and `docker-compose.agent.yml` in this repository) runs the agent and a clamd that sees the same folder. With a code it sets:

```yaml
AGENT_ENROLL_CODE_FILE: /run/secrets/enroll_code
AGENT_TOKEN_FILE: /app/data/agent_token
AGENT_SERVER_FINGERPRINT_FILE: /app/data/server_fingerprint
```

On first start the agent finds no token, enrolls with the code, writes the token and the fingerprint into its data volume, and carries on. Later starts use the token; delete `enroll-code` once the agent is online. Before the first start, let the container read the code: `sudo chown 10001 enroll-code`.

The agent waits for the clamav service's healthcheck, which passes once signatures are loaded (a few minutes on the first start). To use a clamd you already run, remove the clamav service and its `depends_on`, and set `CLAMD_ENDPOINT`. That clamd must see the scanned folders by the same paths.

## Without Docker

Put the `palisade` binary for the host's architecture (`uname -m`: `x86_64` or `aarch64`) in `/usr/local/bin`, save the code in `enroll-code`, then:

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

Options: `--init auto|systemd|openrc|none` (auto looks for `/run/systemd/system`, then OpenRC), `--clamd` (default: the distribution's usual socket, see below), `--allow` (default `scan,canaries,checks`), `--relay` (no clamd on this host, see [relay mode](#agents-without-their-own-clamd-relay-mode)), `--name`, `--bin`, and `--prefix DIR` to write under another root (for images and packages).

Without `--code-file` it only writes the service files. Enroll later with:

```sh
sudo palisade agent enroll --server https://SERVER:8080 --code-file enroll-code \
  --token-file /etc/palisade-agent/agent_token --fingerprint-file /etc/palisade-agent/server_fingerprint
```

### systemd

The unit runs the agent as a throwaway user (`DynamicUser=yes`) with no capabilities, `NoNewPrivileges`, `ProtectSystem=strict`, home folders read-only, the scan roots in `ReadOnlyPaths`, a private `/tmp`, a system call filter and `MemoryMax=512M`. systemd hands the root-owned token to the service as a credential (`LoadCredential`), so the token file never has to be readable by the agent's user. State lives in `/var/lib/palisade-agent`.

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

## clamd must see the same paths

The agent asks its clamd to scan a path, so clamd has to read that path by the same name, with its own user (often `clamav` or `clamscan`). With Docker, mount the folder at the same path in both containers. Without Docker, make sure clamd's user can read the folders, and that any AppArmor or SELinux policy lets it.

## Agents without their own clamd (relay mode)

A clamd needs 1 to 2 GiB of memory, too much for a Raspberry Pi or a 1 GB VM. Such a host can run the agent alone and send its files to the server's clamd instead.

1. On the agent host, set `AGENT_RELAY=true` and leave out clamd: with Docker, uncomment `AGENT_RELAY` in the agent compose file and remove its `clamav` service; without Docker, add `--relay` to `palisade agent install`. `AGENT_SERVER_URL` must be `https://`; the agent refuses relay over plain HTTP even with `AGENT_ALLOW_PLAINTEXT`.
2. The host shows up in **Admin > Agents** with a **relay** label. Its scans are refused (`RELAY_NOT_ALLOWED`) until an admin confirms it is them and clicks **Allow relay** on that row. The server never turns relay on for a host by itself.

How it works:

- The agent still checks every path against its own `SCAN_ROOTS` and `AGENT_ALLOW`. For a path scan or a schedule it walks the folder itself and sends one regular file at a time. It does not follow symlinks and skips devices and pipes. Real-time folders (`REALTIME_PATHS`), the EICAR self-test and quarantine checks go the same way.
- Each file travels over the agent's own pinned HTTPS link to `POST /agent/v1/relay/scan`. The server streams it into its clamd in 64 KiB pieces. Nothing is written to disk and no content is logged. clamd's port 3310 stays closed to the network.
- Files go to the default clamd endpoint, or the one named in `RELAY_ENDPOINT` on the server.
- Files over `RELAY_MAX_FILE_MB` (default 100) are not sent. They show on the job as not scanned (`RELAY_TOO_LARGE`), never as clean.
- The server takes at most `RELAY_AGENT_CONCURRENCY` files at once from one agent (default 2), `RELAY_CONCURRENCY` from all agents together (default 4), and `RELAY_AGENT_RATE_MB` MiB/s from one agent (default 20, `0` for no limit), so relays cannot starve local scans.
- When the server's clamd is down, the server pauses that endpoint as usual and the agent waits and retries, up to `CLAMD_RETRY_MAX_MINUTES`, as it would for its own clamd.
- On the dashboard, a relay host's scanner check follows the server's clamd. Prometheus gets `clamav_agent_relay`, `clamav_agent_relay_allowed`, `clamav_agent_relay_files_total`, `clamav_agent_relay_bytes_total` and `clamav_agent_relay_refusals_total`.

What the server learns: the contents of every file the host scans, for as long as the scan takes. Allow relay only for hosts whose files may be seen by this server. See [Security](SECURITY.md#relay-mode).

## Distribution notes

| Distribution | clamd | Notes |
|---|---|---|
| Debian, Ubuntu | `apt install clamav-daemon`; socket `/run/clamav/clamd.ctl` | On Ubuntu, clamd runs under AppArmor; if scans fail with "Permission denied", check `journalctl -k \| grep apparmor` |
| Fedora, RHEL, Rocky, Alma | `dnf install clamd clamav-update` (EPEL on RHEL); `systemctl enable --now clamd@scan` | Uncomment `LocalSocket /run/clamd.scan/clamd.sock` in `/etc/clamd.d/scan.conf`. The unit joins `virusgroup` to reach the socket. For SELinux: `setsebool -P antivirus_can_scan_system 1` |
| Alpine | `apk add clamav-daemon freshclam`; `rc-update add clamd` | OpenRC; socket `/run/clamav/clamd.sock` (check `LocalSocket` in `/etc/clamav/clamd.conf`) |
| Arch | `pacman -S clamav`; `systemctl enable --now clamav-daemon clamav-freshclam` | Socket `/run/clamav/clamd.ctl`; uncomment `LocalSocket` in `/etc/clamav/clamd.conf` if needed |
| NixOS | `services.clamav.daemon.enable = true;` | `/etc` is managed by Nix, so `install` cannot write there. Run `palisade agent install --init none --prefix /tmp/pa ...` to see the settings and copy them into a `systemd.services.palisade-agent` entry, or use the Docker agent |

Any other distribution works with `--clamd tcp://127.0.0.1:3310` or the right `unix://` socket.

## Enrolling the same host again

Each agent remembers a host id: a hash of `/etc/machine-id` on a normal host, or a random id kept next to the token (`host_id`) in a container. Enrolling again with the same host id finds the existing agent:

- Without `--force` the server answers that the host is already enrolled, and no use of the code is spent. Keep the token you have.
- With `--force` the agent gets a new token and the old one stops working. The server refuses this while the old agent is still connected, so stop it first and wait two minutes.

## When an agent does not show up

- The agent's own log says what is wrong and what to do (`docker compose logs palisade-agent`, `journalctl -u palisade-agent`).
- **Admin > Agents** shows the last problem on the agent's row, and a **Refused connections** list for attempts no row can show: an unknown or replaced token, a certificate the agent refused (a stale `AGENT_SERVER_FINGERPRINT`), and wrong or used-up enrollment codes. The list lives in memory until the server restarts.
- Enrollment attempts are limited to 10 a minute per address and 60 overall; a host over the limit waits a minute.
