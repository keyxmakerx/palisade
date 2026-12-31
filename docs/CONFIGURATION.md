# Configuration

Every option is an environment variable (or a `--flag`; run `palisade --help`). Secrets also take a `*_FILE` variant for Docker secrets, which wins over the plain variable. A secret file must be readable by UID 10001 (`sudo chown 10001 <file>`, mode 600).

`docker-compose.yml` needs only `SCAN_ROOTS`; every other setting has a working default. `docker-compose.full.yml` shows the rest turned on, one comment per line. **Settings > Setup** lists what is on and what is missing.

Back to the [README](../README.md). How the parts fit together: [ARCHITECTURE.md](ARCHITECTURE.md).

## When Palisade does not start

`docker compose logs palisade` ends with one `cannot start` line. It names the setting at fault and how to fix it, for example:

- `DATA_DIR /app/data is not writable`: use the named volume from `docker-compose.yml`, or run `sudo chown -R 10001:10001 <data folder>` on the host.
- `cannot read METRICS_TOKEN_FILE ...`: the file is not mounted at that path, or UID 10001 cannot read it.
- `cannot listen on 0.0.0.0:8080`: another program has the port; free it or set `LISTEN_ADDR`.
- `the database was not upgraded from schema ...`: the backup before the upgrade failed, or the database is not SQLite. Nothing was changed; see [before a database upgrade](#before-a-database-upgrade).
- `the secret key ... is missing, but the database holds ...`: restore `secret.key` from your `DATA_DIR` backup (or point `SECRET_KEY_FILE` at it). Lost for good: see [SECURITY.md](SECURITY.md#lost-secret-key).

Problems that do not stop Palisade are logged once at start as `config.warning`, such as a `SCAN_ROOTS` folder that is not mounted. A browser that gets "Palisade does not answer to this host name" is using a name outside `PUBLIC_URL`; open that address or add the name to `ALLOWED_HOSTS`.

## Data volume and backups

`DATA_DIR` (`/app/data`, the `palisade-data` volume in the compose files) holds the SQLite database, `secret.key`, the self-signed certificate in `tls/`, the quarantine folder if you use the suggested path, and a one-time `bootstrap-admin-password` until `admin` sets its own password. A fresh named volume starts owned by UID 10001, so it needs no `chown`. Before the rename to Palisade the database was `clamv-webui.db`; on start, if `palisade.db` is missing and the old file is there, Palisade renames it (with its `-wal` and `-shm` files) and logs `db.adopted` once. A `palisade.db-wal` or `-shm` left there without a `palisade.db` is renamed to `<name>.stale-<time>` first and logged as `db.stale_sidecar`, so SQLite cannot replay it into the old database. It never touches an existing `palisade.db`. To back it up, use [`palisade backup`](#backup-and-restore), or stop Palisade and run `docker compose cp palisade:/app/data ./palisade-backup`. Keep the copy private: `secret.key` decrypts stored 2FA secrets and alert destination URLs. An external database needs its own backup, and `secret.key` must be backed up with it: Palisade refuses to start with a database whose sealed values its key cannot open.


### Backup and restore

`palisade backup [--out DIR] [--without-keys]` makes a new folder (mode 0700, default `DATA_DIR/backups/palisade-<UTC time>`) with:

- `palisade.db`: a consistent snapshot taken with SQLite's `VACUUM INTO`, so the server can keep running.
- `secret.key`: the key that opens 2FA seeds, alert destinations and the CrowdSec password. The backup checks first that it opens them.
- `tls/cert.pem`, `tls/key.pem`, `tls/names`, `tls/next-key.pem`: the self-signed certificate agents pin and the key after it, when there is one. Make a new backup after changing the server key: agents refuse the replaced one (see [AGENTS.md](AGENTS.md#changing-the-servers-key)).
- `manifest.json`: version, schema version and the SHA-256 of every file.

Files are mode 0600 and nothing secret is printed. `--without-keys` leaves out `secret.key` and the TLS files, for a copy kept somewhere less trusted; restoring it then needs the current `secret.key`. The quarantine folder, signature files and `bootstrap-admin-password` are not included.

`palisade restore DIR [--yes]` runs with Palisade stopped (it refuses when a server answers on `LISTEN_ADDR`). It first checks every file against the manifest, runs `integrity_check`, refuses a schema newer than this release, and checks that the backup's key (or, for `--without-keys`, the current one) opens the sealed values. Without `--yes` it stops there and changes nothing. With `--yes` it copies the files next to their targets, renames the current database (with its `-wal` and `-shm`), key and TLS files to `<name>.pre-restore-<time>` (never deletes them), moves the copies in place, runs migrations and the key check as a start would, ends every sign-in session and audits `BACKUP_RESTORED`. A restored file takes the owner of the file it replaced (else of its folder), so run it as root with `--user 0` in Docker when the copied-in files belong to root.

After a restore, API tokens, agent tokens and users removed after the backup was made exist again: revoke or remove them again (Hosts > Agents, and the users and API tokens pages).

#### Before a database upgrade

When a new version changes the database, Palisade first makes a checked copy in `DATA_DIR/backups/before-migration-<old>-to-<new>-<UTC time>`, in the same format as `palisade backup`, and logs its path as `db.backup`. If the copy fails (for example, too little free space), Palisade changes nothing and does not start. The log says what to fix. It keeps the newest copy of the last three upgrades and never deletes a folder you made. A new database needs no copy.

To go back, stop Palisade, set the image to the version you ran before (`ghcr.io/keyxmakerx/palisade:0.3.0`, not `:latest`; an older version refuses a newer database and changes nothing in it), then run `docker compose run --rm palisade restore --yes <the folder from the log>` and start it.

Palisade can't copy PostgreSQL, MySQL or MariaDB, so there it stops before the change until you have made your own backup. Then set `MIGRATE_WITHOUT_BACKUP` to the number in the log. It allows only that upgrade, so remove it afterwards. The same number lets SQLite upgrade without a copy.

Both commands work with SQLite only. For PostgreSQL, MySQL or MariaDB use `pg_dump` or `mysqldump`, and back up `secret.key` (or `SECRET_KEY_FILE`) with the dump.

## Core

| Variable | Default | Purpose |
|---|---|---|
| `LISTEN_ADDR` | `0.0.0.0:8080` | Web and API listener |
| `HEALTH_PORT` | `8081` | Plain-HTTP `/health` for container checks |
| `DATA_DIR` | `./data` (`/app/data` in the image) | SQLite database, keys, TLS files, one-time admin password; see [backups](#data-volume-and-backups) |
| `DATABASE_URL(_FILE)` | SQLite in `DATA_DIR` | `sqlite://`, `postgres://`, `mysql://` or `mariadb://` |
| `LOG_FORMAT` / `LOG_LEVEL` | `plain` / `info` | `json` for one object per line |
| `BOOTSTRAP_ADMIN_PASSWORD(_FILE)` | generated | First admin password (12+ characters); a supplied one is not forced to change. Unset: a random one goes to `DATA_DIR/bootstrap-admin-password`; copy it out with `docker compose cp palisade:/app/data/bootstrap-admin-password ./admin-password`. Palisade removes that file once `admin` has a new password |
| `AIDE_LOG` / `RKHUNTER_LOG` | `/var/log/aide/aide.log` / `/var/log/rkhunter.log` | Host reports to read (mount read-only); on agents too. Empty turns one off |
| `PACKAGES_LOG` | `/var/log/palisade/packages.log` | Palisade's own package check (mount `/var/log/palisade` read-only after `host-setup`); on agents too. Empty turns it off |
| `AIDE_UPDATES` | `/var/log/palisade/aide-updates.txt` | Which of AIDE's changes package updates explain (same mount); on agents too. Empty turns it off |
| `DRIFT_REPORT` | `/var/log/palisade/drift.txt` | Palisade's own drift check (same mount); on agents too. Empty turns it off |
| `MIRROR_FACTS` | `/var/log/palisade/mirror.txt` | Key programs' packages and MD5s for the distro check (same mount); on agents too |
| `MIRROR_CHECK` | `true` | Compare those with Debian's or Ubuntu's own packages, fetched by the server over HTTPS. `false` turns the fetches off |
| `FALCO_EVENTS` / `FALCO_MIN_PRIORITY` | `/var/log/falco/events.json` / `warning` | Falco JSON alert file to follow (mount read-only); lowest priority kept. A log that is there at the very first start is history; after that every alert counts, also those written while Palisade is stopped (on an agent this needs `AGENT_QUEUE_DIR`) |
| `UPDATE_CHECK` | `true` | Look up the latest GitHub release once a day and tell admins on the dashboard; sends only the version |

## clamd and scanning

| Variable | Default | Purpose |
|---|---|---|
| `CLAMD_ENDPOINT` | `tcp://clamav:3310` | Default endpoint (`tcp://host:port` or `unix:///path`), created on first start only; change it later under **Scanners > clamd Endpoints** |
| `CLAMD_HOST_ALLOWLIST` | empty | Hosts admins may add endpoints for; empty allows only the host of `CLAMD_ENDPOINT` |
| `CLAMD_MAX_STREAM_MB` | `1024` | Upload size limit; raise clamd's `StreamMaxLength` to match (see below) |
| `CLAMD_SCAN_TIMEOUT_MINUTES` | `1440` | Longest wait for clamd's verdict on one scan (1 to 10080). A hung clamd holds a scan slot this long, once: the scan then fails and is not retried |
| `CLAMD_RETRY_MAX_MINUTES` | `360` | How long a queued scan waits for an unreachable clamd before it fails; `0` fails at once (see below) |
| `SCAN_ROOTS` | empty | Comma-separated paths that path scans, schedules and watches may use; clamd must see them at the same paths. A missing folder is logged at start, not fatal |
| `SCAN_CONCURRENCY` | `2` | Path scans running at once |
| `SCHEDULE_TZ` | `TZ`, else `UTC` | Default time zone for schedules (IANA name, e.g. `Europe/Berlin`); each schedule can set its own. With neither set, the Schedules form fills in the browser's zone |
| `UPLOAD_MAX_FILES` | `10` | Files per upload |
| `WATCH_POLL_SECS` | `60` | Seconds between looks at watched folders |
| `WATCH_REALTIME` | `true` | Scan files in watched folders as soon as they are written |
| `CANARY_FILES` | empty | Comma-separated decoy files; any access logs `canary.tripped` at ERROR, adds a `CANARY_TRIPPED` audit entry and calls the webhook |
| `JOB_RETENTION_DAYS` | `90` | `0` keeps jobs forever |
| `AUDIT_RETENTION_DAYS` | `365` | Also how long host check runs, Falco alerts and cases are kept. `0` keeps them forever; the hash chain stays verifiable ([Audit log](#audit-log)) |
| `DETECTION_RETENTION_DAYS` | `365` | Jobs that found malware are kept at least this long; `0` keeps them forever |
| `HIDE_VIRUSTOTAL_LINKS` | `false` | Hide the "Look up on VirusTotal" link next to a detection's SHA-256 (see below). Can also be switched under Settings, which applies at once |

When clamd cannot be reached (refused, timed out, closed the connection, or still loading signatures), a path, scheduled or watched-file scan is not failed. It goes back to the queue, its endpoint is paused so other scans for it wait too, and Palisade PINGs clamd after 15 s, then 30 s, doubling up to 10 minutes. Scans resume once clamd answers. A scan gives up after `CLAMD_RETRY_MAX_MINUTES` of waiting, or after 10 tries if clamd keeps dropping out. If clamd drops the connection twice while scanning the same job, the job fails with `CLAMD_CRASHED` (a file in it may crash clamd), so it does not take clamd down again and again. A scan clamd does not answer within `CLAMD_SCAN_TIMEOUT_MINUTES` fails at once (`CLAMD_TIMEOUT`); it is not retried. Agents, relay mode included, follow the same rules inside the job. Uploads cannot wait, so they fail with the reason; an upload pauses the endpoint only when clamd could not be reached at all, not when one upload breaks off. The scan page warns when clamd is down. Errors clamd actually reports (it can't see the path, permission denied, size limit) fail at once. After a restart, a path scan that was running is queued again once.

clamd refuses streams over its `StreamMaxLength` (100 MB in the official image, 25 MB in older releases), so set it to at least `CLAMD_MAX_STREAM_MB` in clamd.conf, e.g. `StreamMaxLength 1024M`, and keep `MaxFileSize` and `MaxScanSize` at or above it. The official image takes these as `CLAMD_CONF_StreamMaxLength` and so on, which the bundled compose file sets to 1024M. Files with names that are not UTF-8 in watched folders are streamed to clamd, so they are scanned too.

| Variable | Purpose |
|---|---|
| `CLAMD_CONF_FILE` | Mounted clamd.conf. Shown read-only under **Scanners > clamd Config** with checks against the upload limit; its `ExcludePath` rules also apply to watched folders and single-file scans |
| `CLAMD_MAX_FILE_MB` | For schedules that [skip unchanged files](#skipping-unchanged-files) when `CLAMD_CONF_FILE` isn't set: clamd's `MaxFileSize` or `MaxScanSize` in MB, whichever is smaller (with several clamds, the smallest). Larger files are scanned on every run. Default: clamd's own default |
| `FRESHCLAM_CONF_FILE` | Mounted freshclam.conf, shown read-only |

Every detection explains its signature name (platform, category, family, official or third-party set, and what that kind of hit usually means), read from the name alone. When Palisade streamed the file's bytes itself (uploads, relay mode, watched files with non-UTF-8 names), the detection keeps the file's SHA-256 and links it to `https://www.virustotal.com/gui/file/<sha256>`. That is only a link: Palisade uploads and fetches nothing, and clicking it shares the hash with VirusTotal. Files clamd reads itself (path scans) have no hash.

### Skipping unchanged files

A schedule can **skip unchanged files, with a full scan every month**. The box is ticked in the Schedules form and on **Protect this server** and **Protect this host**. Schedules from before this existed, and ones made through the API or `clamctl` without asking for it, go through every file on every run.

- **What it leaves out.** Files clamd scanned and found clean since the last full scan began, as long as path, inode, size, modification time and change time are all the same. The change time also moves when a program puts the old date back. Files with a detection, an error or a timeout, files that may be over clamd's limits, files changed in the two seconds before their scan, and files whose dates are missing or in the future are scanned again on the next run.
- **What it can miss.** Between full scans, malware in a file that hasn't changed is not found, even when newer signatures know it. Neither is a change made without a trace, by root or on the raw disk. The next full scan finds both.
- **The full scan** is the first run after 27 and a half days: every fourth run of a weekly schedule. A full scan that is cut off (clamd or a host away, a cancelled job, the scan window closed on queued folders) carries on with the next run. If it isn't finished after a week, the dashboard warns. A schedule's first run is always a full scan, and so is the next one after you change its folders, exclusions or host.
- **What makes it forget** and scan everything: another clamd version, another clamd address, a change in the extra signature sets that are on or in a `clamd.conf` Palisade can see, and a damaged memory file. New daily signatures don't.
- **Where it works.** Palisade looks at the file system of each folder, and of each mount in it, on every run; there is nothing to set. It skips files only on ext4 (and ext2/3), XFS, Btrfs, ZFS and F2FS. On NFS, SMB, FUSE, FAT, NTFS, overlay, tmpfs and anything it doesn't know, every file is scanned on every run.
- **mergerfs.** Palisade asks the pool which disk a file is on and looks at the file there. It is skipped only if that disk can be seen, has one of the file systems above, and shows the same size and dates. A file that moved to another disk, or is on more than one, is scanned again. In a container, mount each disk read-only at the same path as on the host (`/mnt/disk1:/mnt/disk1:ro`); without that, everything in the pool is scanned. The mergerfs has to be started by root.
- **Per folder.** **Scan > Schedules** shows for each folder whether skipping is on, partly on or off, and why. **Always scan everything here** turns it off for one folder; the box under **Edit** turns it off for the whole schedule. An agent without a clamd of its own (relay mode), or one from before this feature, scans everything; the page says that too.
- **Private folders.** A folder that clamd may open but Palisade may not is handed to clamd whole, on every run. The run counts it as one file.
- **Links and mounts.** Links are not followed. If a `clamd.conf` Palisade can see has `FollowFileSymlinks` or `FollowDirectorySymlinks` on, the schedule scans everything the old way, so nothing behind a link is lost. If you turned either on, mount that file and set `CLAMD_CONF_FILE`: without it Palisade can't know, and files that are only reached through a link outside the schedule's folders are not scanned. `CrossFilesystems no` is respected when the file can be seen.
- **clamd's limits.** With `AlertExceedsMax no`, which is clamd's default, clamd calls a file clean when it is over `MaxFileSize` or `MaxScanSize`, or takes longer than `MaxScanTime`, without having read all of it. Palisade reads this from `CLAMD_CONF_FILE`, or finds it out with a small nested zip file at the start of each run (with the option on, clamd's log then shows a `Heuristics.Limits.Exceeded` for a stream). If clamd doesn't report its limits, larger or slower files are never skipped. Files of 2 GB or more never are, because no clamd reads them. The size comes from `clamd.conf`, else from `CLAMD_MAX_FILE_MB`, else it is clamd's default of 100 MB (25 MB before 1.0). What can't be told is a smaller archive that goes over a limit once unpacked: it passes as clean, in every kind of scan. `AlertExceedsMax yes` closes that gap.

Palisade hands clamd the files one by one and uses at most half of clamd's threads (`MaxThreads`), up to 8, so uploads and watched folders are still answered during a long scan. What was found clean is kept in `DATA_DIR/scan-memory` on the server and `AGENT_QUEUE_DIR/scan-memory` on an agent, 32 bytes per file, as hashes without names. Without `AGENT_QUEUE_DIR` an agent scans everything. Deleting the folder is safe: the next run scans everything.

With the box unticked, a run goes through every file. clamd remembers some files it found clean, but it has to read a file to recognise it, and it forgets them when signatures reload, so the drives work either way. New schedules start on weekly, Sunday at 03:00. For a folder that needs a closer look, add a schedule of its own under **Scan > Schedules**, or on this server watch it: a watched folder scans only new and changed files.

### Watched folders, canaries and bait

Real-time watching sees writes made on the same machine (bind mounts included, NFS or SMB mounts written from elsewhere are not); polling covers the rest. It needs one inotify watch per folder; for very large trees raise `fs.inotify.max_user_watches` on the host. Folders past the limit still get polled.

Canary files: add them per host on the **Canaries** page (this server and each agent, up to 50 each), or list them in `CANARY_FILES`. Put a tempting decoy (say `/srv/share/finance/passwords.csv`) somewhere nothing legitimate reads; the page can write the decoy for you if the folder is writable from the container, and it never overwrites or deletes a file. Keep canaries outside scanned folders (the page refuses those), since a scan opening one would trip it. Each row shows whether the host could arm it and when it was last touched. Alerts repeat at most once a minute per file, and a deleted canary is watched again once it is back.

Bait kits (**Traps > Bait kits**) plant a whole folder of canaries at once: an app's `.env` with an API token, a compose override with an agent token, security review notes and a database dump with a sign-in and an export link. Every secret in them is a fresh honeytoken for that host (see the **Decoys** page), so reading a file trips its canary and using what it holds trips the honeytoken. Pick an empty or new folder outside scanned folders and backup or indexing jobs; the kit never overwrites a file. On an agent the folder must be inside `CANARY_DIRS`.

To have alerts name who touched a canary, add the auditd rule the page shows (`-w <file> -p rwxa -k palisade_canary`) on the host and mount `/var/log/audit` read-only into the container; the alert then reads, for example, "opened by /usr/bin/cat (uid 1000, login uid 1000, pid 4242)". Uid 10001 has to be able to read the log. The setup scripts see to that. By hand, set `log_group = 10001` in `/etc/audit/auditd.conf` and restart auditd; an ACL alone lasts only until auditd starts the next log where `log_group` is root, as on RPM distros.

## Web, sessions and TLS

| Variable | Default | Purpose |
|---|---|---|
| `COOKIE_SECURE` | `false` | Always on with TLS; leave off only on plain HTTP over a private network |
| `SESSION_IDLE_MINUTES` / `SESSION_MAX_HOURS` | `30` / `12` | Session lifetime |
| `SSO_SESSION_MINUTES` | `60` | SSO and LDAP sessions end sooner, so role changes at the provider apply |
| `SSO_TOKEN_IDLE_DAYS` | `30` | API tokens made by an SSO or LDAP admin stop working once that admin has not signed in there for this many days (1 to 365) |
| `ADVANCED_FEATURES` | `false` | Firewall changes and CrowdSec ban editing; see [below](#advanced-features). Can also be switched under Settings, which applies at once |
| `REQUIRE_ADMIN_2FA` | `false` | Admins with a local password must add an authenticator app or passkey first |
| `API_BASIC_HTTPS_ONLY` | `false` | Refuse HTTP Basic on the API over plain HTTP (tokens still work) |
| `CASES_SHOW_COMMANDS` / `CASES_SHOW_USERS` / `CASES_SHOW_ADDRESSES` | `false` | Give command lines, user names or source addresses to services that read cases over the API ([what is left out](SECURITY.md#cases-over-the-api)) |
| `REQUEST_TIMEOUT_SECS` | `60` | Per-request timeout for UI and API calls |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | unset | Serve HTTPS with your certificate |
| `TLS_SELF_SIGNED` / `TLS_SELF_SIGNED_NAMES` | `false` / unset | Generate a certificate in `DATA_DIR/tls` for the listed names or IPs. Changing the names makes a new certificate with the same key, so agents that learned the key stay connected |
| `TRUSTED_PROXIES` | empty | Reverse proxies (CIDRs) whose `X-Forwarded-For`/`-Proto` are believed; see [REVERSE_PROXY.md](REVERSE_PROXY.md) |
| `PUBLIC_URL` | unset | The address users open, e.g. `https://clamav.example.com`; passkeys are tied to its host name, and other host names are refused |
| `ALLOWED_HOSTS` | empty | Extra host names accepted when `PUBLIC_URL` is set (localhost always is) |
| `AGENT_LISTEN` | unset | A second port that serves only agents and install scripts, e.g. `0.0.0.0:8444`; no pages, API or sign-in, same certificate ([steps](AGENTS.md#a-port-for-agents-only)) |
| `AGENT_PORT_ONLY` | `false` | `true` refuses agents on the main port, once all of them use `AGENT_LISTEN` |
| `AGENT_PUBLIC_URL` | unset | The address agents use to reach this server when it differs from `PUBLIC_URL` (say a VPN address); used in the Hosts > Agents commands and the enrollment API |
| `SECRET_KEY_FILE` | `DATA_DIR/secret.key` | Key that encrypts stored 2FA secrets, alert destinations and the password of a CrowdSec connected in the UI (works as a Docker secret). Made only for a database without encrypted values. Back it up with the database |
| `SEALED_KEY_RESET` | `false` | Only after the key is lost for good: start once with a new key and delete the encrypted values, then remove it. See [SECURITY.md](SECURITY.md#lost-secret-key) |
| `MIGRATE_WITHOUT_BACKUP` | unset | You made your own backup: allow the one database upgrade with this number. See [before a database upgrade](#before-a-database-upgrade) |

## Alerts (webhook, ntfy, Gotify, Slack, Discord)

| Variable | Default | Purpose |
|---|---|---|
| `WEBHOOK_URL(_FILE)` | unset | Up to 5 comma-separated destinations, see below. When set, it replaces the destinations added in the UI |
| `WEBHOOK_IGNORE_SIGNATURES` | empty | Signature prefixes that never notify on their own, e.g. `PUA.` (still logged and listed) |
| `WEBHOOK_EVENTS` | `alerts` | `alerts` (detections, failures, clamd down, stale signatures) or `all` |
| `WEBHOOK_ALLOWED_CIDRS` | empty | Private ranges the receiver may resolve to, e.g. `100.82.0.0/16` |
| `WEBHOOK_ALLOW_PRIVATE` | `false` | Allow any private address (cloud metadata stays blocked) |
| `HEALTH_ALERT_DELAY_SECS` | `300` | How long clamd down, stale signatures, an offline agent or a version mismatch must last before it alerts; `0` alerts at once |
| `DIGEST_ENABLED` | unset (off) | `true` sends the weekly digest; when set, it wins over **Settings > Integrations** |
| `DIGEST_DAY` | unset (`mon`) | Weekday of the digest: `mon` … `sun` |
| `DIGEST_HOUR` | unset (`8`) | Hour of the digest, 0 to 23, in `DIGEST_TZ` |
| `DIGEST_TZ` | `SCHEDULE_TZ` | Time zone of the digest (IANA name) |

Destinations: a plain `https://…` URL gets the JSON event, and Discord webhook URLs get a chat message. Put a prefix in front for the others:
`ntfy+https://ntfy.sh/<topic>` (add `?auth=…` for a protected topic), `gotify+https://gotify.example/?token=<app token>`, `slack+https://…` (Slack or Mattermost incoming webhook). Canary hits are sent at the highest priority, malware and failed EICAR checks at high.

Destinations can also be added in **Settings > Integrations** (up to 5): pick the kind, paste the URL, optionally a bearer token (JSON, ntfy, Gotify), and choose what each one gets (detections, clean scans, intrusion signals, service health; new kinds of alerts count as service health). The URL and token are stored encrypted with `SECRET_KEY_FILE` and never shown again. Changes apply at once, without a restart. Each destination has a **Send test** button that sends one marked test message and shows the answer (HTTP status or error), at most 5 a minute. Adding, changing or removing one needs "Confirm it's you" and is audited without the URL or token.

Precedence: if `WEBHOOK_URL` or `WEBHOOK_URL_FILE` is set, only those destinations are used. They show as "set by environment" and cannot be edited in the UI, and destinations added in the UI are kept but not used (and cannot be added or edited) until the variable is removed. `WEBHOOK_EVENTS` applies to environment destinations. `WEBHOOK_IGNORE_SIGNATURES`, `WEBHOOK_ALLOWED_CIDRS` and `WEBHOOK_ALLOW_PRIVATE` apply to all of them. The address checks run when a destination is saved and again on every send.
Health alerts go to the same destinations when a state changes: `health.clamd_down` / `health.clamd_up`, `health.signatures_stale` / `health.signatures_fresh`, `health.agent_offline` / `health.agent_online`, `health.agent_version_mismatch` / `health.agent_version_ok`, `health.audit_chain_broken` / `health.audit_chain_ok`, and `eicar.control_failed` / `health.eicar_passing`.
- A problem alerts once it has lasted `HEALTH_ALERT_DELAY_SECS`. Its recovery alerts at once. The same state never alerts twice, also not after a restart.
- An EICAR failure alerts on the first failed run for that host, not on every run.
- While clamd is down, failed scans on it are held back (down means the 30 s check saw it fail, or the scan runner paused the endpoint): one `health.clamd_down` says how many jobs wait, and the recovery says how many failure alerts were held.
- Each change is also logged once, with the event name in the `event` field.

### Weekly digest

Turn it on in **Settings > Integrations > Weekly digest** (off by default) and pick the day, hour and time zone. A `DIGEST_*` variable wins over the form and locks its field. The digest goes to every destination that sends service health. JSON destinations get the digest as JSON (`"event": "digest.weekly"`, with a `text` field); chat, ntfy and Gotify get text. It covers the last 7 days:

- scans, files scanned, detections by host and by app (shared clamd) and top signatures;
- agents that are offline, never connected, refused or on another version;
- signature age per clamd endpoint and agent;
- protection checks that fail or need a look, failed jobs by reason;
- schedules that did not start when expected (an hour late or more), and health changes;
- the audit log's chain head and whether it verifies, so each digest is an off-box record of the log's history.

It holds counts, host, schedule and signature names and check reasons. It holds no file paths, file contents, URLs or tokens. **Send a digest now** sends one at once to see it; it does not change the schedule. Each digest is sent at most once: the time it was due is claimed in the database first, so servers that share one database send it once, and a restart never sends it again. After downtime, one catch-up digest goes out at start, however many weeks were missed. A changed schedule starts from its next time. A digest whose send was cut off by a crash is not sent again. Health changes are kept 90 days for the digest and the dashboard.

The dashboard shows **Since your last visit** after you were away for 30 minutes or more: new detections, failed jobs, agents that went offline or came back, and health changes. Each user sees only what the dashboard already shows them. **Dismiss** hides it until the next visit. The time you were last seen is saved at most every 5 minutes, and background refreshes do not count.

### Heartbeat (dead-man switch)

Health alerts only fire while Palisade runs. To hear when it stops, give it a push monitor: while protection works, Palisade calls `HEARTBEAT_URL` with a plain GET every `HEARTBEAT_INTERVAL_MINUTES`, and the monitor alerts when the calls stop.

| Variable | Default | Meaning |
|---|---|---|
| `HEARTBEAT_URL` | unset | Push URL, e.g. `https://hc-ping.com/<uuid>` (Healthchecks.io) or `https://kuma.lan/api/push/<token>` (Uptime Kuma push monitor). Holds the monitor's secret: never logged or shown, only its host |
| `HEARTBEAT_URL_FILE` | unset | File holding it (Docker secret); wins over `HEARTBEAT_URL` |
| `HEARTBEAT_INTERVAL_MINUTES` | `5` | Minutes between calls (1-1440). Set the monitor's period to match, with a few minutes' grace |

"Works" means the dashboard headline is Protected or Warnings: something is scheduled or watched and no check fails (clamd reachable, signatures not past the stale limit, schedules running). While a check fails, no call is made, so the monitor alerts for that too. The first call goes out a minute after start. A monitor on your LAN needs `WEBHOOK_ALLOW_PRIVATE=true` or its address in `WEBHOOK_ALLOWED_CIDRS`, as webhooks do. Settings > Integrations shows the last call.

## CrowdSec

**To use a CrowdSec you already run**, open **CrowdSec > Connect CrowdSec** and enter the address of its Local API. Palisade makes its own password, registers itself as a machine and shows one command, `sudo cscli machines validate <name>`; run it on the CrowdSec host and the page notices within seconds. The password is never shown and is kept sealed with `secret.key`. **Test the connection** signs in anew and reads. Connecting and disconnecting need your passkey.

- CrowdSec in Docker: use its container name and put both containers on one network.
- CrowdSec on the host, Palisade in Docker: CrowdSec listens on `127.0.0.1:8080` only, where no container reaches it. The page shows lines for exactly that, under **CrowdSec runs on this host itself**: two small systemd units, `crowdsec-for-docker.socket` and `.service`, with a system user of their own, `crowdsec-forward`, that pass the address on to Palisade's Docker network and to nobody else, and the lines that take them away. CrowdSec's own settings stay. With SELinux they also switch on `systemd_socket_proxyd_bind_any` and `systemd_socket_proxyd_connect_any`; the undo names the command that switches them off again, if nothing else needs them.
  - Through these units everything on Palisade's Docker network looks like `127.0.0.1` to CrowdSec, which always counts that address among its `trusted_ips`. Each call still needs a machine's or bouncer's credentials.
  - A compose network that is made anew can get another address. Palisade then can't reach CrowdSec, and the saved address doesn't follow: press **Disconnect**, run the lines the page shows now, and connect again.
- Leave `listen_uri` alone for this. On `0.0.0.0` every network reaches CrowdSec's API until a firewall stops it, and on Docker's gateway CrowdSec doesn't start again, because its own engine and bouncers use `127.0.0.1`.
- CrowdSec on another machine: first let only Palisade's address through to port 8080 in that machine's firewall, then set `api.server.listen_uri` to `0.0.0.0:8080` in `/etc/crowdsec/config.yaml.local` there and restart CrowdSec. Palisade can't see whether that port is open to others. Use HTTPS if the way crosses a network you don't trust.
- After disconnecting, delete the machine in CrowdSec too: `sudo cscli machines delete <name>`.

**Link CrowdSec's machines to hosts.** Palisade alerts when several sensors see something on one host within an hour. CrowdSec names its machines itself, by default with a long random name, so Palisade can't tell which host one is. On **CrowdSec > Overview**, under **Machines and hosts**, an admin picks the host for each. A machine with a host's exact name needs no link, and a link wins over a name. The link stays when the host is renamed and goes when it is deleted. Bans that Palisade itself adds and blocklists never count, as no machine saw them. CrowdSec's alerts are still not part of a case.

The variables below do the same without the UI. When `CROWDSEC_LAPI_URL` is set it wins, and the page only tests that connection.

| Variable | Default | Purpose |
|---|---|---|
| `CROWDSEC_LAPI_URL` | unset | Local API, e.g. `http://crowdsec:8080`; turns on the CrowdSec pages. Wins over a connection made in the UI |
| `CROWDSEC_MACHINE_ID` | `palisade` | Watcher (machine) name Palisade signs in with |
| `CROWDSEC_PASSWORD(_FILE)` | unset | That watcher's password |
| `CROWDSEC_CA_FILE` | unset | Extra CA for an https LAPI |
| `CROWDSEC_INCLUDE_CAPI` | `false` | Also show the community blocklist (large) |
| `CROWDSEC_READ_ONLY` | `true` | Also for a connection made in the UI. Hide the ban and unban buttons, even with Advanced features on. Set `false` to opt in; each ban and unban then needs a fresh passkey |
| `CROWDSEC_LOOKBACK_HOURS` | `168` | Hours of alerts kept in memory (nothing is stored in the database) |

`docker-compose.full.yml` sets this up for you: a one-shot `secrets-init` service writes a random password into a volume, and the CrowdSec container registers the watcher `palisade` with it on every start (its `AGENT_USERNAME` and `AGENT_PASSWORD` variables). To connect a CrowdSec you already run without the UI, make a password file with `openssl rand -hex 24 > crowdsec_password`, mount it into your CrowdSec container and set `AGENT_USERNAME=palisade` and `AGENT_PASSWORD` from it there (see the `crowdsec` service in `docker-compose.full.yml`), or on a host install run `sudo cscli machines add palisade --password "$(cat crowdsec_password)" -f /dev/null` once (`-f /dev/null` keeps cscli from printing or overwriting credentials), then `sudo chown 10001 crowdsec_password` and point `CROWDSEC_PASSWORD_FILE` at it.

Adding and removing decisions is an [Advanced feature](#advanced-features); with it off, the CrowdSec pages are read-only. Palisade refreshes every minute and re-reads the whole window hourly. Bans are sent the way `cscli decisions add` sends them, so every bouncer applies them. Deleting alerts needs CrowdSec's `trusted_ips`, so Palisade doesn't offer it. A LAPI that stops answering is logged (`crowdsec.lapi_down`) and notified, and so is its recovery.

## Managed host checks and firewall

Docker alone covers scans, canaries, CrowdSec and reading reports. Managed AIDE and rkhunter and the Firewall page also need a one-time setup on each host.

**Setup > Set up this server** makes one script that does all of it on the machine Palisade itself runs on; for other machines use [Set up a host](#agents). It holds no secret, first lists every change, and waits for Enter (`--plan` only shows the list, `--yes` skips the question). What to know:

- **What it checks first.** It finds the running Palisade container by what it runs (use `--container=NAME` if there are several) and stops if that container is unhealthy, if it does not run as uid 10001, or if a newer Palisade image is already on the host, since starting it again would then also update it.
- **Your compose file is never changed.** The script finds it through the labels Docker Compose puts on the container and writes a second file next to it: `docker-compose.override.yml`, which Compose reads by itself, or `docker-compose.palisade-host.yml` if you start Palisade with `-f` or have an override file already. In that second case it prints the command to use from now on; without its file at the end, the added lines are gone. Mounts you added yourself are left out.
- **Backup and way back.** It runs `palisade backup` and stops if that fails (a PostgreSQL or MySQL database is not copied; nothing in it changes). Then it starts only Palisade's container again, with the image it already runs. If that is not healthy within 2 minutes, or the script is cut off, its file is taken away and Palisade starts as before; `/opt/palisade-server/failed-start.log` keeps the container's last words.
- **Portainer, Arcane and others** often keep the compose file to themselves. The script then sets up the host, leaves the container alone and shows the lines to add to the stack.
- **AIDE** leaves out the same folders as on [an agent's host](#agents), and the ones Palisade mounts to scan.
- **Uninstall:** `sudo /opt/palisade-server/uninstall.sh` (`--plan` shows what it would do). It deletes the added file, starts Palisade without it, and removes the host units. If an agent on the same host needs them, they stay, and so do the settings of the other tools; run it again once that agent is gone. AIDE's baseline and installed packages stay. Lines you added by hand are yours to remove.

By hand, the image sets the host up itself:

```sh
docker run --rm --user 0 --security-opt apparmor=unconfined -v /:/host ghcr.io/keyxmakerx/palisade:latest host-setup
```

It adds a `palisade` user with the containers' uid (10001, or `--uid`), the units `palisade-aide-check`, `palisade-aide-accept`, `palisade-aide-accept-updates`, `palisade-rkhunter-check`, `palisade-rkhunter-propupd`, `palisade-firewall-snapshot`, `palisade-firewall-apply`, `palisade-firewall-remove`, `palisade-firewall-ban`, `palisade-timer-set`, `palisade-packages-check`, `palisade-drift-check` and `palisade-mirror-facts` (each one fixed script, read-only system, no network, few capabilities), daily timers, `/var/lib/palisade/firewall` and `/var/lib/palisade/timers`, and a polkit rule that lets `palisade` start those units and switch the two timers, and nothing else. It refuses hosts with polkit older than 0.106, which then stay on report reading, and ends with a note for anything else the host lacks (AIDE, rkhunter, nftables). Hosts set up before this release need `host-setup` again. That includes hosts that already have the `palisade-firewall-*` units: their start limit and shared folder were fixed, and the Firewall page warns while a host still has the old ones. On hosts set up before the rename to Palisade, it first removes the old `clamv-*` units, timers, scripts and polkit rule, and renames the old `clamv` user to `palisade` with the same uid by running the host's own `usermod` and `groupmod` (stop Palisade's containers first; usermod refuses while the user runs processes). It touches only files that still carry one of the old project's exact header lines. The old firewall rules (the `inet clamv` table and the old project's ufw and firewalld rules) stay in place, with the old `clamv-firewall-remove` unit and its scripts, so an upgrade never opens a port; `host-setup --remove-legacy-firewall` (or `install.sh --remove-legacy-firewall`) runs that unit, and deletes it only once it succeeded. Then apply your plan again from the Firewall page if you used one. `/var/lib/clamv` is left for you to remove. `host-setup --remove` takes it away again. Without Docker, `sudo examples/host-checks/install.sh` does the same. AIDE and rkhunter themselves are host packages.

Then mount `/run/dbus/system_bus_socket` read-only and `/var/lib/palisade/firewall` and `/var/lib/palisade/timers` read-write into the Palisade or agent container, and add `apparmor=palisade-container` to its `security_opt`. Ubuntu's D-Bus asks AppArmor about each caller, and Docker's default profile (`docker-default`) is refused. `host-setup` itself needs `apparmor=unconfined` for the one time it runs. The container keeps its other limits (no root, no capabilities, `no-new-privileges`, read-only), polkit still decides what it may start, and hosts without AppArmor ignore the option. Containers that do not mount the socket do not need it. On an SELinux host, Docker's own packages leave SELinux labels off and nothing more is needed; if you turned them on (`selinux-enabled`), add `label=disable` the same way, to `host-setup` and to that container. The Integrity page then sets each timer's daily time (HH:MM, or empty for a random time). Reports still reach Palisade through `AIDE_LOG` and `RKHUNTER_LOG`; the managed units write theirs to `/var/log/palisade` (mount it read-only), and the newest report counts.

**The AppArmor profile.** `host-setup` installs `/etc/apparmor.d/palisade-container`, loads it, and names the value to use at the end. Like Docker's own profile it keeps the container away from the kernel's settings and from mounting. Beyond that, a container under it can start no program but Palisade itself, not even one written into its data folder, and on the system bus it can only ask systemd to look up, start and stop units. What to know:

- Docker refuses to start a container whose profile is not loaded. So run `host-setup` first, and take the line out of your compose file before `host-setup --remove`. That command keeps the profile while a running container uses it.
- `apparmor.service` loads the profile again at each boot. Where AppArmor is off, that service is not enabled, or loading fails, `host-setup` installs no profile and says to use `apparmor=unconfined`, which works as before. The setup scripts choose by themselves.
- Coming from `apparmor=unconfined`: run `host-setup` again, change the line, and recreate the container. Leaving it as it is also works.
- `host-setup --remove` keeps the profile while a running container uses it. It does not notice a stopped one that names it, and Docker could not start that one again: change its line first.
- If something is refused, `sudo journalctl -k | grep palisade-container` names it. `apparmor=unconfined` is the way round it.

**Hidden processes.** rkhunter finds processes hidden from `ps` only with `unhide` installed and its `hidden_procs` test on, which most distributions ship off. The agent installer does both (it adds a marked `DISABLE_TESTS` line to `/etc/rkhunter.conf.local`) and turns Debian's `APT_AUTOGEN` off; `host-setup` names `unhide` when it is missing.

**Drift.** `palisade-drift-check` runs every four hours once you switch its timer on, and writes `/var/log/palisade/drift.txt`. It reads accounts (and any uid 0 account besides root), members of sudo, wheel and docker, each SSH key line, the hashes of sudoers, sshd, PAM, cron, `ld.so.preload` and local systemd units (those under `/run` too, which AIDE does not watch on Rocky and other RPM distros), packaged units by name, SUID and SGID programs (on the system's own file systems, without Docker's and other image stores; other mounts are left out, so a NAS's data volumes are not walked), kernel modules, promiscuous interfaces, listening ports with their process, ufw's service against its own `ENABLED` setting, and each container's image, mounts, privileged mode, Docker socket and whether it still matches its compose file (`docker compose config --hash`). The server keeps the first report as the host's baseline and names what already looks risky in it (privileged containers, the Docker socket, ports open on every address, a ufw that is off while its service runs, as on every fresh Ubuntu). After that, each change since the baseline is a finding on Host Checks. Only high-risk ones alert: a new uid 0 account, a new or changed SSH key, a sudo rule or sudo/wheel member, a privileged container or one with the Docker socket, a new listener on every address, and a host firewall (ufw or firewalld) that was on and is off now. Each alerts once, and later runs that still have it store it quietly. **Accept current state** (with a passkey) runs a fresh check and makes it the baseline. A module that `/sys` lists but `/proc/modules` hides, `ld.so.preload`, an extra uid 0 account, and a container that no longer matches its compose file are findings on every run until they are fixed. A report over 1 MiB is compared up to that size, and says so in an alert. A compose file that takes values from your shell's environment, not from `.env`, can look changed here.

**Checked against the distro.** The package check trusts the host's own package database, and a careful attacker rewrites that too. **Check against the distro** on Host Checks, which also runs by itself after an AIDE or rkhunter alert (at most every 6 hours per host), compares key programs from outside the host. `palisade-mirror-facts` names the package, version and MD5 of `sshd`, `sudo`, `su`, `login`, shells, `ps`, `ls`, `ss`, `systemd`, `pam_unix.so` and similar programs. The server then fetches those packages from the distro's own archive over HTTPS and compares. It uses `deb.debian.org`, `security.debian.org` and `snapshot.debian.org` for Debian, and `archive.ubuntu.com`, `security.ubuntu.com`, `ports.ubuntu.com` and Launchpad for Ubuntu, and follows no redirect elsewhere. It reads only each package's control part, a few kilobytes. A program that differs, or a host database that holds a rewritten hash, is an alert. Packages from other repositories (Docker's, for example) are named as not fetched. Debian, Ubuntu and their derivatives are compared; other hosts are not yet. The server needs outbound HTTPS to those hosts, or `MIRROR_CHECK=false`.

**Package check.** `palisade-packages-check` runs `dpkg --verify` or `rpm -Va` on a daily timer you switch on from Host Checks, with no network and a read-only system, and writes `/var/log/palisade/packages.log`. A packaged file whose bytes differ from its package's hash (a swapped `sshd` or `sudo`) and a missing program in a `bin` or `sbin` folder are findings. Links to programs and libraries are checked as well: rpm keeps their targets and reports any change. dpkg keeps none, so on Debian and Ubuntu the check names a link that is now a file, and a link that ends at something no package installed. It can't tell a link that points to another packaged file instead; AIDE reports that one. Changed config files are left to AIDE. The package database lives on the host too, so this catches a swapped binary, not an attacker who also rewrote the package database.

**System updates.** An update changes thousands of files, and among them one that isn't from the update is easy to miss. After each AIDE run that found changes, `aide-updates` sorts them, and Host Checks shows the result:

- **From updated packages:** the file's hash matches its package, and the package was installed or updated after the baseline was made. The host's own package database is the first source of those hashes. On Debian and Ubuntu the server also fetches each updated package from the distribution's archive (as in *Checked against the distro*) and compares its whole list of hashes with the host's. Each package says which of the two it rests on. RPM packages, and packages from other repositories, rest on the host alone.
- **Came with an update, but no package hash proves it:** config files as shipped, links, the package manager's records, `initrd` images, compiled Python files, new programs with extra rights (set-uid, capabilities) or files that don't belong to root, files written again with the same contents. These are listed for you to look at.
- **Not from an update:** everything else, with the reason: a program that isn't what its package installed, a changed owner or mode (even where the contents match), a file no updated package holds, an edited config file. An AIDE without the fix for CVE-2025-54389 prints a line break in a file name as it is, so a specially made name could hide other changes. Where the list doesn't match AIDE's own counts, or such a name is found, that is listed here too.

**Accept these updates** (with a passkey, every time) is offered only when the last group is empty and no package's hashes differ from the distribution's. The host then checks everything again, and makes it the baseline only if it finds exactly the updates you saw. Otherwise it keeps the old baseline and shows what it found. Nothing is accepted by itself. The files are still read by the host: a rootkit with kernel access can lie about them.

Files that change by themselves would keep the last group from ever being empty, so AIDE watches less of them, in Palisade's own runs only:

- **Owner, mode and ACL, and new files:** package lists and caches, the logs of auditd, CrowdSec, sysstat, unattended-upgrades, cloud-init and Azure's agent, systemd's note of when each timer last ran, files that hold a process id.
- **The same and the contents, but not the time:** what each boot writes again under `/run` (cloud-init, netplan, systemd's generators, udev rules) and `/var/lib/cloud`. Folders, sockets and pipes there count by owner, mode and ACL.
- **Nothing:** login greetings, load statistics, downloaded `.deb` files, older logs of auditd, CrowdSec and the boot, udev's notes about devices, systemd's list of who holds back a shutdown, `/tmp`.

These are for Debian and Ubuntu, except the parts about Palisade, auditd, CrowdSec and `/tmp`. On RPM distros AIDE's config does not watch most of these places to begin with.

If AIDE keeps naming a log of your own, add that file to `/etc/palisade/aide-exclude` (one full path per line, folder or file) and accept the change once. AIDE then no longer looks at that file at all; its rotated copies need lines of their own.

**Baselines kept off the host.** After each run, the check units add one line with the SHA-256 of AIDE's database or rkhunter's `rkhunter.dat`. The server stores that hash per host the first time it sees one. If a later run names a different hash and nobody accepted a new baseline in Palisade (with a passkey) during the 48 hours before, the run becomes an alert ("baseline replaced outside Palisade"), and it stays an alert on every run until you accept a baseline here. Each pin and each replacement is an audit row, so a forwarded audit log keeps a copy off this server too. Run `aide --update` and `rkhunter --propupd` only from Palisade, and leave rkhunter's `APT_AUTOGEN` and AIDE's `COPYNEWDB` off, or each package upgrade looks like tampering. This makes a quiet baseline swap visible. It cannot stop a rootkit with kernel access from lying about what the host reads.

The firewall plan only narrows: each rule lets the listed networks reach a port and drops everyone else. On a host running ufw, Palisade adds rules commented `palisade` above the host's own; with firewalld, rich rules in the default zone, saved once confirmed; otherwise its own `inet palisade` table at priority -5, after established traffic and loopback. It removes only what it added. Ports published by Docker go through Docker's own chains first and are best limited in compose. Palisade refuses a plan that closes SSH to everyone or blocks its own port for your address, and iptables-legacy rules, which nftables cannot override, are flagged.

On this server, an apply rolls back after 90 s unless your browser can still reach Palisade over a new connection. On an agent's host that rollback does not protect you: the agent confirms over its own outgoing connection, which inbound rules never block, so a plan that locks you out of SSH stays until you remove it. The agent therefore checks each plan itself. It refuses a plan that closes, to everyone, a port its sshd listens on, and any plan that touches a port in `AGENT_FIREWALL_PROTECT`. It reads `/etc/ssh/sshd_config` the way sshd does: every `Port` (22 if none), the port of each `ListenAddress host:port`, keywords in any case, `Port=2222`, quoted values and `Include` files; `Match` blocks are skipped. If it cannot read `sshd_config` and `AGENT_FIREWALL_PROTECT` is not set, it refuses every plan (`FIREWALL_NO_SSHD`) rather than guess. An agent in a container sees only its own `/etc/ssh`: mount the host's `sshd_config` and `sshd_config.d` read-only (the compose from Hosts > Agents does this when firewall is allowed; not the whole folder, which holds host keys), or set `AGENT_FIREWALL_PROTECT` (22 stays guarded too).

**Docker-published ports.** Docker forwards traffic for a published port (`ports: - 8080:80`) to the container before the input rules see it, so on a Docker host most ports are out of the plan's reach. The Listening ports list marks each such port **not covered (Docker)**. Tick *Also filter traffic Docker forwards* on a rule to cover it: Palisade then adds a `forward` chain to its own `inet palisade` table that lets the listed networks reach the published port and drops the rest, matching only connections Docker DNATed (`ct status dnat`) by the port they were sent to, so containers' own outgoing connections are never touched. Docker's chains, `DOCKER-USER` included, are left alone. This needs plain nftables on the host: with ufw or firewalld the apply is refused. It has the same safety net as any plan: checked in an empty network namespace, rolled back after 90 s unless confirmed, and applied with a passkey. Hosts set up before this change refuse such a plan until `host-setup` is run again.

### Advanced features

Changing the firewall plan, applying it and removing Palisade's table, on this server and on agents, need **Advanced features** (`ADVANCED_FEATURES`, or Settings). It is off by default. With it off, the Firewall page still shows each host's rules and the saved plan, read-only, and those actions are refused (HTTP 403 naming the switch). Rules already loaded on a host stay as they are; a plan waiting to be confirmed still gets its confirmation. If you already use the firewall, turn the switch on after upgrading.

## Detection states

Each detection is **open** until an operator or admin acknowledges it, resolves it or marks it as a false positive, with an optional note. **Detections > Needs attention** lists the open ones. States are for people: they never touch the file, and never silence an alert or stop `QUARANTINE_AUTO`.

A nightly scan reports a file that is still there every night. Palisade ties those reports together by host, path and signature:

| The last report was | A new report of the same file is |
| --- | --- |
| acknowledged | acknowledged, with the same note |
| resolved | open: it is back |
| false positive | false positive if the SHA-256 is known and equal, otherwise acknowledged |
| any of these, but the SHA-256 differs | open |

Uploads and app scans only have a file name, so they need an equal SHA-256. Giving a report a state also closes its older open repeats. A file moved into quarantine has its detections resolved.

Tick rows to change several at once, or change every match of the filters (up to 2000 at a time). Admins can also quarantine the ticked files.

## Quarantine

Off until `QUARANTINE_DIR` is set (on the server, or on an agent that also allows `quarantine`). An admin then moves a detection there from **Detections**: clamd must still find the file infected, and the scan root must be mounted read-write. The copy is kept read-only with its SHA-256. Restore (to the original path, never over a file) and delete each need a passkey. `QUARANTINE_AUTO=true` moves every new detection automatically. Each step is logged and audited.

`QUARANTINE_NEVER` lists folders quarantine never moves files out of, whatever the verdict, e.g. `QUARANTINE_NEVER=/scan/photos,/scan/drive` (paths as the container sees them; a relative entry stops the start). Detections there show **protected** instead of a quarantine button and can only be given a state; recover such files from a backup rather than removing them. `QUARANTINE_AUTO` skips them too. The server's list is checked for every host's detections by path; an agent checks its own `QUARANTINE_NEVER` again, on the resolved path, so a link inside a scan root can't lead into a protected folder.

`QUARANTINE_MAX_FILE_MB` (default 1024) is the largest file moved, and `QUARANTINE_MIN_FREE_MB` (default 1024) is the space that must stay free where `QUARANTINE_DIR` is after the copy. A file over either limit is reported and left in place, so quarantine can't fill the disk the database lives on. `QUARANTINE_AUTO` moves at most 100 detections per job and logs `quarantine.auto_capped` when it stops. Quarantine the rest from the job's page.

## Agents

Set these on the agent host. Setup steps, including enrollment codes and hosts without Docker, are in [Agents](AGENTS.md).

**Set up a host** (Hosts > Agents) builds these settings and the compose file for you, inside a script that also installs the extras ticked. The script is kept in memory only, works once through `/install/<code>` or the admin's download, and expires after 30 minutes. Each fetch is audited as `AGENT_INSTALL_FETCH`. It carries a one-use enrollment code (made like any code, after *Confirm it's you*, and valid for 4 hours so slow installs finish), never a token; the agent swaps it for its own token on first start and keeps its state in `/opt/palisade-agent/state`. Run again with *update this agent* ticked to change what an enrolled host runs: that script carries no credential at all.

The script first lists what it will do, then waits for Enter (`--yes` skips the question, `--plan` only shows the list; with the one-time link that uses the link up). Without a terminal it goes ahead. What to know:

- **What scans its files.** *Its own ClamAV* needs about 1.5 GB of free memory; the script checks and stops if there is less, unless you add `--ignore-memory`. ClamAV then reloads its signatures in place (`ConcurrentDatabaseReload no`), which halves its peak and makes scans wait for some seconds. *This server's scanner* is [relay mode](AGENTS.md#agents-without-their-own-clamd-relay-mode): nothing is scanned until you click **Allow relay**, and the agent, which is not root in its container, reports files only root can read as not scanned. *Host checks only* scans nothing; see `AGENT_ALLOW` below.
- **AIDE** leaves out `/home`, `/srv` (often app data, also on the system disk), the folders to scan, canary folders, other mounted disks, and Docker's, containerd's and other container or VM folders, so it does not read whole data disks. The script shows the list and lets you add (`/data/media`) or take out (`-/home`) folders. It lives in `/etc/palisade/aide-exclude`. AIDE sees no change inside these folders; the drift check still covers every user's SSH keys. That goes for changed programs and web pages below `/srv` too: the malware scan covers that folder if it is one of the folders to scan, and `-/srv` keeps AIDE watching it. Files in `/tmp` and what containers change under `/run` are left out as well, and logs and folders written to all day by Palisade, auditd and CrowdSec are watched for owner, mode and ACL only. The rest of `/run` is watched on Debian and Ubuntu. On Rocky and other RPM distros AIDE's own config leaves out all of `/run`, so only the drift check names a systemd unit put there. Before it reads the disk, and again in the finished database, the script checks that the folders really are left out; if one is not, that baseline is thrown away and AIDE stays without one.
- **A baseline that is already there** stays, unless you tick *build a new baseline* or press `r`. The old one is kept beside it as `aide.db.old`. Palisade reports the new one as replaced outside it until you accept it on Host Checks.
- **Daily checks.** Palisade's own timers are switched on so that they survive a reboot (a timer switched on in the UI runs until the next one). Debian's and Ubuntu's `dailyaidecheck.timer` is switched off, because it reads the whole disk and does not know the list.
- **Uninstall:** `sudo /opt/palisade-agent/uninstall.sh` (`--plan` shows what it would do). It removes the containers, Palisade's units and firewall rules, and the agent's folder, and gives the distribution's AIDE timer back if AIDE was there first. It keeps quarantined files, AIDE's baseline and installed packages, which it lists. If a Palisade server on the same host needs them, the units, `dailyaidecheck.timer` (still off), the access to the audit log and rkhunter's and Falco's settings stay; the script lists them, and run again once that server is gone it takes them too.

| Variable | Purpose |
|---|---|
| `AGENT_SERVER_URL` | The server, as the agent host reaches it; must be `https://` |
| `AGENT_TOKEN(_FILE)` | The agent's token |
| `AGENT_SERVER_FINGERPRINT` | SHA-256 of the server certificate (logged at server start); trust exactly that certificate, plus the keys the server names over a connection it checked (kept in `DATA_DIR/server_pins.json`; see [AGENTS.md](AGENTS.md#changing-the-servers-key)) |
| `AGENT_SERVER_FINGERPRINT_FILE` | A file holding that SHA-256 instead; wins over `AGENT_SERVER_FINGERPRINT`. Enrollment writes it. A missing file counts as unset |
| `AGENT_CA_FILE` | Or: a PEM CA bundle for the server certificate |
| `AGENT_ENROLL_CODE_FILE` | A file with an enrollment code. When `AGENT_TOKEN_FILE` is missing or empty, the agent enrolls on start, writes its token there (mode 0600), then deletes the code file if it can |
| `AGENT_NAME` | The name asked for when enrolling (default: the code's name, else the host name) |
| `AGENT_ALLOW_PLAINTEXT` | `true` accepts an `http://` server URL (token and results unencrypted); only for a private VPN or mesh |
| `AGENT_QUEUE_DIR` | Writable folder that keeps unsent results, how far Falco's log was read, and which files a schedule [found clean](#skipping-unchanged-files), across agent restarts (default: memory, and no files are skipped; up to 5,000 items or 64 MB) |
| `CANARY_DIRS` | Folders where the server may have the agent write decoys; elsewhere a canary is only watched |
| `REALTIME_PATHS` | Folders inside `SCAN_ROOTS` scanned as soon as files are written; results show up as watch jobs on the server |
| `AGENT_ALLOW(_FILE)` | What this host lets the server ask for: `scan`, `canaries`, `checks`, `timers`, `baseline`, `firewall`, `quarantine` or `all` (default `scan,canaries,checks`); set only on the agent host. Without `scan`, `SCAN_ROOTS` may be left out: the host then runs host checks only |
| `AGENT_FIREWALL_PROTECT` | Comma-separated ports a firewall plan may never restrict on this host, besides the SSH port read from `sshd_config`; a plan that does fails with `FIREWALL_PROTECTED`. Set it when the agent cannot read `sshd_config`, or every plan fails with `FIREWALL_NO_SSHD` |
| `AUTOBLOCK` | Automatic blocks from the server's response engine this host applies: `off` (default), `local` (trips of decoys on this host) or `fleet` (also fleet-wide ones). Set only on the agent host ([details](RESPONSE-ENGINE.md#agent-hosts)) |
| `AUTOBLOCK_PROTECT` | Comma-separated addresses and ranges this host never blocks automatically, whatever the server says |
| `UPDATES_CHECK_MINUTES` | How often this host checks its pending OS updates, read-only (default `60`; `0` turns it off). Also applies to the server itself ([details](AGENTS.md#pending-os-updates)) |
| `AGENT_RELAY` | `true` for a host without clamd: files are sent over HTTPS to the server's clamd once an admin allows it ([relay mode](AGENTS.md#agents-without-their-own-clamd-relay-mode)); needs an `https://` server URL |
| `AGENT_TRUSTED_KEYS_FILE` | Approvers' public keys (passkeys and offline Ed25519 keys). With it, risky jobs run only with an approval one of them signed ([signed jobs](AGENTS.md#signed-jobs)). Unset: off |
| `AGENT_REQUIRE_SIGNED` | Which `AGENT_ALLOW` actions need a signed approval (default `timers,baseline,firewall,quarantine`; add `scan` or `checks` to cover those too). Needs `AGENT_TRUSTED_KEYS_FILE` |
| `AGENT_APPROVAL_ORIGIN` | The address users open Palisade at, like `https://palisade.example.com`; passkey approvals must come from it. Needed when the keys file lists a passkey |

`UPDATES_SECURITY_WARN_DAYS` (server, default `7`): Coverage and Protection status warn when a host's security updates, or its package index, are older than this many days.

Relay mode limits, set on the server:

| Variable | Default | Purpose |
|---|---|---|
| `RELAY_MAX_FILE_MB` | `100` | Largest file an agent may relay; larger files are reported as not scanned (`RELAY_TOO_LARGE`). Never above `CLAMD_MAX_STREAM_MB` |
| `RELAY_AGENT_CONCURRENCY` | `2` | Files one agent may relay at once |
| `RELAY_CONCURRENCY` | `4` | Files all agents together may relay at once |
| `RELAY_AGENT_RATE_MB` | `20` | MiB per second one agent may send; `0` is no limit |
| `RELAY_MIN_KBPS` | `64` | Slowest average upload, in KiB per second over 30 s, before a relayed file is dropped (never above `RELAY_AGENT_RATE_MB`) |
| `RELAY_ENDPOINT` | default endpoint | Name of the clamd endpoint relayed files go to |

The agent writes its own JSON line for every job it runs (`agent.action`) or refuses (`agent.action_refused`), and limits each kind per hour (scans 600, canaries and checks 60, timers 20, firewall 6, baseline 4, quarantine 120); a refused or limited job fails with `AGENT_REFUSED` or `AGENT_RATE_LIMITED`. Firewall applies and baseline accepts stay off until that host enables them.

`CLAMD_ENDPOINT`, `SCAN_ROOTS`, `SCAN_CONCURRENCY`, `CLAMD_MAX_STREAM_MB`, `CLAMD_SCAN_TIMEOUT_MINUTES`, `CLAMD_RETRY_MAX_MINUTES` (the agent waits for its own clamd inside the job), `CLAMD_CONF_FILE` (its `ExcludePath` rules), `CLAMD_MAX_FILE_MB`, `CANARY_FILES`, `QUARANTINE_DIR`, `QUARANTINE_NEVER`, `QUARANTINE_MAX_FILE_MB`, `QUARANTINE_MIN_FREE_MB`, `WATCH_REALTIME` and `LOG_*` apply to the agent as they do to the server. Changing `TLS_SELF_SIGNED_NAMES` makes a new certificate; the server logs `tls.cert_replaced` and Hosts > Agents shows the new fingerprint every agent needs. Prometheus gets `clamav_agent_up`, `clamav_agent_last_seen_timestamp`, `clamav_agent_jobs_queued` and friends, one series per agent.

## Shared clamd for apps

Self-hosted apps (Nextcloud, mailcow, Paperless, Immich, anything with a clamd setting) can use Palisade as their clamd. Palisade passes each file on to clamd, gives the app clamd's answer, and keeps one row per scan: app, time, size, verdict, signature and duration. It never keeps the file. Each app is added in **Scanners > Apps** with the addresses or networks it connects from; every other address is refused. Settings for each app: [Apps](APPS.md).

| Variable | Default | Purpose |
|---|---|---|
| `APP_CLAMD_LISTEN` | off | Address for the clamd-protocol listener, e.g. `0.0.0.0:3310`. Keep it on a private network; never publish it to the internet |
| `APP_CLAMD_MAX_CONNECTIONS` | `32` | Connections from all apps together; more are closed at once |
| `APP_CLAMD_ENDPOINT` | default endpoint | Name of the clamd endpoint app files go to |
| `APP_CLAMD_SILENT_DAYS` | `7` | Days without a request before an app shows as silent (a warning, never a failure); `0` never warns |

Each app also has its own largest file (never above `CLAMD_MAX_STREAM_MB`), requests per minute and connections at once, set on its row. App scan rows follow `JOB_RETENTION_DAYS`; rows with a detection follow `DETECTION_RETENTION_DAYS`. Prometheus gets `clamav_app_scans_total{app,verdict}`, `clamav_app_scan_bytes_total{app}`, `clamav_app_refused_total{reason}` and `clamav_app_listener_up`; app scans also count in `clamav_scans_total{type="app"}`.

## Extra signatures

Third-party and your own signature sets for clamd (Sanesecurity, URLhaus, `.ndb`, YARA), with false-positive counts per rule. Off until `SIGNATURES_DIR` is set. Setup, including the shared volume and the clamav group: [Extra signatures](SIGNATURES.md).

| Variable | Default | Purpose |
|---|---|---|
| `SIGNATURES_DIR` | off | clamd's database folder as Palisade sees it (the shared `clamav-db` volume). Palisade writes only `palisade-*` files there |
| `SIGNATURES_ENDPOINT` | default endpoint | Name of the clamd endpoint that reads `SIGNATURES_DIR`; Palisade reloads it and checks that it loaded the sets |
| `SIGNATURES_MAX_MB` | `32` | Largest signature file downloaded or uploaded, in MiB (1 to 256) |
| `SIGNATURES_UPDATE_HOURS` | `24` | Hours between downloads of each URL set (1 to 168); a failed download is tried again after an hour |
| `SIGNATURES_STALE_DAYS` | `3` | Days a set may fail to update before Protection status warns (1 to 90) |
| `SIGNATURES_RELOAD_SECS` | `300` | Seconds clamd may take to load a change before Palisade puts the last good sets back (10 to 3600) |
| `AGENT_SIGNATURES_DIR` | off | On an agent host: its clamd's database folder. The agent then installs the sets enabled on the server. Ignored with `AGENT_RELAY` |

Sets are kept checked in `DATA_DIR/signatures`; the last set clamd confirmed is kept in `DATA_DIR/signatures/good`.

## Metrics

`METRICS_TOKEN(_FILE)` (16+ characters) enables `/metrics` and `/actuator/prometheus`, read with `Authorization: Bearer <token>`. Without a token both return 404. See `dashboards/prometheus.yml.example`. `docker-compose.full.yml` generates the token into the `palisade-secrets` volume; mount that volume into Prometheus and use the file as its `bearer_token_file`.

## Audit log

Every audit event is chained to the one before it with SHA-256 and checked daily; a break raises `health.audit_chain_broken` (see [SECURITY.md](SECURITY.md#tamper-evident-audit-log)). Forwarding sends each event, with its hash, to a log server as it is written:

| Variable | Default | Purpose |
|---|---|---|
| `AUDIT_SYSLOG_URL` | unset | Syslog (RFC 5424, facility authpriv): `udp://host:514`, `tcp://host:514` or `tls://host:6514` |
| `AUDIT_SYSLOG_CA_FILE` | unset | PEM CA for `tls://`; when set, only this CA is trusted, else the public roots |
| `AUDIT_OTLP_URL` | unset | OTLP/HTTP collector, e.g. `https://otel:4318` (`/v1/logs` is added to a bare address); JSON encoding |
| `AUDIT_OTLP_TOKEN_FILE` | unset | File holding a bearer token for the collector |

They are set in the environment only. A bad value stops the start with the variable's name. OTLP goes through the alert address checks: a collector on a private address needs `WEBHOOK_ALLOWED_CIDRS` (or `WEBHOOK_ALLOW_PRIVATE`). Each destination queues up to 1,000 events; when it is full, new events are not forwarded (they stay in the database) and `clamav_audit_forward_dropped_total{sink,reason}` counts them. Sending retries 6 times with backoff, then drops the batch. Forwarding never slows a request down. **Activity > Audit log** shows what was sent, waiting and dropped.

Syslog messages carry `id`, `seq`, `action`, `outcome`, `hash` and `prev` as structured data (`palisade@32473`) and the whole row as JSON. TCP and TLS use octet counting (RFC 6587). After each verification and each retention checkpoint, an `audit-head` or `audit-checkpoint` message carries the chain head. OTLP log records carry the same fields as `audit.*` attributes. Metrics: `clamav_audit_forward_sent_total`, `clamav_audit_forward_queued`, `clamav_audit_chain_ok` (1 intact, 0 broken, -1 not checked yet).

## OIDC single sign-on

| Variable | Purpose |
|---|---|
| `OIDC_ISSUER` | Issuer URL (discovery is used) |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET(_FILE)` | Client credentials |
| `OIDC_REDIRECT_URI` | Must end in `/login/oauth2/code/clamav` |
| `OIDC_ADMIN_GROUPS`, `OIDC_OPERATOR_GROUPS`, `OIDC_VIEWER_GROUPS` | Comma-separated; a user in none of them cannot sign in |
| `OIDC_GROUPS_CLAIM` | Default `groups`; dotted paths like `realm_access.roles` work |
| `OIDC_SCOPES`, `OIDC_BUTTON_LABEL`, `OIDC_CA_FILE`, `OIDC_PROVIDER_LOGOUT` | Optional |

## LDAP

| Variable | Purpose |
|---|---|
| `LDAP_URL` | `ldaps://` URL, or `ldap://` with `LDAP_STARTTLS=true`; plain LDAP is refused |
| `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD(_FILE)` | Service account used to find the user |
| `LDAP_USER_BASE`, `LDAP_USER_FILTER` | Search base and filter (`{username}` is escaped) |
| `LDAP_ADMIN_GROUPS`, `LDAP_OPERATOR_GROUPS`, `LDAP_VIEWER_GROUPS` | Group DNs or names; no group means no access. Use full DNs: a short name matches that group in any OU |
| `LDAP_GROUP_ATTRIBUTE`, `LDAP_CA_FILE` | Optional |

## Settings page

**Settings** (Admin) changes these without a restart. A saved value applies at once: running scans finish, and the next page, scan, check or alert uses it. A second server on the same database follows within 30 seconds. An environment variable or flag always wins and locks its field. Each change is audited as `SETTINGS_UPDATE` with the old and the new value.

| Section | Settings |
|---|---|
| Scanning | `SCAN_CONCURRENCY`, `UPLOAD_MAX_FILES`, `CLAMD_MAX_STREAM_MB`, `WATCH_POLL_SECS`, `CLAMD_SCAN_TIMEOUT_MINUTES`, `CLAMD_RETRY_MAX_MINUTES`, `SCHEDULE_TZ`, `SIGNATURES_UPDATE_HOURS` |
| History | `JOB_RETENTION_DAYS`, `AUDIT_RETENTION_DAYS`, `DETECTION_RETENTION_DAYS` |
| Notifications | `WEBHOOK_EVENTS`, `WEBHOOK_IGNORE_SIGNATURES`, `WEBHOOK_ALLOWED_CIDRS`, `WEBHOOK_ALLOW_PRIVATE`, `HEALTH_ALERT_DELAY_SECS`, `FALCO_MIN_PRIORITY` (this server only) |
| Sessions | `SESSION_IDLE_MINUTES`, `SESSION_MAX_HOURS`, `SSO_SESSION_MINUTES`, `SSO_TOKEN_IDLE_DAYS`, `REQUIRE_ADMIN_2FA`, `COOKIE_SECURE` |
| Cases over the API | `CASES_SHOW_COMMANDS`, `CASES_SHOW_USERS`, `CASES_SHOW_ADDRESSES` |
| System | `REQUEST_TIMEOUT_SECS`, `LOG_LEVEL`, `UPDATE_CHECK` |
| Detections | `HIDE_VIRUSTOTAL_LINKS`, `QUARANTINE_AUTO` |
| Protection status | `MIRROR_CHECK`, `UPDATES_CHECK_MINUTES`, `UPDATES_SECURITY_WARN_DAYS`, `SIGNATURES_STALE_DAYS`, `APP_CLAMD_SILENT_DAYS` |
| Advanced | `ADVANCED_FEATURES` |

Changes that lower protection or delete data ask for your password or code first; [SECURITY.md](SECURITY.md) lists them. A shorter session limit also ends older sessions; a longer one counts from the next sign-in. Secure cookies can't be turned on from a page opened over plain HTTP, because nobody could sign in there again.

Everything else stays in the environment, on purpose: secrets and keys, the listen address, TLS, `TRUSTED_PROXIES`, `PUBLIC_URL` and `ALLOWED_HOSTS`, the database, SSO and LDAP, `SCAN_ROOTS`, `CLAMD_HOST_ALLOWLIST`, `QUARANTINE_DIR`, `QUARANTINE_NEVER` and the quarantine size limits, `CROWDSEC_READ_ONLY`, and whatever an agent host allows. Someone who takes over an admin session should not be able to move those.

## Languages

Each user picks a language under **Account**; otherwise the browser's language is used, then English. The sign-in and error pages follow the browser too. Shipped: English, Українська, Română, Français, Español and Deutsch. To add one, copy `crates/server/i18n/en.json` to `<code>.json`, translate the values and add a line to `LANGS` in `src/i18n.rs`; missing strings show in English, and a test checks every catalog has the same keys as `en.json`. Messages the server builds on the fly are still English.

## Security model

- Runs as UID 10001 in a read-only container with all capabilities dropped. Scan roots should be mounted read-only; the app never writes to them unless quarantine is turned on.
- Path scans resolve symlinks and must stay inside `SCAN_ROOTS`. clamd endpoints are limited to `CLAMD_HOST_ALLOWLIST`.
- Passwords use Argon2id. Second factors: TOTP seeds are encrypted with `SECRET_KEY_FILE`, codes cannot be replayed, recovery codes are hashed and single-use, five wrong codes end the attempt and ten in 15 minutes lock the account's second step, however many times the password is entered. HTTP Basic on the API is refused for accounts with a second factor (use a token). Passkeys require user verification and are checked for origin, relying party, signature and counter. Admins can reset a user's second factors; `reset-admin` clears the admin's. Sessions are server-side with `SameSite=Strict` cookies, CSRF tokens on every form, login rate limiting, and a per-user limit of 30 scans a minute in the UI and API. Sign-in hardening, step-up confirmation and what to do when locked out: [SECURITY.md](SECURITY.md).
- A strict Content-Security-Policy (no inline script or style) and the usual security headers on every response.
- API tokens are stored hashed and shown once. Metrics need a bearer token.
- File names in notifications have bidirectional-override characters replaced, so `cv\u202Efdp.exe` cannot pose as a PDF; Slack text is escaped so names cannot carry mentions or links.
- Webhook delivery pins the resolved address, refuses private and metadata ranges unless allowed, follows no redirects, and never logs the URL.
- OIDC uses PKCE, state and nonce, and only asymmetric signatures. LDAP requires TLS.
- The CrowdSec watcher password is never logged or shown; one made by **Connect CrowdSec** is sealed with `secret.key`. Bans are read-only until `CROWDSEC_READ_ONLY=false`. Then admins add and remove decisions, each with a fresh passkey; their own address, loopback and anything wider than /8 (IPv4) or /32 (IPv6) is refused, checked both before the passkey prompt and again after it.
- Managed host checks never run as root inside Palisade: systemd starts fixed units on a polkit allow-list, the agent refuses any action outside it too, and a baseline change needs a fresh passkey assertion bound to that action and host.
- The firewall units accept only the inside of Palisade's own table: the apply script reads the plan only if Palisade's own user owns the file, accepts only the line shapes Palisade generates (one input chain: listed networks reach a port, everyone else is dropped; no NAT, marks or other hooks), refuses table, ruleset, flush, delete and similar keywords, checks the plan in an empty network namespace where it must create exactly `inet palisade`, keeps the previous table, and restores it after 90 s unless the hash is confirmed. Palisade confirms only once a new connection gets through, and every apply or removal is logged (`firewall.apply`, `firewall.removed`), audited and needs a passkey.
- Agents act only on what their own host allows (`AGENT_ALLOW`), which the server cannot change, and rate-limit each kind of job.
- Quarantine is off by default; it only moves files clamd confirms infected, restores only to the original path, and restore or delete needs a passkey.
- The shared clamd listener for apps is off by default. The clamd protocol has no authentication, so apps are told apart only by their address: anything no app lists gets no answer, path scans (`SCAN`, `MULTISCAN` and the like) are refused, and adding or changing an app needs *Confirm it's you*. See [SECURITY.md](SECURITY.md#shared-clamd-for-apps).
- Agent tokens are stored hashed, can be rotated or disabled, and only reach the agent endpoints. Results from an agent are size-limited and cleaned before they are stored, and each agent may send at most 1200 events a minute.

Report vulnerabilities privately through GitHub security advisories.

## Building and releases

```sh
cargo build --release      # binary at target/release/palisade
cargo test                 # SQLite; set TEST_DATABASE_URLS to also test other databases
docker build -t palisade .
```

CI builds and tests on every push, checks dependencies with `cargo deny` and `govulncheck`, runs CodeQL and Trivy, starts the image once, and publishes `ghcr.io/keyxmakerx/palisade:edge` from `main` (amd64 and arm64) plus a short commit tag for rollback.

Releases: set `version` in `Cargo.toml` and add its CHANGELOG section, merge, then run **Actions → release → Run workflow** from `main` with the version (or push a tag `vX.Y.Z` on that commit yourself). CI checks the tag matches, publishes `:X.Y.Z`, `:X.Y` and `:latest`, and creates the GitHub release that the dashboard's update notice looks for. Compose files stay on `:latest`, which moves only on a release, so a migration merged to `main` never reaches them early. Use `:edge` to follow `main`.

Binaries: CI cross-compiles static musl binaries with `cargo zigbuild` for `x86_64`, `aarch64` and `armv7l`, checks they need no libraries, and starts each one over HTTPS (the ARM ones under qemu-user). The `amd64` and `arm64` images copy these same files (checked against their `.sha256`), so nothing is emulated during the build; `docker build .` still compiles from source for the local platform. Releases carry `palisade-x86_64`, `palisade-aarch64`, `palisade-armv7l`, the `clamctl-*` binaries, their `.sha256` files and SBOMs, `get-palisade.sh`, and a `SHA256SUMS` file; `SHA256SUMS` and each binary have a cosign bundle (`.sigstore.json`). Every other run keeps the binaries as build artifacts. Images on `main` and releases are signed with cosign too; see [Verifying releases](VERIFY.md). To build one yourself: `pip install ziglang cargo-zigbuild`, `rustup target add aarch64-unknown-linux-musl`, then `cargo zigbuild --release --target aarch64-unknown-linux-musl -p palisade`.

Schema changes go in a new numbered file under `crates/server/migrations/<backend>/` with a line in `crates/server/migrations.sha256`; files already on `main` never change (CI refuses it).
