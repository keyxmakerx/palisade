# Changelog

All notable changes to Palisade. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/). Released migrations never change; see `crates/server/migrations.sha256`.

## [Unreleased]

## [0.6.1] - 2026-12-31

To upgrade from 0.6.0:

1. Update the server and the agents. Two tables get new columns (migration 0032). SQLite is backed up first. PostgreSQL, MySQL and MariaDB wait until you have your own backup and set `MIGRATE_WITHOUT_BACKUP` to the number in the log. To go back you need that backup.
2. Schedules you already have still scan every file. To skip unchanged ones, tick the box under **Scan > Schedules > Edit**. The next run is a full scan.
3. If a folder is a mergerfs pool and Palisade runs in a container, mount each disk behind the pool into the Palisade (or agent) container, read-only and at the same path as on the host, such as `/mnt/disk1:/mnt/disk1:ro`. Otherwise everything in the pool is scanned on every run. Don't add the disks to `SCAN_ROOTS`.
4. If your clamd's `MaxFileSize` and `MaxScanSize` are higher than its defaults, as in our `docker-compose.yml`, set `CLAMD_MAX_FILE_MB` to the smaller of the two in the Palisade service (`"1024"` for that file).

`host-setup` has nothing new since 0.5.1. Coming from an older version, follow the steps under 0.6.0 too.

### Added

- Schedules can skip unchanged files, with a full scan every month. The box is ticked for new schedules in the form and on the Protect buttons; schedules you already have keep scanning every file until you tick it under **Edit**. Between full scans, malware in a file that hasn't changed is not found, even when newer signatures know it. Each run shows how many files it scanned and skipped, and the dashboard warns when a full scan is a week late. Palisade finds out by itself, for each folder, whether change times can be trusted: files on ext4, XFS, Btrfs, ZFS and F2FS can be skipped, files in a mergerfs pool only if the disks behind it can be seen, and everything on network shares and other file systems is scanned every time. The Schedules page shows for each folder whether skipping is on and why, and can turn it off there. Files that may be over clamd's limits are always scanned; if you raised clamd's `MaxFileSize`, set `CLAMD_CONF_FILE` or the new `CLAMD_MAX_FILE_MB`. Update agents too: an older one keeps scanning everything. [Details](docs/CONFIGURATION.md#skipping-unchanged-files).
- The API has `skipUnchanged`, `skipOffPaths`, `lastFullScanAt` and `fullScanOverdue` on schedules and `scanMode`, `filesSkipped` and `skipNote` on jobs; `clamctl schedules add` has `--skip-unchanged`, and `schedules list` shows which files each one scans.

### Changed

- This version adds columns to two tables of the database (migration 0032).

## [0.6.0] - 2026-12-30

To upgrade from 0.5.1:

1. Update the server and the agents. The database gets new tables (migrations 0029 to 0031). SQLite is backed up first. PostgreSQL, MySQL and MariaDB wait until you have your own backup and set `MIGRATE_WITHOUT_BACKUP` to the number in the log. To go back you need that backup.
2. If you use CrowdSec, open **CrowdSec > Overview > Machines and hosts** and pick a host for each machine marked "no host".

`host-setup` has nothing new since 0.5.1. Coming from an older version, follow the steps under 0.5.1 too. Alarms from before the upgrade don't become cases.

### Added

- **Activity > Cases** keeps the alarms on one host that belong together, under an id that stays the same through a restart, a renamed agent and activity that lasts for days. A trap, malware, a host check that found changes, a critical Falco alert, a scanner fault or two different sensors within an hour open one. After a quiet day, or a week at most, new alarms start a new case that names the one before. Only a person closes a case, and says what it was and whether the evidence was enough. A case never holds back an alert. Limits per host: 10 new cases a day and 50 different events per sensor and case, where weaker events never take the room of worse ones. A file that was uploaded or passed on by an app is marked as never found on the host.
- Every host has an id made by this server, on its page. Unlike its name it never changes, and unlike the id an agent sends the host can't choose it.
- `GET /api/v1/incidents` and `/incidents/{id}` let a service that explains alarms read cases, with a token of its own (**Users > API tokens > Issue Responder token**, scope `incidents:read`). The token can do nothing else, always expires, needs HTTPS and can be limited to hosts. Command lines, user names and source addresses are left out unless you switch each on under Settings; paths outside system folders are shortened. No existing token gets this scope. [Details](docs/SECURITY.md#cases-over-the-api).
- Any API token can be limited to the addresses it is used from.
- **CrowdSec > Overview > Machines and hosts** links a CrowdSec machine to a host. CrowdSec names its machines itself, by default with a random name, so an attack it saw never counted together with what other sensors saw on that host, and the page didn't say so. Machines without a host are marked. The link stays when the host is renamed.
- Agents send the time a trap was touched or a scan ended, so after an outage a case shows when it happened next to when it arrived. It is the agent's word: cases are still sorted by arrival. Agents up to 0.5.1 send no time and keep working.

### Changed

- This version adds tables to the database (migrations 0029 to 0031).
- **Protect this server** and **Protect this host** add a weekly scan (Sunday at 03:00) instead of a nightly one, and the Schedules form starts on weekly too. Every run goes through every file again, changed or not, which is hard on drives with large folders; the pages now say so. Schedules you already have keep their times: to change one, use **Edit** under **Scan > Schedules**. The button shows a paused schedule's times before it resumes it.
- The Protect buttons count folders as covered when several schedules cover them together, such as one per folder, and otherwise add a scan of the missing folders only. A folder a schedule leaves out is not counted as covered.
- The Coverage page warns about an old scan or EICAR check after 8 days instead of 7, so it doesn't warn while a weekly scan runs.
- An incident (several sensors on one host) alerts as its events arrive, once per case and again for each new kind of sensor, instead of within five minutes. Long activity or a renamed host no longer alerts twice for the same one. A Falco rule that is held back for 10 minutes still alerts if it is something new for its case.
- A ufw that is off while its service runs, as on every fresh Ubuntu, no longer alerts or opens a case when it was already so at a host's first drift check. It is named there once. A firewall (ufw or firewalld) that was on and is switched off now always alerts, also when its service is stopped or it was removed.

### Fixed

- The first Falco alert is no longer skipped when Falco's log file appears while Palisade or an agent runs. Alerts written while Palisade is stopped, or to a log that is just being rotated, are no longer skipped either. An agent needs `AGENT_QUEUE_DIR` for the part about restarts.
- A version that is older than the database now says so: which version upgraded it (from this release on), that nothing was changed, and how to go back. Before, it said that `DATA_DIR` must be writable. Versions up to 0.5.1 still say that.
- Another program or user on a host could cut off Palisade's connection to systemd with one D-Bus message, or make Palisade use up to 3 GB of memory (RUSTSEC-2026-0740). Host checks and firewall plans could then fail. Versions up to 0.5.1 have this. The D-Bus library, zbus, is now 6.10.0.

## [0.5.1] - 2026-12-27

0.5.0 was tagged but never published: its build stopped at a new security warning about the D-Bus library, fixed here.

To upgrade:

1. If a host runs AIDE through Palisade, run its AIDE check once more before you update, and look at what it finds. Step 4 accepts everything there is by then.
2. Update agents along with the server. The database gets one new table (migration 0028). SQLite is backed up first. PostgreSQL, MySQL and MariaDB wait until you have your own backup and set `MIGRATE_WITHOUT_BACKUP` to the number in the log.
3. On every host that has Palisade's units, run `docker run --rm --user 0 --security-opt apparmor=unconfined -v /:/host ghcr.io/keyxmakerx/palisade:latest host-setup` again.
4. Run the AIDE check on those hosts, then **Accept baseline** once. It lists places AIDE now leaves out as removed (nothing was deleted; about 220 on an Ubuntu test host) and Palisade's own new files.
5. Optional: change `apparmor=unconfined` to `apparmor=palisade-container` on the Palisade and agent containers ([how](docs/CONFIGURATION.md#managed-host-checks-and-firewall)).

### Added

- **CrowdSec > Connect CrowdSec** connects a CrowdSec you already run. Palisade makes its own password, registers itself and shows the one `cscli machines validate` command that approves it, with a connection test. For a CrowdSec on the host and Palisade in Docker it shows lines that pass CrowdSec's address on to Palisade's network and nobody else. It only reads unless `CROWDSEC_READ_ONLY=false`.
- **Host Checks > Changes from updates** sorts what AIDE found into files that match an updated package, files an update brought that no hash proves, and files no update explains. On Debian and Ubuntu the server compares each updated package's hashes with the distribution's own. One passkey accepts the updates, and the host does so only if it still finds exactly what you saw. Needs `host-setup` again on each host.

### Changed

- **Set up a host** and **Set up this server** leave `/srv` out of AIDE like `/home`, also where it is on the system disk, so AIDE no longer sees changed programs or web pages there. Answer `-/srv` when the script shows the list to keep it watched. A host with a baseline keeps its list. To leave `/srv` out there too, run `echo /srv | sudo tee -a /etc/palisade/aide-exclude`; its files show as removed until you accept the change on **Host Checks** or build a new baseline.
- The `clamctl` tests on macOS run in a workflow of their own (`clamctl-macos.yml`), so a missing Mac at GitHub no longer skips the `clamctl` build.
- Containers that use the host's system bus get an AppArmor profile of their own, `palisade-container`, instead of `apparmor=unconfined`. Under it Palisade can start no other program, and can only ask systemd to look up, start and stop units. `host-setup` installs and loads it; the setup scripts use it where the host can load it. Existing containers keep working with `unconfined`; [how to switch](docs/CONFIGURATION.md#managed-host-checks-and-firewall).
- AIDE's daily report stays clean on Ubuntu too: folders its daily jobs write to are watched for owner, mode and ACL only. What each boot writes again (cloud-init, netplan, systemd's generators) is watched for its contents too. Containers started on a host that has been up for long no longer show: Debian's own rules know network interfaces only up to number 99. AIDE's first check after the setup no longer names `/dev/kmsg`.

### Fixed

- Another program on the host could cut off Palisade's connection to systemd with one malformed D-Bus message (RUSTSEC-2026-0724), so that starting a check or applying a firewall plan failed. The D-Bus library, zbus, is now 6.9.0.
- An AIDE report over 2 MB, as after a large system update, was not read at all and raised no alert. Reports up to 32 MB are read now, and a longer one is an alert of its own.
- The drift check also reads systemd units under `/run/systemd/system` and settings in `system.control`. Units there last until the next reboot, and AIDE does not watch that folder on RPM distros.
- The package check names links to programs and libraries that were swapped for a file or point to something no package installed. `dpkg --verify` misses those.

## [0.4.0] - 2026-12-26

To upgrade:

1. Update agents along with the server. This version does not change the database.
2. On every host that has Palisade's units, run `docker run --rm --user 0 --security-opt apparmor=unconfined -v /:/host ghcr.io/keyxmakerx/palisade:latest host-setup` again.
3. On hosts set up with the 0.3.0 script or earlier, make and run a new script (**Hosts > Agents > Set up a host**, with *update this agent* ticked). It leaves data folders out of AIDE, closes `/var/log/audit` to other users again and keeps the audit log readable for Palisade on RPM distros. An AIDE baseline that is already there stays; tick *build a new baseline even if the host has one* to replace it.

### Added

- A backup before every database upgrade. Palisade makes a checked copy of its SQLite database, key and TLS files in `DATA_DIR/backups` and logs how to go back. If the copy fails, nothing is upgraded and Palisade does not start. It keeps the copies of the last three upgrades.
- **Set up a host** asks what scans the host's files: its own ClamAV (the script checks that 1.5 GB of memory is free first), this server's scanner, a clamd you already run, or nothing, for host checks only. An agent may now run without `SCAN_ROOTS` if its `AGENT_ALLOW` leaves out `scan`; such a host is not reported as missing a scanner.
- The host script says what it will change and asks before it starts (`--plan`, `--yes`), can turn on Palisade's daily checks so that they survive a reboot, and leaves an uninstaller in `/opt/palisade-agent/uninstall.sh`.
- **Setup > Set up this server**: one script for the machine Palisade itself runs on. It installs AIDE, rkhunter, the firewall page's tools, auditd or Falco as ticked, adds Palisade's host units, backs Palisade up, and gives its container the mounts it needs through a small file of its own next to your compose file, which it never changes. If Palisade is not healthy within 2 minutes, that file is taken away and Palisade starts as before. Where the compose file is not on the host (Portainer, Arcane), it shows the lines to add. Uninstall: `/opt/palisade-server/uninstall.sh`.
- `AGENT_LISTEN`: a second port that serves only agents and install scripts, so agent networks can't reach the sign-in page. Same certificate, so enrolled agents stay connected. The Agents page lists who still uses the main port; `AGENT_PORT_ONLY=true` then closes it to agents.
- **Setup > Check this connection** shows whether visitor addresses, HTTPS, the host name and passkeys work through your reverse proxy, and the exact lines to change if not.
- **Hosts > Agents** marks agents older or newer than the server and shows the update commands.

### Changed

- AIDE leaves data folders out: `/home`, scanned folders, other mounted disks, and Docker's and other container folders. The host script shows the list and lets you change it, checks that it takes effect before and after building the baseline, and keeps no baseline where it does not. The list is `/etc/palisade/aide-exclude`. A baseline that is already there stays until you ask for a new one.
- AIDE's daily report stays clean on a quiet Docker host. What Docker, containerd and systemd keep for each container under `/run` is left out, and so are Palisade's own folders there. Folders and logs that Palisade, auditd and CrowdSec write to all day are watched for owner, mode and ACL only. The older logs of auditd and CrowdSec are left out. Files in `/tmp` and `/var/tmp` are left out: the checks never saw the host's, only the baseline did. On a host with a baseline from before, the next check lists some of these once; accept it.
- Running `host-setup` or a setup script again leaves files alone that are already right, so AIDE does not report them as changed.
- The host script turns off Debian's and Ubuntu's own `dailyaidecheck.timer`, and gives ClamAV half the peak memory by reloading signatures in place.
- **PostgreSQL, MySQL and MariaDB: an update that changes the database now waits for you.** Palisade can't back these up, so it stops before the change until you have your own backup and set `MIGRATE_WITHOUT_BACKUP` to the number in the log.
- Bans by hand follow the Response engine's protected list: private ranges (home networks, routers, VPN meshes), this server's gateway and DNS, trusted proxies, agents, decoys, `PUBLIC_URL` and your own entries. A range is refused if it overlaps any of them. To ban a device on your own network, allow private addresses under Traps > Response.

### Fixed

- An agent on the host's own network (`network_mode: host`) no longer stops when port 8080 is taken there, as it is next to CrowdSec. It works on and says how to give its health check another port.
- On Rocky and other RPM distros, alerts for canaries stopped naming who touched the file once auditd restarted or its log was full: auditd closed the new log to everyone but root. The setup scripts now set `log_group` in `/etc/audit/auditd.conf` to Palisade's group, 10001, where it is root. On a host set up before, run a new script.
- The host script no longer lets every user list `/var/log/audit` (it set the folder to 0755; the logs in it stayed closed). Running a new script closes it again on a host set up before; so does `sudo chmod o= /var/log/audit`.
- `palisade restore` accepts a backup made by an older version whose database lacks newer tables.
- Firewall page: a plan that allows an IPv6 address with `add` in it, such as `2001:db8:add::1`, is no longer refused by the host. Run `host-setup` again on each host.
- Relay mode: an agent no longer waits a minute, as if the server were down, when a busy server closes the connection just as the last part of a file is on its way. It tries that file again after a few seconds.
- An update made with the host script uses the new version's `host-setup` instead of an image left on the host. `host-setup --remove` also takes away timers enabled with `systemctl enable`.

## [0.3.0] - 2026-12-25

To upgrade:

1. Make a backup, then update agents along with the server. The database is migrated at start and can't go back to 0.2.0.
2. On every host that has Palisade's units, run `docker run --rm --user 0 --security-opt apparmor=unconfined -v /:/host ghcr.io/keyxmakerx/palisade:latest host-setup` again, to get the fixed AIDE, rkhunter and package check units.
3. Containers that read AIDE or rkhunter reports need `/var/log/palisade` mounted read-only (`/var/log/palisade:/var/log/palisade:ro`); the managed checks now report there.

### Added

- Detections have a state: open, acknowledged, resolved or false positive, with an optional note. **Needs attention** lists the open ones, and the dashboard shows how many there are. A state never touches the file and never silences an alert. Detections from before the upgrade are open, except those already marked as false positives. Migration 0026.
- A file reported again by a later scan keeps its acknowledged state; one that was resolved needs attention again. A false positive stays one only when the SHA-256 proves the file is the same, otherwise the repeat comes in as acknowledged. A file moved into quarantine has its detections resolved.
- Tick several detections and change their state together, or change every match of the current filters. Admins can quarantine the ticked files; each one passes the same checks as before, and false positives are skipped.
- `state:` in the Detections search (`state=open`), and `state`, `state_by` and `note` columns at the end of the CSV export.
- Account: where you're signed in (device, address, last activity), with a button to end one session, every other one, or all of them. Audited as `SESSION_END`; API tokens keep working.
- The menu shows how many detections are new to you: recorded since you last opened Detections and not triaged. Migration 0027 counts everything found so far as seen.
- Timeline: filter by sensor and by text or date, and page through every event instead of the newest 500. It reads up to 10,000 events per sensor and says when there are more.
- Schedules: **Preview next runs** also works while editing, and a preview shows your own time next to the schedule's when they differ.
- A copy button beside each SHA-256.
- Settings: 15 more can be changed in the UI, among them the schedule time zone, automatic quarantine, scan timeouts, the health alert delay, the lowest Falco priority, the update checks and debug logging.

### Changed

- Settings saved in the UI apply at once, without a restart, and are audited with the old and new value. Environment variables still win and lock their field.
- Settings that lower protection or delete data (shorter history, more muted signatures, longer sessions, Advanced features on, and so on) need your password or code. See docs/SECURITY.md.
- Shortening a session limit also ends older sessions. Secure cookies can't be turned on from a page opened over plain HTTP.
- The false-positive button in **Detections** is now one of the states. `POST /detections/{id}/false-positive` is replaced by `POST /detections/triage`.
- A new schedule starts in your browser's time zone when neither `SCHEDULE_TZ` nor `TZ` is set, also from **Protect this server**. Saved schedules keep the zone they had.
- A mistake in a schedule edit keeps the form open with what you typed.
- Counts have thousands separators in the page's language.

### Fixed

- **In 0.2.0, managed AIDE checks never worked on Debian, Ubuntu or RPM distros.** Debian's and Ubuntu's AIDE needs its config named, and on RPM distros it is `/usr/sbin/aide`. Accepting a baseline could not write to Debian's `/var/lib/aide`, which belongs to its `_aide` user.
- The host installer left Debian and Ubuntu without an AIDE config or baseline, because both come from `aide-common`, which it did not install.
- **In 0.2.0, the package check on RPM distros reported a match without checking anything, so a clean result from it there means nothing.** Its sandbox stopped `rpm`. A check that cannot run is now a finding.
- AIDE and rkhunter reports from the managed units now land in `/var/log/palisade` (mount it read-only), and Palisade reads the newest report. Before, SELinux stopped AIDE's report on RPM distros, and others stayed unread where the distro keeps the tool's log closed, rotates it away from a mounted file (`/var/log/rkhunter.log` on Debian) or puts it elsewhere.
- Managed AIDE runs no longer list Palisade's own reports, AIDE's database and systemd's per-service folders as changes, which kept every run from being clean.
- Updating rkhunter's properties no longer shows up as a clean rkhunter run.
- Removing the last filter chip in **Detections** no longer brings the filter back.

## [0.2.0] - 2026-12-22

The first beta. To upgrade:

1. On every host that has Palisade's units, run `docker run --rm --user 0 --security-opt apparmor=unconfined -v /:/host ghcr.io/keyxmakerx/palisade:latest host-setup` again. The firewall, ban and timer units do not work until then.
2. Add `apparmor=unconfined` to `security_opt` of each container that mounts `/run/dbus/system_bus_socket`.
3. Update agents along with the server. The database is migrated at start and can't go back to 0.1.1, so make a backup first.

### Added

- Honeytokens (Traps > Decoys): fake API tokens, agent tokens, sign-ins and links minted per host and checked in Palisade's own auth path. A use is answered like any wrong credential, then alerted (severity 5, Timeline, audit `HONEYTOKEN_TRIPPED`). Each use has a passkey "Ban 4h" that bans through CrowdSec when writable, otherwise through the new `palisade-firewall-ban` unit and its own `inet palisade_ban` nftables set (run `host-setup` again). Migration 0016. See docs/decisions/0001-honeytokens.md.
- Bait kits (Traps > Bait kits): plant a folder of ordinary-looking files on a host (an app's `.env`, a compose override, security review notes, a database dump) whose secrets are fresh honeytokens. Each file is a canary, so reading it alerts, and using what it holds raises a honeytoken alert naming the host. Names and contents differ on every kit; files are dated back weeks or months and never overwrite an existing file. Contents are sealed with `secret.key` until the host reports the file in place, then dropped. Agents write kit files only inside `CANARY_DIRS`; agents older than this release only watch the paths. Retiring a kit stops the watch and revokes its tokens. Migration 0017.
- Pin pages to the top of the menu with the pin button in the top bar (up to 6 per user). Migration 0018.
- Decoy service: a crawler maze. decoyd now also serves an internal docs site (`/docs/`, `/kb/` or similar, per persona) of a few thousand pages that robots.txt disallows: sections, years, paged listings and items, each a pure function of the persona seed and path, with text from a Markov chain over a bundled corpus (no LLM, no disk). Wrong slugs, future items and paths off the URL grammar are 404s; the site grows as the year goes on. After 3 pages an address gets a weak event and slower, long-tailed answers. Traps > Decoy service shows the maze, its newest page and an "attacker time burned" chart (14 days). Crawling is a weak signal and never bans. Migration 0020.
- Decoy service: a puzzle. A "maintenance panel" of 6 to 8 generated wiring puzzles claims to hold an administrator key; the last panel and a careless `state.json` both give it out, and it is a honeytoken, so solving and cheating raise the same alarm once it is used. Names, wording and layouts come from the persona seed and each panel has exactly one answer. On by default, with a switch per decoy; existing decoys get it with the new image, and Palisade registers their key at start. Its time counts in "attacker time burned". Migration 0022.
- Decoy service: context bombs, off by default. Adds a stop notice for AI agents (built in, or your own text) to the decoy's bait files and the puzzle's key. Never added to bait kits on real hosts.
- docs/DECOY-VM.md: run the decoy in its own VM, with the firewall rules that fence it in.
- Decoy service: a LAN-only decoy that sees no default route in its container logs a warning once and the page says so, since it then can't spot a proxy hiding client addresses.
- Response engine (Traps > Response): every decoy trip becomes one recorded decision. Trips are graded (tier 1: a planted credential used; tier 2: bait fetched, maze crawled, wrong password; tier 3: alert only), checked against a protected list (this server, its gateway and DNS, agents, decoys, `TRUSTED_PROXIES`, `PUBLIC_URL`, admins' addresses from the last 24 h, private ranges by default, and your own entries) and rate caps (10 a minute, 200 in force, 20 an hour per decoy; past a cap it pauses for an hour). It starts in simulate mode and blocks nothing; live mode needs 14 days of simulate and a passkey. Live blocks use the kernel-timed `inet palisade_ban` set (4 h, then 24 h, then 7 days within 30 days), and tier 1 can also go to CrowdSec when it is writable and Advanced is on. Undo one block or the last hour without a passkey. Notifications `response.blocked` and `response.breaker`. Migration 0021. See docs/RESPONSE-ENGINE.md.
- Response engine on agent hosts: a host that sets `AUTOBLOCK=local` or `fleet` (default off, set only on that host) applies the engine's live blocks through its own ban sets, re-checks each against its own rules and `AUTOBLOCK_PROTECT`, and reports what its kernel holds. The Response page lists every host. Migration 0023.
- Response engine drift check: every 5 minutes this server and each such agent compare their ban sets with the decisions in force, put back what is missing (a reboot empties them) and lift what has no decision. Audited as `RESPONSE_DRIFT`. Run `host-setup` again on hosts set up earlier; the new ban unit takes lists, lifts at once and reads the sets back.
- Response engine: an automatic IPv6 block covers the whole /64, and a protected address anywhere in it protects all of it.
- Response engine: a planted credential used from an address blocked only locally takes that block fleet-wide when tier 1 is `fleet`, within the same guards and caps and without counting as a repeat.
- One page per host (`/hosts/<id>`, `/hosts/server` for this server): its protections, pending updates, AIDE, rkhunter, package and drift runs with the managed checks and timers, canaries, exposed ports with Palisade's plan, and the last 7 days of events. Open it from a host's name on Coverage, Agents, Host Checks or Firewall. Each part needs the role of the page it comes from, and a check started there returns there.

- Change the server's TLS key without enrolling agents again (Hosts > Agents > Server key, with `TLS_SELF_SIGNED=true`). Agents that pin the server learn its next key over the connection they already trust, never over an unpinned one, and drop the old certificate once they have seen the new key. The page counts the agents that know the next key and names those a change would cut off. Update agents first: older ones do not learn keys. Migration 0025. See docs/AGENTS.md.

### Changed

- Changing `TLS_SELF_SIGNED_NAMES`, or the self-signed certificate ending, now makes a new certificate with the same key, so agents that learned the key stay connected.
- The menu has 10 entries instead of 27: Dashboard, Activity (Timeline, Jobs, Audit Log), Scan (Scan, Schedules, Watched Folders), Detections (Detections, Quarantine), Hosts (Agents, Coverage, Host Checks, Firewall), CrowdSec, Traps (Canaries, Decoys), Scanners (clamd Status, Endpoints, Config, Extra signatures, Apps), Users (Users, API Tokens) and Settings (Setup, Settings, Integrations). A section's other pages show as tabs above the page, and Ctrl K still finds every page. Every page keeps its address. CrowdSec is hidden from non-admins until `CROWDSEC_LAPI_URL` is set. Messages and docs that said "Admin > …" now name the new place.

### Fixed

- The firewall, ban and timer units could not write their answers: they run as root without `CAP_DAC_OVERRIDE`, and `/var/lib/palisade/firewall` and `/var/lib/palisade/timers` were closed to everyone but palisade. `host-setup` now makes both writable for group root. **Run `host-setup` again on every host**; the Firewall and Response pages say when a host still needs it.
- `host-setup`, the managed checks, the Firewall page and AUTOBLOCK did not work in a container on Ubuntu: its AppArmor refuses Docker's default profile on the system bus. The documented command and the compose files Palisade writes now carry `apparmor=unconfined` where the bus is mounted. **Add it to `security_opt` of containers that mount `/run/dbus/system_bus_socket`.** `host-setup` checks the bus first, so a refusal changes nothing.
- `host-setup` could not add the `palisade` user on a running host: it restarted `systemd-sysusers.service`, which systemd skips outside of updates. It now runs `systemd-sysusers` on its own file.
- `host-setup --remove` stopped only the first timer and left the others running until the next restart.
- Managed checks, the Firewall page and AUTOBLOCK could not reach systemd from the Palisade image even with the bus mounted: it looked under `/var/run`, which the image does not have. It now uses `/run/dbus/system_bus_socket`, where the compose files mount it.
- Decoy service: a decoy under a current gVisor was shown as running without it, because gVisor now reports kernel `4.19.0-gvisor` instead of `4.4.0`.
- A passkey ban that could not be recorded is lifted again and reported as failed, instead of being shown as a 4 hour ban.
- Decoy service: **New persona** (or a second decoy) could stop registering credentials halfway when a fake user name such as `svc-backup` had been used before, leaving some or all of the decoy's credentials without an alarm. Names are now reused safely, and Palisade registers any missing ones when it starts. **If you ran an `:edge` build and used New persona there, press it once more after this update**: a user name that the old and new persona share can otherwise stay without an alarm.
- Coverage: the "Exposed services" fix link opens the firewall of that agent's host, not this server's.
- Response engine: undoing a block (one, or the last hour) marks it undone only once every place it blocks was lifted. Before, a failed lift was shown as undone while the block stayed for up to 7 days and could not be tried again. "Undo the last hour" goes on in the background when it takes longer than the page waits.
- Response engine: when the policy, protected list, agents, decoys, admins' addresses, breaker or earlier blocks can't be read, nothing is blocked and the trip gets the Ban button. Before, a database error could let a protected address be blocked. A block that can't be recorded is lifted again.
- Bans made at the same time wait for each other, so none overwrites another; a request the unit missed is started again, and one reported as failed is withdrawn.
- The ban unit takes 300 starts a minute instead of systemd's 5 in 10 s, and the four firewall units keep `/run/palisade-firewall` when one of them ends, so a snapshot or a ban no longer breaks an apply that is waiting for its confirmation. **Run `host-setup` again on every host that has the firewall units**; the Firewall and Response pages say when a host still has the old ones.
- Decoy services can reach a server whose `PUBLIC_URL` is another name: `/decoy/v1/` is exempt from the host name check, as `/agent/` is.
- `SEALED_KEY_RESET=1` works on an installation with decoys: their seeds stayed sealed with the lost key, so every later start refused the new one. Each decoy gets a new persona, and bait contents not yet on a host are dropped. Bait contents now count as sealed values for the start and backup checks too.
- Drift check: a report over 1 MiB is compared up to that size, with an alert, instead of being skipped; more than 200 changes no longer push a high-risk one off the list; ufw off while its service runs alerts once; and a database error is no longer taken for a first check, which made the current state the baseline.
- Quarantine: an interrupted move keeps the held copy when a different file has since taken the old name. An agent's "protected", "too big" and "no space" reasons are shown.
- Firewall plan: a rule added or deleted while the plan can't be read is refused, instead of saving a plan without the other rules.
- Bans: a late answer for an earlier ban or list is no longer taken for the current one, and one the unit took but did not answer in time says it may be in force. Run `host-setup` again on every host.
- Response engine: undoing a block that has just gone fleet-wide lifts it in CrowdSec too.
- `palisade restore` fails when it can't end the backup's sign-in sessions, and lists the files it renamed aside when the restored database doesn't open.
- `host-setup --remove` also stops the package and drift check timers.
- A decoy whose token Palisade no longer accepts stops serving.

### Security

- Drift, package, AIDE and rkhunter reports: only whole lines written by the tool mark where a run starts, ends or is clean. Before, a user on the host could put that text in an SSH key comment or a file name and hide the rest of the drift report, or make an AIDE run with changes read as clean.
- Drift check: a SUID or SGID program with a tab in its name is listed. Run `host-setup` again to update the script.
- Two-factor codes are counted before they are checked, so guesses sent in parallel can't get past the limit.
- API tokens limited to folders no longer see, run, pause or delete schedules that scan other folders.
- CrowdSec bans: an IPv4 address written as IPv6 (`::ffff:192.0.2.1`) is treated as the IPv4 address, so it can't get around the check that you don't ban yourself.

## [0.1.1] - 2026-12-19

### Added

- A `release` workflow: run it from the Actions tab with a version and it checks Cargo.toml and the CHANGELOG, tags `main` and starts the signed release build, so a release needs no git command.
- `palisade backup`: a consistent copy of the SQLite database (`VACUUM INTO`, safe while running), `secret.key` and the TLS files agents pin, in a new mode-0700 folder with a SHA-256 manifest. `--without-keys` leaves the keys out.
- `palisade restore DIR`: checks hashes, `integrity_check`, schema version and that the key opens the sealed values, and changes nothing without `--yes`. With it, the current files are renamed to `*.pre-restore-<time>`, never deleted, every sign-in session ends and the restore is audited (`BACKUP_RESTORED`). Refuses while a server answers on `LISTEN_ADDR`.

### Fixed

- Release builds: the CycloneDX SBOMs keep a serial number (derived from the commit, so still reproducible); without one the SBOM attestation step refused them and the v0.1.0 release stopped before publishing its files.
- Opening a SQLite database read-only (`mode=ro`, as `audit verify` does) no longer fails on a file that is not in WAL mode, such as a backup copy.
- Firewall plans: a source prefix such as `10.0.0.0/+8` or `fd00::/08` is written as `/8`, so the apply script no longer refuses the plan.

### Security

- Quarantine moves, restores and deletes open every folder without following links (`openat2`, or a no-follow walk on older kernels) and hold the file open through the clamd check, so a link or file swapped in after the checks can no longer redirect a move into `QUARANTINE_NEVER` paths. `QUARANTINE_DIR` itself may still be a link.

## [0.1.0] - 2026-12-19

The first release of the Rust rewrite of clamv-webui, renamed Palisade.

### Added

- Server and agent in one binary and image: a web UI, JSON API (`/api/v1`, OpenAPI) and agents that connect out over pinned HTTPS with a send queue, cancel and enrollment codes (#1, #8).
- Path and upload scans, cron schedules in the user's time zone with night windows and an EICAR self-check, and watched folders (#1, #6).
- Optional quarantine with a deny-list of folders it never touches, caps on what it moves, and false-positive marking (#1, #23, #24).
- Sign-in: Argon2id passwords, TOTP and passkeys, OIDC and LDAP with roles from groups, scoped API tokens, step-up confirmation and sign-in flood limits (#1, #7, #15).
- Alerts to webhooks, Discord, Slack, Mattermost, ntfy and Gotify; Prometheus metrics with Grafana dashboards; a weekly digest (#1, #18, #20).
- Canary files, AIDE, rkhunter and Falco reports, and a CrowdSec console feeding one timeline with incidents (#1, #18).
- Host checks: off-host baselines, package integrity, drift detection and a distro mirror hash check (#22).
- A managed nftables firewall in Palisade's own `inet palisade` table, with optional Docker port coverage and an SSH guard (#23, #24).
- Shared ClamAV for apps over the clamd protocol, extra signature sets and a signature explainer (#20, #21).
- Signed releases with an SBOM, a tamper-evident audit log (`palisade audit verify`) and signed agent jobs (`palisade sign-job`) (#21).
- First-run setup checklist, zero-prep compose files and **Set up a host**: one install-and-enroll script from checkboxes (#14, #17).
- A redesigned UI with accessibility fixes, phone layouts and partial refresh, in English, Ukrainian, Romanian, French, Spanish and German (#9, #10, #16).
- The `clamctl` CLI and an MCP server for AI assistants, with assistant-scoped tokens (#1, #23).
- SQLite by default, or PostgreSQL, MySQL or MariaDB; stored 2FA seeds and alert destinations sealed with AES-256-GCM under `secret.key` (#1, #6).

### Changed

- Renamed from clamv-webui to Palisade; an old `clamv-webui.db` is adopted as `palisade.db` on start (#13).
- `:latest` moves only on release tags (#15, #19).

### Security

- Fixes from the security audits before release, including safer bans, heartbeat checks and blocking Semgrep and cargo-fuzz in CI (#23, #24).
