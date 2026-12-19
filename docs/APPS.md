# Apps: one clamd for Nextcloud, mailcow, Paperless and the rest

Many self-hosted apps can ask a clamd to check files: Nextcloud on upload, mailcow on every mail. Usually each runs its own clamd (about 1.5 GB of memory each), and nobody can tell whether it still works. Palisade can be that clamd for all of them:

- The app talks to Palisade on port 3310, exactly as it would talk to clamd.
- Palisade passes each file on to its clamd in small pieces and gives the app clamd's answer, in clamd's own format.
- Palisade keeps one row per scan: which app, when, size, verdict, signature and how long it took. It never keeps the file.
- **Scanners > Apps** shows each app with when it was last seen, its scans in the last 24 hours and 7 days, its detections and its last verdict. An app silent for more than `APP_CLAMD_SILENT_DAYS` (default 7) is flagged there and on the dashboard.
- A detection from an app shows under **Detections** as `app:<name>` (type `APP`), goes to your alert destinations, and counts in Prometheus.

It works with the clamd in Palisade's compose files, with a clamd you already run (`APP_CLAMD_ENDPOINT` names the endpoint), and on every CPU Palisade runs on.

## Keep it private

The clamd protocol has no password and no encryption. Palisade tells apps apart only by the address they connect from.

- Keep port 3310 on a private Docker network or LAN. **Never publish it to the internet**, and do not add it to `ports:` in compose: apps on the same Docker network reach it by name.
- A published port can make every client look like the Docker network's gateway, so Palisade could no longer tell apps apart. That is why the first address of a listed network (`172.30.10.1` in `172.30.10.0/24`) is always refused; an app that really connects from it must list that address alone.
- List the narrowest address you can for each app, ideally the app container's own.

More in [Security](SECURITY.md#shared-clamd-for-apps).

## Turn it on

1. Make a Docker network for Palisade and its apps, with a fixed range, once:

   ```sh
   docker network create --subnet 172.30.10.0/24 palisade-apps
   ```

2. Add it to Palisade and set the listener:

   ```yaml
   services:
     palisade:
       environment:
         APP_CLAMD_LISTEN: 0.0.0.0:3310  # apps on palisade-apps reach palisade:3310
       networks: [default, palisade-apps]
   networks:
     palisade-apps:
       external: true  # made with docker network create above
   ```

3. Give each app a fixed address on that network, in the app's own compose file:

   ```yaml
   services:
     nextcloud:
       networks:
         default:
         palisade-apps:
           ipv4_address: 172.30.10.11  # list this in Scanners > Apps
   networks:
     palisade-apps:
       external: true
   ```

   An app already running elsewhere: `docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' <container>` shows its addresses.

4. In **Scanners > Apps**, confirm it's you, then add the app with its address (`172.30.10.11`). A whole network (`172.30.10.0/24`) works too, but then every container on it counts as that app. Networks wider than an IPv4 /8 or IPv6 /32 are refused, and two apps cannot list the same network.

5. Point the app at host `palisade`, port `3310` (below), then run the **EICAR test** from its row.

Each app also has a largest file (never above `CLAMD_MAX_STREAM_MB`), requests per minute, and connections at once. Larger files get clamd's own `INSTREAM size limit exceeded. ERROR`, never `OK`. Keep clamd's `StreamMaxLength` at or above the largest file you allow.

## Nextcloud

Install **Antivirus for files** (`files_antivirus`). In **Administration settings > Security > Antivirus for Files**:

| Setting | Value |
|---|---|
| Mode | ClamAV Daemon |
| Host | `palisade` |
| Port | `3310` |
| Stream length | The app's largest file in bytes, e.g. `104857600` for 100 MiB |

Or with `occ`:

```sh
occ config:app:set files_antivirus av_mode --value="daemon"
occ config:app:set files_antivirus av_host --value="palisade"
occ config:app:set files_antivirus av_port --value="3310"
occ config:app:set files_antivirus av_stream_max_length --value="104857600"
```

Do not pick "ClamAV Daemon (Socket)" or "Executable": those do not go over the network. Nextcloud AIO has its own ClamAV container; leave that option off and use the settings above instead.

Test: upload the EICAR file in the Files app. Nextcloud refuses it, and the app's row in Palisade shows `Eicar-Test-Signature`.

## mailcow

mailcow runs its own clamd (`clamd-mailcow`), which rspamd asks for every mail. To use Palisade instead:

1. Connect Palisade to mailcow's network: `docker network connect mailcowdockerized_mailcow-network palisade` (or add it as an external network in Palisade's compose). The network's range is `IPV4_NETWORK` in `mailcow.conf` (default `172.22.1.0/24`).
2. In Scanners > Apps, add `mailcow` with the rspamd container's address (`docker inspect` as above), or mailcow's whole range.
3. Point rspamd's antivirus check at Palisade in `data/conf/rspamd/override.d/antivirus.conf`, copying the `clamav { ... }` block from `data/conf/rspamd/local.d/antivirus.conf` and changing one line:

   ```
   servers = "palisade:3310";
   ```

4. Restart rspamd: `docker compose restart rspamd-mailcow`.
5. Send yourself a mail with the EICAR file attached. rspamd rejects it, and the `mailcow` row in Palisade shows the hit.

Once that works you can stop mailcow's own clamd (`SKIP_CLAMD=y` in `mailcow.conf`, then `docker compose up -d`) to save its memory. Send the EICAR mail again afterwards: some mailcow versions also turn off rspamd's antivirus check with that setting, and then Palisade sees nothing.

## Paperless-ngx

Paperless has no clamd setting, but it runs a script before it takes in each document. This one refuses anything Palisade's clamd does not call clean. Save it as `scan-document.py` and make it executable:

```python
#!/usr/bin/env python3
# Paperless-ngx pre-consume script: refuse a document unless clamd (through Palisade) says OK.
import os, socket, struct, sys

path = os.environ["DOCUMENT_WORKING_PATH"]
with socket.create_connection(("palisade", 3310), timeout=120) as s:
    s.sendall(b"zINSTREAM\0")
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            s.sendall(struct.pack(">I", len(chunk)) + chunk)
    s.sendall(struct.pack(">I", 0))
    reply = b""
    while data := s.recv(4096):
        reply += data
answer = reply.rstrip(b"\0").decode(errors="replace")
print(answer)
sys.exit(0 if answer == "stream: OK" else 1)
```

Mount it into the Paperless container and set `PAPERLESS_PRE_CONSUME_SCRIPT=/usr/src/paperless/scripts/scan-document.py`. Add Paperless's address in Scanners > Apps. Test: drop the EICAR file into the consume folder; Paperless refuses it.

## Other apps

Anything with a clamd setting works when it can use clamd **over TCP in stream mode** (`INSTREAM`): set host `palisade` and port `3310`. Palisade answers `PING`, `VERSION`, `VERSIONCOMMANDS` and `INSTREAM`, with the `z`, `n` or no prefix.

Apps that send a file path instead (`SCAN`, `CONTSCAN`, `MULTISCAN`, the default of `clamdscan` without `--stream`) get `COMMAND UNAVAILABLE`: a path scan would let an app read any file clamd can see. Switch those to stream mode (`clamdscan --stream`).

## Testing

Palisade cannot drive the app, so test from the app's side. The **EICAR test** button on each app's row shows how:

1. Make the EICAR test file, which every antivirus flags and which is harmless:

   ```sh
   printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR' '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.com.txt
   ```

2. Give it to the app the way its users do.
3. The app refuses it, and the app's recent scans in Palisade show `Eicar-Test-Signature` within seconds.

To check only the connection, run this where the app runs; it prints `PONG`:

```sh
printf 'nPING\n' | nc -w 3 palisade 3310
```

## When it does not work

| What you see | Why, and what to do |
|---|---|
| No answer at all | The address is not listed for any app, or the app is turned off. Palisade logs `appscan.refused` with the address it saw: list that one. Also check the app can reach `palisade:3310` |
| `COMMAND UNAVAILABLE` | The app sends a file path. Use its stream (`INSTREAM`) mode |
| `INSTREAM size limit exceeded. ERROR` | The file is larger than the app's largest file in Palisade, or clamd's `StreamMaxLength` |
| `Palisade: clamd is not reachable. ERROR` | Palisade's clamd is down or still loading: see **clamd Status** |
| `Palisade: too many requests from this app ...` | Raise the app's requests per minute |
| No answer while other apps work | The app has all its connections at once in use, or all apps together reached `APP_CLAMD_MAX_CONNECTIONS` (`clamav_app_refused_total{reason="app_busy"}` or `"busy"`) |
| The app shows as silent | It sent nothing for `APP_CLAMD_SILENT_DAYS`. Check its clamd settings still point at Palisade, then run the EICAR test |
