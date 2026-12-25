# Extra signatures

clamd can load more signatures than the official ones: free sets such as Sanesecurity and URLhaus, or your own `.ndb` and YARA rules. Palisade manages these sets for you in **Scanners > Extra signatures**:

- It downloads or takes an uploaded file, checks it, and installs it into clamd's database folder.
- It makes clamd reload, proves that clamd loaded it, and puts the last good set back if clamd did not.
- It counts hits and false positives per set and per rule, and can switch one noisy rule off.

Palisade has no scanning engine of its own. clamd does all the matching, YARA included. Everything here is off until you set `SIGNATURES_DIR`.

## Turn it on

clamd reads one folder, `/var/lib/clamav` in the official image. Palisade needs to write into that same folder, so share the `clamav-db` volume with it.

1. Find the clamav group's number, and let that group write to the folder, once:

   ```sh
   docker compose exec clamav id -g clamav
   docker compose exec -u root clamav chmod g+w /var/lib/clamav
   ```

2. In `docker-compose.yml`, give Palisade the volume, the folder and the group (the lines are there, commented out):

   ```yaml
   services:
     palisade:
       environment:
         SIGNATURES_DIR: /clamav-db  # clamd's database folder, shared below
       group_add:
         - "101"  # the number from step 1
       volumes:
         - clamav-db:/clamav-db  # the same volume clamd reads
   ```

3. `docker compose up -d`. Then open **Scanners > Extra signatures**. The **Hosts** table says when this server's clamd has loaded the sets.

Palisade only ever writes, replaces or removes files named `palisade-*` in that folder. It never touches the official `.cvd`/`.cld` files or anything freshclam writes.

With more than one clamd endpoint, `SIGNATURES_ENDPOINT` names the one that reads `SIGNATURES_DIR` (default: the default endpoint).

If clamd runs elsewhere (not in Docker, or on another host), mount its database folder into Palisade and set `SIGNATURES_DIR` to it. Palisade's user (UID 10001) needs write access to the folder.

## Adding a set

Each set has a name, a source and a type. Up to 20 sets.

- **From a URL.** `https://` only, from a public address. Private, loopback and link-local addresses are refused, and so is a user name or password in the URL. A redirect is checked the same way, up to three. Add a **pinned SHA-256** to accept only that exact file.
- **Upload.** Pick the file. It is checked as it arrives.
- **Free sets.** A few known sets can be added with one click. They are added **off**: turn each on yourself after reading its terms. Nothing is ever added or turned on by itself.

| Free set | Terms |
|---|---|
| Sanesecurity phishing, scam, bad macros, malware hashes | Free from [sanesecurity.com](https://sanesecurity.com); download at most a few times a day |
| URLhaus malware URLs | abuse.ch, CC0 |

Accepted types: `.ndb`, `.hdb`, `.hsb`, `.mdb`, `.msb`, `.ldb`, `.cdb`, `.yar` and `.yara`. These only add detections.

Refused: anything that is not a signature file (archives, programs, signed `.cvd`/`.cld`/`.cud` databases), and types that change how clamd treats other signatures (`.ign`, `.ign2`, `.fp`, `.sfp`, `.crb`, `.ftm`). A set can never switch an official signature off.

Every file is checked before it is kept:

- no larger than `SIGNATURES_MAX_MB`;
- plain text, every line in the form its type needs;
- YARA rules without `import` or `include`;
- no rule names starting with `Palisade.` (kept for Palisade's own marker).

Line ends are made Unix-style and comments are dropped. A file that fails is not kept, and the set is not added.

URL sets are downloaded again every `SIGNATURES_UPDATE_HOURS`. **Update now** does it at once. A failed download keeps the previous copy in use, and the next try is an hour later. After `SIGNATURES_STALE_DAYS` of failures, Protection status shows a warning (never a failure: the official signatures still protect you).

## How a change reaches clamd

1. Palisade writes each enabled set as `palisade-set<id>.<type>`, through a temporary file and a rename, so clamd never reads half a file. Files are mode 0644 so clamd can read them.
2. It writes `palisade-marker.hsb`, a hash signature made for this exact list of files, last.
3. It sends clamd `RELOAD`, then scans a small marker file. When clamd reports the marker, the new sets are loaded.
4. If clamd does not report the marker within `SIGNATURES_RELOAD_SECS`, Palisade puts the last good files back and reloads again. The page and Protection status say what happened. The same list of files is not tried again for an hour, unless you change something.

clamd keeps serving scans with its old signatures while it reloads. During a reload it holds both copies in memory for a moment, so leave room for that.

If clamd's `OfficialDatabaseOnly` is `yes`, it loads no extra set, so every change is rolled back. Set it to `no` (the default).

## False positives

Operators and admins can mark detections as **False positive** in **Detections**. Nothing happens to the file; the mark only counts. **Reopen** takes the mark back. Each change is audited. Older open reports of the same file get the mark too. See [Detection states](CONFIGURATION.md#detection-states).

**Scanners > Extra signatures** shows, for each set and each rule from an extra set: hits, false positives, the false-positive rate and the last hit. Extra-set detections are the ones clamd names `<rule>.UNOFFICIAL` or `YARA.<rule>`.

**Disable this rule** switches one rule off without editing the set. Palisade leaves that rule out of the copy it writes into clamd's folder; the kept set stays as downloaded, so the next update keeps the rule off. **Switch on again** puts it back. Only rules that are in one of your extra sets can be switched off here, and only in those sets: an official signature with the same name keeps working. A YARA rule that other rules use cannot be switched off alone. A set with every rule off is left out. Palisade writes no `.ign2` (older versions did; it is removed on start).

## Agents

An agent with its own clamd can load the same sets. It is off unless the agent host opts in with `AGENT_SIGNATURES_DIR`:

```yaml
services:
  palisade-agent:
    environment:
      AGENT_SIGNATURES_DIR: /clamav-db  # install the server's extra signatures into this host's clamd
    group_add:
      - "101"  # the clamav group, from: docker compose exec clamav id -g clamav
    volumes:
      - clamav-db:/clamav-db  # the volume this host's clamd reads
```

Then run `docker compose exec -u root clamav chmod g+w /var/lib/clamav` on that host once.

- The agent hears about a change on its next poll. After a random wait of up to a minute, so agents do not all come at once, it downloads the files over its pinned connection to the server. The server sends a few downloads at a time and asks the rest to come back (HTTP 503 with `Retry-After`); agents wait and try again.
- It checks each file again (name, size, SHA-256 and format), then installs them the same way as the server: marker, reload, roll back on failure. It refuses any file that could switch signatures off (`.ign`, `.ign2`, `.fp`, `.sfp`), whatever the server sends. Its staged and last good copies stay in its own `DATA_DIR/signatures`, not in clamd's folder.
- It reports what its clamd loaded. **Hosts** shows *loaded*, *not loaded* (with the reason) or *waiting* for each agent.
- An agent without `AGENT_SIGNATURES_DIR` downloads and writes nothing. It shows as *not applied on this host*.
- Relay-mode agents have no clamd; the server's clamd scans their files.

Agents installed with `palisade agent install` (systemd) are not set up for this. The unit cannot write to clamd's folder. To use it there anyway, add a drop-in with `Environment=AGENT_SIGNATURES_DIR=/var/lib/clamav`, `ReadWritePaths=/var/lib/clamav` and `SupplementaryGroups=` with clamd's group, and make that folder group-writable.

## Turning it off

Turn every set off, or remove them. Palisade then removes its `palisade-*` files and clamd reloads without them. Then unset `SIGNATURES_DIR`.

Settings: [Configuration](CONFIGURATION.md#extra-signatures). Security notes: [Security](SECURITY.md#extra-signatures).
