# Fuzz targets

Three [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the places that parse untrusted or security-critical text:

| Target | What it feeds | What must hold |
|---|---|---|
| `clamd_reply` | `clamd::parse_scan`: a z-mode scan reply from a broken or hostile clamd | no panic; bounded report; no NUL in paths, signatures or messages |
| `firewall_plan` | `firewall::check` then `firewall::body`: any rules an admin request can carry | every line the generator writes matches the root apply script's allowlist, holds none of its refused words, and braces never close the table |
| `firewall_snapshot` | `firewall::parse`: a host's snapshot as an agent sends it | no panic; kept text bounded |

Run one (needs the nightly that `.github/workflows/fuzz.yml` pins; this folder is its own workspace, so the main build stays on stable):

```sh
cargo install cargo-fuzz
cargo +nightly-2026-12-27 fuzz run clamd_reply -- -max_total_time=300
```

CI runs each target for a few minutes on every pull request (`.github/workflows/fuzz.yml`).
