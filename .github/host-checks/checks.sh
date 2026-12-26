#!/usr/bin/env bash
# Run the checks as palisade; arguments go to the test binary.
set -euo pipefail
cd /
sudo -u palisade env HOME=/tmp RUST_BACKTRACE=0 DATA_MOUNT="${DATA_MOUNT:-}" \
  /usr/local/bin/palisade-host-test --ignored --test-threads=1 --nocapture "$@"
