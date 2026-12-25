#!/usr/bin/env bash
# Every check of the repository. DRY_RUN=1 prints the container commands only.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --quiet
cargo test --locked --quiet --all-features
shellcheck -x check.sh tests/container/{run,gate,scenarios,lib}.sh
tests/container/run.sh
