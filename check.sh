#!/usr/bin/env bash
# Every check of the repository. DRY_RUN=1 prints the container commands only.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --quiet
cargo test --locked --quiet --all-features
shellcheck -x check.sh tests/container/{run,gate,scenarios,lib,real,recipe,unread,archive,isolation,builds,origin,after,after-attack,scan,paru,attacks,measure}.sh
for script in tests/container/{fake-traur,probe.py,after-hide.py}; do
    python -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$script"
done
# The release binary must not know how to force a verdict.
cargo build --locked --release --quiet
if grep -qa SOSAUR_TEST target/release/sos-aur; then
    echo "release binary contains the test checks" >&2
    exit 1
fi
tests/container/run.sh
