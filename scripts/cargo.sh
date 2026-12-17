#!/usr/bin/env bash
# cargo inside the official Rust image, for machines without a Rust toolchain.
# NETWORK and the SIGILO_* variables are passed through, for the tests that need Postgres and a storage.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p target .cargo-home
# Tagged by what it's made of, so that a change to the Dockerfile builds it again.
image=sigilo-rust:$(sha256sum scripts/Dockerfile | cut -c1-12)
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" scripts >/dev/null
exec docker run --rm --memory=8g --cpus=8 --user "$(id -u):$(id -g)" \
  -v "$PWD:/w:z" -w /w ${NETWORK:+--network "$NETWORK"} \
  -e CARGO_HOME=/w/.cargo-home -e HOME=/tmp $(compgen -e | sed -n 's/^SIGILO_/-e SIGILO_/p') \
  "$image" cargo "$@"
