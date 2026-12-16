#!/usr/bin/env bash
# cargo inside the official Rust image, for machines without a Rust toolchain.
# NETWORK and SIGILO_TEST_DATABASE_URL are passed through for the tests that need Postgres.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p target .cargo-home
docker image inspect sigilo-rust >/dev/null 2>&1 || docker build -q -t sigilo-rust scripts >/dev/null
exec docker run --rm --memory=8g --cpus=8 --user "$(id -u):$(id -g)" \
  -v "$PWD:/w:z" -w /w ${NETWORK:+--network "$NETWORK"} \
  -e CARGO_HOME=/w/.cargo-home -e HOME=/tmp -e SIGILO_TEST_DATABASE_URL \
  -e SIGILO_TEST_S3_ENDPOINT -e SIGILO_TEST_S3_ACCESS_KEY -e SIGILO_TEST_S3_SECRET_KEY \
  sigilo-rust cargo "$@"
