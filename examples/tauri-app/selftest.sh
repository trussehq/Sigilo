#!/usr/bin/env bash
# Runs the self-test on Linux with no screen: Postgres, the throwaway services, and four copies of the app
# (Ana, Bruno on a trusted window, Bruno's second computer, and a third one that comes back from his backup) under xvfb, all in Docker. Halfway it cuts the
# services off and brings them back. Needs Docker. Leaves the logs in $OUT (default: a new folder in /tmp).
set -euo pipefail
cd "$(dirname "$0")/../.."
here=examples/tauri-app
out=${OUT:-$(mktemp -d)}
run=$(od -An -tx1 -N3 /dev/urandom | tr -d ' \n')
net=sigilo-example
mkdir -p "$out/shared" "$out/data" "$out/objects"
chmod 777 "$out/shared" "$out/data" "$out/objects"
echo "logs in $out"

image=sigilo-tauri-example:$(sha256sum $here/docker/Dockerfile | cut -c1-12)
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" $here/docker >/dev/null
rust=sigilo-rust:$(sha256sum scripts/Dockerfile | cut -c1-12)

cleanup() { docker rm -f sigilo-example-dev sigilo-example-pg sigilo-example-apps >/dev/null 2>&1 || true; docker network rm $net >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker network create $net >/dev/null

# Compile: the services of the test, and the app. Both keep their target folders in the repository folder.
./scripts/cargo.sh build --locked --example dev_services -p tauri-plugin-sigilo
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/w:z" -w /w/$here -e CARGO_HOME=/w/.cargo-home -e HOME=/tmp \
  "$image" cargo build --locked

docker run -d --name sigilo-example-pg --network $net --tmpfs /var/lib/postgresql/data -e POSTGRES_PASSWORD=test \
  -e POSTGRES_DB=sigilo postgres:17-alpine >/dev/null
until docker exec sigilo-example-pg pg_isready -U postgres -d sigilo >/dev/null 2>&1; do sleep 1; done
sleep 2

services() {
  docker run -d --name sigilo-example-dev --network $net --network-alias services --user "$(id -u):$(id -g)" \
    -v "$PWD/target/debug/examples:/bin-dev:ro,z" -v "$out/objects:/objects:z" -e SIGILO_DEV_OBJECTS=/objects \
    -e SIGILO_DEV_PUBLIC=services -e SIGILO_DEV_BIND=0.0.0.0 -e SIGILO_DEV_SEED=selftest \
    -e SIGILO_DEV_DATABASE_URL=postgres://postgres:test@sigilo-example-pg/sigilo \
    "$image" /bin-dev/dev_services >/dev/null
  until docker logs sigilo-example-dev 2>&1 | grep -q 'login '; do sleep 1; done
}
services

docker run -d --name sigilo-example-apps --network $net --user "$(id -u):$(id -g)" -v "$PWD:/w:z" \
  -v "$out/shared:/shared:z" -v "$out/data:/data:z" -e HOME=/tmp -e RUN="$run" -e SERVICES=services \
  "$image" /w/$here/docker/run-roles.sh >/dev/null

# The cut: when Ana and Bruno are ready for it, the services go away until both have noticed.
# shortcut: the wait for the apps ends the script; nothing here times out the cut itself.
(
  while [ ! -f "$out/shared/cut-ready" ]; do sleep 1; done
  docker rm -f sigilo-example-dev >/dev/null
  echo "services cut off"
  while [ ! -f "$out/shared/offline-ana" ] || [ ! -f "$out/shared/offline-bruno" ]; do sleep 1; done
  services
  echo "services back"
) &
cutter=$!

code=$(docker wait sigilo-example-apps)
kill $cutter 2>/dev/null || true
for log in "$out"/shared/*.log; do echo "== $(basename "$log")"; cat "$log"; done
docker logs sigilo-example-apps 2>&1 | tail -3
[ "$code" = 0 ] && echo "SELFTEST PASSED" || { echo "SELFTEST FAILED" >&2; exit 1; }
