#!/usr/bin/env bash
# The throwaway services (Postgres, delivery service, directory, login) for trying the app by hand or from another
# machine, such as a Windows VM. FOR TESTING ONLY: the login gives a token to anyone who asks. Needs Docker.
#   ./services.sh        starts them (and replaces the ones already started); PORT=n to change 18081, the first of four
#   PUBLIC=<address>     what the machine that runs the app calls this one (for the object storage's URLs); 127.0.0.1
#   ./services.sh stop   removes them
set -euo pipefail
cd "$(dirname "$0")/../.."
net=sigilo-example
names="sigilo-example-dev sigilo-example-pg"
port=${PORT:-18081}
objects=${OBJECTS:-/tmp/sigilo-example-objects}
mkdir -p "$objects" && chmod 777 "$objects"
docker rm -f $names >/dev/null 2>&1 || true
[ "${1:-}" != stop ] || { docker network rm $net >/dev/null 2>&1 || true; exit 0; }
docker network inspect $net >/dev/null 2>&1 || docker network create $net >/dev/null
./scripts/cargo.sh build --locked --example dev_services -p tauri-plugin-sigilo
image=sigilo-tauri-example:$(sha256sum examples/tauri-app/docker/Dockerfile | cut -c1-12)
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" examples/tauri-app/docker >/dev/null
docker run -d --name sigilo-example-pg --network $net --tmpfs /var/lib/postgresql/data -e POSTGRES_PASSWORD=test \
  -e POSTGRES_DB=sigilo postgres:17-alpine >/dev/null
until docker exec sigilo-example-pg pg_isready -U postgres -d sigilo >/dev/null 2>&1; do sleep 1; done
sleep 2
docker run -d --name sigilo-example-dev --network $net -p "$port-$((port + 3)):$port-$((port + 3))" -e SIGILO_DEV_PORT="$port" --user "$(id -u):$(id -g)" \
  -v "$PWD/target/debug/examples:/bin-dev:ro,z" -v "$objects:/objects:z" -e SIGILO_DEV_OBJECTS=/objects \
  -e SIGILO_DEV_PUBLIC="${PUBLIC:-127.0.0.1}" -e SIGILO_DEV_BIND=0.0.0.0 -e SIGILO_DEV_SEED="${SEED:-example}" \
  -e SIGILO_DEV_DATABASE_URL=postgres://postgres:test@sigilo-example-pg/sigilo \
  "$image" /bin-dev/dev_services >/dev/null
echo "Up on ports $port (delivery), $((port + 1)) (directory), $((port + 2)) (login), $((port + 3)) (objects), on every address of this machine."
echo "The firewall has to let those ports in; the machine that runs the app needs this machine's address."
