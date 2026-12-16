#!/usr/bin/env bash
# A throwaway S3 storage (Garage) for the tests, with keys made up now. Prints the variables the tests need.
# With NETWORK set it joins that Docker network; without it, it listens on 127.0.0.1:3900.
# Remove it with: docker rm -f sigilo-test-s3
set -euo pipefail
cd "$(dirname "$0")"
image=dxflrs/garage:v2.6.0@sha256:4b5a318fc9fe2fbec5d3af590eeafe05d83492e6411266fa0b9e215c20264013
access="GK$(od -An -tx1 -N12 /dev/urandom | tr -d ' \n')"
secret="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
docker rm -f sigilo-test-s3 >/dev/null 2>&1 || true
if [ -n "${NETWORK:-}" ]; then
  net=(--network "$NETWORK") endpoint=http://sigilo-test-s3:3900
else
  net=(-p 127.0.0.1:3900:3900) endpoint=http://127.0.0.1:3900
fi
docker run -d --name sigilo-test-s3 "${net[@]}" -v "$PWD/garage.toml:/etc/garage.toml:ro,z" \
  -e GARAGE_RPC_SECRET="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')" \
  -e GARAGE_DEFAULT_ACCESS_KEY="$access" -e GARAGE_DEFAULT_SECRET_KEY="$secret" \
  -e GARAGE_DEFAULT_BUCKET=sigilo-test \
  "$image" /garage server --single-node --default-bucket >/dev/null
for _ in $(seq 60); do
  if docker exec sigilo-test-s3 /garage bucket info sigilo-test >/dev/null 2>&1; then
    printf 'SIGILO_TEST_S3_ENDPOINT=%s\nSIGILO_TEST_S3_ACCESS_KEY=%s\nSIGILO_TEST_S3_SECRET_KEY=%s\n' \
      "$endpoint" "$access" "$secret"
    exit 0
  fi
  sleep 1
done
echo "the storage didn't start" >&2
docker logs sigilo-test-s3 >&2
exit 1
