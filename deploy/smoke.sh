#!/usr/bin/env bash
# Brings the example deployment up from nothing with a made-up app login, runs the client SDK against it, checks
# that no log says what was asked for, and removes it all. Needs Docker, openssl and curl.
# HTTPS isn't tried: that takes real names on the internet.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
dc() { docker compose -p sigilo-smoke --env-file "$tmp/.env" -f compose.yml -f compose.smoke.yml "$@"; }
cleanup() {
  code=$?
  [ "$code" = 0 ] || dc logs --tail 20 >&2 || true
  dc down --volumes >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
random() { od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'; }
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

# The app's login: a key, its public half as a JWKS, and JWTs signed with it.
mkdir "$tmp/login"
openssl genpkey -algorithm ed25519 -out "$tmp/login.pem" 2>/dev/null
public=$(openssl pkey -in "$tmp/login.pem" -pubout -outform DER | tail -c 32 | b64url)
printf '{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"k1","x":"%s"}]}' "$public" \
  >"$tmp/login/jwks.json"
jwt() {
  local head body
  head=$(printf '{"alg":"EdDSA","kid":"k1","typ":"JWT"}' | b64url)
  body=$(printf '{"sub":"%s","aud":"sigilo","exp":%d}' "$1" $(($(date +%s) + 3600)) | b64url)
  printf '%s.%s' "$head" "$body" >"$tmp/signed"
  printf '%s.%s.%s' "$head" "$body" "$(openssl pkeyutl -sign -inkey "$tmp/login.pem" -rawin -in "$tmp/signed" | b64url)"
}

cat >"$tmp/.env" <<ENV
SIGILO_ADDRESS=http://sigilo.test
FILES_ADDRESS=http://files.test
SIGILO_ISSUER_NAME=issuer.test
SIGILO_ORIGIN_NAME=sigilo.test
DELIVERY_DB_PASSWORD=$(random 24)
DIRECTORY_DB_PASSWORD=$(random 24)
S3_ACCESS_KEY=GK$(random 12)
S3_SECRET_KEY=$(random 32)
GARAGE_RPC_SECRET=$(random 32)
HTTP_PORT=127.0.0.1:18080
HTTPS_PORT=127.0.0.1:18443
HOST_ENV=$tmp/host.env
LOGIN_DIR=$tmp/login
ENV
cat >"$tmp/host.env" <<ENV
SIGILO_AUDIENCE=sigilo
SIGILO_JWKS_URL=http://login/jwks.json
SIGILO_HOST_HMAC_KEY=$(random 32)
ENV

dc build
dc run --rm --no-deps issuer sigilo-issuer new-key /data/issuer.keys 1
dc up -d
up=
for _ in $(seq 90); do
  status() { curl -s -o /dev/null -w '%{http_code}' -H 'Host: sigilo.test' "http://127.0.0.1:18080$1" || true; }
  # The delivery service is there once the proxy stops answering for it that nobody is.
  if [ "$(status /directory/v0/token-keys)" = 200 ] && [[ "$(status /v0/ws)" =~ ^4 ]]; then
    up=1
    break
  fi
  sleep 1
done
[ -n "$up" ] || { echo "the services didn't come up" >&2; exit 1; }

export SIGILO_SMOKE_URL=http://sigilo.test SIGILO_SMOKE_ISSUER_NAME=issuer.test SIGILO_SMOKE_ORIGIN_NAME=sigilo.test
SIGILO_SMOKE_JWT_A=$(jwt "smoke-a-$(random 6)")
SIGILO_SMOKE_JWT_B=$(jwt "smoke-b-$(random 6)")
export SIGILO_SMOKE_JWT_A SIGILO_SMOKE_JWT_B
NETWORK=sigilo-smoke_default ../scripts/cargo.sh run --locked --quiet -p sigilo-client --example smoke

if dc logs --no-color 2>&1 | grep -E 'attachments/|X-Amz-|/v0/(ws|users|tokens|me)'; then
  echo "a request reached a log" >&2
  exit 1
fi
echo "ok: no log says what was asked for"
