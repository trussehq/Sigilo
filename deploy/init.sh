#!/usr/bin/env bash
# Writes .env and host.env with secrets made up now, readable by you alone. It never overwrites them.
set -euo pipefail
cd "$(dirname "$0")"
random() { od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'; }
for file in .env host.env; do
  [ ! -e "$file" ] || { echo "$file is already there: nothing was written" >&2; exit 1; }
done
umask 077
sed -e "s/^DELIVERY_DB_PASSWORD=$/&$(random 24)/" -e "s/^DIRECTORY_DB_PASSWORD=$/&$(random 24)/" \
  -e "s/^S3_ACCESS_KEY=$/&GK$(random 12)/" -e "s/^S3_SECRET_KEY=$/&$(random 32)/" \
  -e "s/^GARAGE_RPC_SECRET=$/&$(random 32)/" env.example >.env
sed -e "s/^SIGILO_HOST_HMAC_KEY=$/&$(random 32)/" host.env.example >host.env
echo "Wrote .env and host.env. Put your addresses in the first and your app's login in the second."
