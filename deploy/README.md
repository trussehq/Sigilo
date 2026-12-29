# Example deployment

Everything Sigilo needs on one machine, with Docker Compose: the delivery service, the directory, the token
issuer, two Postgres servers, a Garage object storage and Caddy with TLS in front.

It is a starting point, not a production setup: one copy of the data, no monitoring, no automatic updates. And
Sigilo itself has not had its external security review.

## What you need

- A machine with Docker, reachable on ports 80 and 443.
- Two names that point to it: one for Sigilo, one for the files (`sigilo.example.com`, `files.sigilo.example.com`).
- An app with its own login that signs JWTs for its users (OIDC). Sigilo has no accounts of its own.

## Bringing it up

From this folder:

```
./init.sh                 # writes .env and host.env, with new secrets
$EDITOR .env host.env     # your two addresses; your app's login
docker compose build
docker compose run --rm --no-deps issuer sigilo-issuer new-key /data/issuer.keys 90
docker compose up -d
```

Your app's clients then use:

| What | Address |
| --- | --- |
| Delivery service | `wss://sigilo.example.com/v0/ws` |
| Directory | `https://sigilo.example.com/directory` |
| Token issuer | `https://sigilo.example.com/issuer` |
| Challenge names | `SIGILO_ISSUER_NAME` and `SIGILO_ORIGIN_NAME` from `.env` |

To check it with two test users of your app that never registered, from the repository root:

```
export SIGILO_SMOKE_URL=https://sigilo.example.com
export SIGILO_SMOKE_ISSUER_NAME=sigilo.example.com SIGILO_SMOKE_ORIGIN_NAME=sigilo.example.com
export SIGILO_SMOKE_JWT_A=... SIGILO_SMOKE_JWT_B=...
cargo run -p sigilo-client --example smoke
```

`./smoke.sh` does all of it on a throwaway copy with a made-up login, and removes it afterwards.

## Looking after it

- **Issuer keys** end after the days given to `new-key`. Before then, run it again and
  `docker compose restart issuer`.
- **Back up** `.env`, `host.env` and the volumes. Losing `directory-data` loses the key that signs user removals;
  losing `issuer-data` voids the tokens users hold.
- **Updating:** `git pull`, `docker compose build`, `docker compose up -d`.
- **Logs** say nothing about requests, on purpose (spec/05 §5.10): the proxy, the storage and the databases are set
  up for it. Keep it that way if you change them, and don't add an access log.
- **Old files:** the delivery service deletes what expires. As a safety net against an upload that outlives its
  deletion, have the storage expire what is under `attachments/` after more than 30 days (an S3 lifecycle rule).
- **The storage answers `404` for an object that isn't there** (Garage does). A backup read skips an entry whose
  upload never finished only on a `404`, and fails on any other answer: a proxy in front of the storage must not
  change it, and on AWS S3 the key the delivery service signs with needs the permission to list the bucket, or a
  missing object answers `403`.
- **Your own Postgres or S3:** point `SIGILO_DATABASE_URL` (add `?sslmode=verify-full` across a network) and the
  `SIGILO_S3_*` variables at them. The directory and the issuer must not share the delivery service's database
  server or credentials.
- **Limits** are environment variables: see the top of each program's `main.rs`.
