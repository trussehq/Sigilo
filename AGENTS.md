# Working on Sigilo

## Read first

`spec/` says what goes on the wire and `docs/architecture.md` says why. Where they disagree, the spec wins. If the code needs something the spec doesn't say, or shows it's wrong, change the spec in the same commit.

## Rules that don't bend

- The security invariants of `docs/architecture.md`, section 19. Each one gets a test.
- The delivery service never learns a user or a device, and never logs an ID, a key, a token or an address.
- No `unsafe`. Don't write cryptography: use OpenMLS and its provider, and `ed25519-dalek` outside MLS.
- No copyleft dependencies: they would block the commercial license.
- What a client can't validate yet, it rejects.

## Checks

```
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked -- --include-ignored    # needs SIGILO_TEST_DATABASE_URL, an empty Postgres database,
                                            # and the SIGILO_TEST_S3_* that scripts/test-store.sh prints
```

Without a Rust toolchain, `scripts/cargo.sh <args>` runs the same in Docker. With one on Linux, the Tauri plugin needs `libwebkit2gtk-4.1-dev` (or your distribution's name for it).

## This repository is public

Nothing private in code, comments, commits or tests: no credentials, hosts, personal data or details of any particular host application.
