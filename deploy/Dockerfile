# The three programs in one image; each service runs one of them. From the repository root:
#   docker build -f deploy/Dockerfile -t sigilo .
FROM rust:1.100.1-bookworm AS build
WORKDIR /src
COPY . .
# The toolchain the image has: without this, rust-toolchain.toml would fetch clippy and rustfmt too.
ENV RUSTUP_TOOLCHAIN=1.100.1
RUN cargo build --release --locked -p sigilo-server -p sigilo-directory -p sigilo-issuer

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
# /data holds the key files of the directory and the issuer; a new volume mounted there takes this owner.
RUN useradd --system --uid 10001 sigilo && mkdir /data && chown sigilo /data && chmod 700 /data
COPY --from=build /src/target/release/sigilo-server /src/target/release/sigilo-directory \
    /src/target/release/sigilo-issuer /usr/local/bin/
USER sigilo
WORKDIR /data
CMD ["sigilo-server"]
