FROM rust:1.100.1-bookworm
RUN rustup component add clippy rustfmt
# What Tauri needs to compile the plugin on Linux.
RUN apt-get update && apt-get install -y --no-install-recommends libwebkit2gtk-4.1-dev && rm -rf /var/lib/apt/lists/*
