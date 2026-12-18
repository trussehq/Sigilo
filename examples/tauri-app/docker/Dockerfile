# What it takes to compile this app on Linux and to run it with no screen (xvfb), for selftest.sh.
FROM rust:1.100.1-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
      libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev xvfb xauth libayatana-appindicator3-dev \
    && rm -rf /var/lib/apt/lists/*
