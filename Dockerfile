# Development Dockerfile - debug builds. Source code (src/, crates/,
# migrations/, Cargo.toml, Cargo.lock, build.rs) is mounted in via
# compose volumes; the build target lives on a named volume so cargo's
# incremental cache survives container restarts.
#
# The previous version of this image did a pre-build deps trick (stub
# main.rs + cargo build) to populate /app/target. That was dead weight
# in this setup because compose.dev.yml mounts mokosh-server-target
# over /app/target, masking anything baked into the image. Each
# developer's first `just dev` does the full compile into the named
# volume; subsequent runs are incremental.
# SPEC-10.112
FROM dev.a8n.run/pandoras-box/rust-builder-glibc:v1.5.0-rust1.100.1-trixie

RUN apt-get update && apt-get install --yes --no-install-recommends \
    pkg-config libssl-dev curl \
    && rm -rf /var/lib/apt/lists/*

# SPEC-10.113
RUN mkdir --parents /app /data /config

WORKDIR /app

# The server listens on $PORT, which compose.dev.yml sets from MOKOSH_PORT
# (default 8080 in .env.example, same as oci-build/Dockerfile).
# SPEC-10.113: EXPOSE 8080 is a documentation default only; real port is $PORT.
EXPOSE 8080

CMD ["cargo", "run", "--bin", "mokosh-server"]
