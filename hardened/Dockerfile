# Hardened Dockerfile for docker-steamcmd-server
#
# Key changes vs. original (see SECURITY-REVIEW.md):
#   1. Base image: official debian:trixie-slim, PINNED BY DIGEST.
#      - Original used ich777/debian-baseimage:bullseye_amd64 (Debian 11,
#        EOL 2026-08-31, no further security updates; mutable tag).
#      - trixie is current stable; supported with security updates.
#      - Digest pinning prevents silent base-image swaps (supply chain).
#        Refresh deliberately with: crane digest debian:trixie-slim
#   2. Minimal package set: only ca-certificates, wget, and the 32-bit
#      runtime libs SteamCMD/srcds need. locales dropped (C.UTF-8 needs
#      no locale-gen); procps dropped (unused by the start scripts —
#      re-add only if a specific game server requires it).
#   3. UMASK default 000 -> 002 (original made every game file
#      world-writable; 002 keeps group write for shared volumes).
#   4. COPY instead of ADD (no tar auto-extraction semantics).
#   5. STEAMCMD_SHA256 pinned: start-server.sh verifies the downloaded
#      SteamCMD archive before extracting (fail closed on mismatch).
#   6. Removed no-op `ulimit -n 2048` (did nothing in a RUN layer).
#   7. .dockerignore (in this directory) keeps the build context clean.
#
# Build (hardened/ is a self-contained build context):
#   docker build -t steamcmd-hardened hardened/
# or:
#   cd hardened && docker build -t steamcmd-hardened .

FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747

LABEL org.opencontainers.image.authors="admin@minenet.at" \
      org.opencontainers.image.source="https://github.com/ich777/docker-steamcmd-server" \
      org.opencontainers.image.description="Hardened SteamCMD game server image (Debian 13 trixie-slim, digest-pinned)"

# Single layer, no recommends, apt lists removed in the same layer.
RUN apt-get update && \
    apt-get -y install --no-install-recommends \
        ca-certificates \
        wget \
        lib32gcc-s1 \
        lib32stdc++6 \
        lib32z1 && \
    rm -rf /var/lib/apt/lists/*

ENV LANG=C.UTF-8

ENV DATA_DIR="/serverdata"
ENV STEAMCMD_DIR="${DATA_DIR}/steamcmd"
ENV SERVER_DIR="${DATA_DIR}/serverfiles"
ENV GAME_ID="template"
ENV GAME_NAME="template"
ENV GAME_PARAMS="template"
ENV GAME_PORT=27015
ENV VALIDATE=""
ENV UMASK=002
ENV UID=99
ENV GID=100
ENV USERNAME=""
# PASSWRD is legacy (visible via docker inspect / container env).
# Prefer STEAM_PASS_FILE: mount the password as a file (docker secret or
# bind mount, mode 0400) — see scripts/start-server.sh.
ENV PASSWRD=""
ENV STEAM_PASS_FILE=""
ENV USER="steam"
ENV DATA_PERM=770
# SHA256 of https://media.steampowered.com/client/steamcmd_linux.tar.gz
# verified 2026-12-19. Valve has shipped the same archive (same ETag)
# since 2018-01-05. Update this value ONLY after verifying a new
# archive against a second trusted source. Set empty to disable checks
# (not recommended; the script then requires STEAMCMD_ALLOW_UNVERIFIED=1).
ENV STEAMCMD_SHA256="cebf0046bfd08cf45da6bc094ae47aa39ebf4155e5ede41373b579b8f1071e7c"

RUN mkdir -p "${DATA_DIR}" "${STEAMCMD_DIR}" "${SERVER_DIR}" && \
    useradd -d "${DATA_DIR}" -s /bin/bash "${USER}" && \
    chown -R "${USER}" "${DATA_DIR}"

COPY scripts/ /opt/scripts/
RUN chmod -R 750 /opt/scripts && chown -R root:root /opt/scripts

# Entrypoint runs as root because start.sh remaps UID/GID at runtime
# (usermod requires root). The game server itself drops to ${USER} via su.
# Recommended runtime flags:
#   --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=512
ENTRYPOINT ["/opt/scripts/start.sh"]