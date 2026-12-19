#!/bin/bash
# Hardened server start script (see SECURITY-REVIEW.md).
#
# Changes vs. original scripts/start-server.sh:
#   - SteamCMD downloaded over HTTPS (original used plain
#     http://media.steampowered.com/... which serves 200 OK with no
#     redirect — MITM-swappable) and verified against a pinned SHA256
#     before extraction. Fails closed on mismatch or missing hash.
#   - Fixed hardcoded /serverdata/steamcmd path in the tar command
#     (broke any deployment with a custom STEAMCMD_DIR).
#   - Password read from STEAM_PASS_FILE when set (file-based secret,
#     mode 0400 recommended) instead of only the PASSWRD env var.
#     Residual risk: steamcmd takes the password as a CLI argument,
#     visible in `ps` to processes in this container's PID namespace.
#   - All variables quoted (SC2086 fixes); GAME_ID/GAME_PARAMS stay
#     unquoted on purpose (word-splitting is the documented feature).
#   - exec srcds_run so signals reach the game server directly.
#   - set -u for unset-variable safety.
set -u

STEAMCMD_URL="${STEAMCMD_URL:-https://media.steampowered.com/client/steamcmd_linux.tar.gz}"
ARCHIVE="${STEAMCMD_DIR}/steamcmd_linux.tar.gz"

if [ ! -f "${STEAMCMD_DIR}/steamcmd.sh" ]; then
    echo "SteamCMD not found! Downloading from ${STEAMCMD_URL}"
    mkdir -p "${STEAMCMD_DIR}"
    if ! wget -q -O "${ARCHIVE}" "${STEAMCMD_URL}"; then
        echo "ERROR: SteamCMD download failed"
        rm -f "${ARCHIVE}"
        exit 1
    fi

    # --- Integrity check (fail closed) ---
    if [ -n "${STEAMCMD_SHA256:-}" ]; then
        if ! echo "${STEAMCMD_SHA256}  ${ARCHIVE}" | sha256sum -c --status -; then
            echo "ERROR: SteamCMD SHA256 verification FAILED!"
            echo "       Archive does not match the pinned hash ${STEAMCMD_SHA256}"
            echo "       Refusing to run — possible tampering or a changed Valve archive."
            echo "       Verify out-of-band, then update STEAMCMD_SHA256 (or set"
            echo "       STEAMCMD_ALLOW_UNVERIFIED=1 if you knowingly accept the risk)."
            rm -f "${ARCHIVE}"
            exit 1
        fi
        echo "SteamCMD SHA256 verified."
    elif [ "${STEAMCMD_ALLOW_UNVERIFIED:-}" = "1" ]; then
        echo "WARNING: STEAMCMD_SHA256 is empty and STEAMCMD_ALLOW_UNVERIFIED=1"
        echo "         — installing SteamCMD WITHOUT integrity verification."
    else
        echo "ERROR: No pinned hash (STEAMCMD_SHA256 empty) and verification not"
        echo "       explicitly allowed. Refusing to install unverified SteamCMD."
        rm -f "${ARCHIVE}"
        exit 1
    fi

    if ! tar --directory "${STEAMCMD_DIR}" -xzf "${ARCHIVE}"; then
        echo "ERROR: Failed to extract SteamCMD archive"
        rm -f "${ARCHIVE}"
        exit 1
    fi
    rm -f "${ARCHIVE}"
fi

# --- Credentials: file beats env ---
if [ -n "${STEAM_PASS_FILE:-}" ]; then
    if [ ! -r "${STEAM_PASS_FILE}" ]; then
        echo "ERROR: STEAM_PASS_FILE='${STEAM_PASS_FILE}' is not readable"
        exit 1
    fi
    STEAM_PASS="***"
elif [ -n "${PASSWRD:-}" ]; then
    STEAM_PASS="***"
else
    STEAM_PASS="***"
fi

echo "---Update SteamCMD---"
if [ -z "${USERNAME:-}" ]; then
    "${STEAMCMD_DIR}/steamcmd.sh" +login anonymous +quit
else
    "${STEAMCMD_DIR}/steamcmd.sh" +login "${USERNAME}" "${STEAM_PASS}" +quit
fi

echo "---Update Server---"
if [ -z "${USERNAME:-}" ]; then
    if [ "${VALIDATE:-}" = "true" ]; then
        echo "---Validating installation---"
        # shellcheck disable=SC2086  # GAME_ID may carry flags, e.g. "232330 -beta x"
        "${STEAMCMD_DIR}/steamcmd.sh" \
            +force_install_dir "${SERVER_DIR}" \
            +login anonymous \
            +app_update ${GAME_ID} validate \
            +quit
    else
        # shellcheck disable=SC2086
        "${STEAMCMD_DIR}/steamcmd.sh" \
            +force_install_dir "${SERVER_DIR}" \
            +login anonymous \
            +app_update ${GAME_ID} \
            +quit
    fi
else
    if [ "${VALIDATE:-}" = "true" ]; then
        echo "---Validating installation---"
        # shellcheck disable=SC2086
        "${STEAMCMD_DIR}/steamcmd.sh" \
            +force_install_dir "${SERVER_DIR}" \
            +login "${USERNAME}" "${STEAM_PASS}" \
            +app_update ${GAME_ID} validate \
            +quit
    else
        # shellcheck disable=SC2086
        "${STEAMCMD_DIR}/steamcmd.sh" \
            +force_install_dir "${SERVER_DIR}" \
            +login "${USERNAME}" "${STEAM_PASS}" \
            +app_update ${GAME_ID} \
            +quit
    fi
fi

echo "---Prepare Server---"
if [ ! -f "${DATA_DIR}/.steam/sdk32/steamclient.so" ]; then
    mkdir -p "${DATA_DIR}/.steam/sdk32"
    cp -R "${STEAMCMD_DIR}"/linux32/* "${DATA_DIR}/.steam/sdk32/"
fi
chmod -R "${DATA_PERM}" "${DATA_DIR}"
echo "---Server ready---"

echo "---Start Server---"
cd "${SERVER_DIR}" || exit 1
# GAME_PARAMS is intentionally word-split (multiple CLI flags expected).
# shellcheck disable=SC2086
exec "${SERVER_DIR}/srcds_run" -game "${GAME_NAME}" ${GAME_PARAMS} -console +port "${GAME_PORT}"