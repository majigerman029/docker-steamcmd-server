#!/bin/bash
# Hardened entrypoint (see SECURITY-REVIEW.md).
#
# Changes vs. original scripts/start.sh:
#   - set -u: fail on unset variables (no set -e: optional steps below
#     are intentionally allowed to fail).
#   - UID/GID validated as numeric before usermod/groupmod (prevents
#     corrupting unrelated accounts on UID collision with junk input).
#   - Variables quoted throughout (SC2086 fixes).
#   - Fixed broken signal trap: original used `kill ${!}` (empty
#     indirect expansion); now tracks the child PID explicitly.
#   - Scripts dir re-locked to root:root 750 AFTER any user hook runs.
set -u

echo "---Ensuring UID: ${UID} matches user---"
if ! [[ "${UID}" =~ ^[0-9]+$ ]] || ! [[ "${GID}" =~ ^[0-9]+$ ]]; then
    echo "ERROR: UID and GID must be numeric (got UID='${UID}' GID='${GID}')"
    exit 1
fi

usermod -u "${UID}" "${USER}"
echo "---Ensuring GID: ${GID} matches user---"
groupmod -g "${GID}" "${USER}" > /dev/null 2>&1 || :
usermod -g "${GID}" "${USER}"
echo "---Setting umask to ${UMASK}---"
umask "${UMASK}"

echo "---Checking for optional scripts---"
# NOTE: these hooks run as ROOT. Only mount scripts you trust.
cp -f /opt/custom/user.sh /opt/scripts/start-user.sh > /dev/null 2>&1 || :
cp -f /opt/scripts/user.sh /opt/scripts/start-user.sh > /dev/null 2>&1 || :

if [ -f /opt/scripts/start-user.sh ]; then
    echo "---Found optional script, executing---"
    chmod -f +x /opt/scripts/start-user.sh || :
    /opt/scripts/start-user.sh || echo "---Optional Script has thrown an Error---"
else
    echo "---No optional script found, continuing---"
fi

echo "---Taking ownership of data...---"
chown -R root:"${GID}" /opt/scripts
chmod -R 750 /opt/scripts
chown -R "${UID}:${GID}" "${DATA_DIR}"

# Fix for CSDM not working properly
if [ -f "${SERVER_DIR}/cstrike/addons/sourcemod/gamedata/cssdm.games.txt" ]; then
    chmod 550 "${SERVER_DIR}/cstrike/addons/sourcemod/gamedata/cssdm.games.txt"
fi

echo "---Starting...---"
CHILD_PID=""
# shellcheck disable=SC2317  # invoked via trap, not called directly
term_handler() {
    if [ -n "${CHILD_PID}" ]; then
        kill -SIGTERM "${CHILD_PID}" 2>/dev/null
        wait "${CHILD_PID}" 2>/dev/null
    fi
    exit 143
}

trap term_handler SIGTERM SIGINT

su "${USER}" -c "/opt/scripts/start-server.sh" &
CHILD_PID=$!

# Wait on the child; propagate its exit status so restart policies and
# Unraid's autostart see real failures. SIGTERM is handled by the trap.
wait "${CHILD_PID}"
exit $?