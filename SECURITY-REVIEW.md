# Security Review — `majigerman029/docker-steamcmd-server`

- **Reviewed:** 2026-12-19, commit `b43a648` (master), full clone incl. all ~100 game branches listed
- **Provenance:** fork/derivative of `ich777/docker-steamcmd-server` (Dockerfile LABEL + README credit upstream and mattieserver); README publishes images as `ich777/steamcmd`
- **Tooling:** manual code review, hadolint 2.17.0, shellcheck 0.10.0, crane 0.22.1 (image layer inspection), trivy 0.77.0 (CVE scan), curl (live endpoint checks)
- **Hardened implementation:** branch `security/hardening` → `hardened/` directory (Dockerfile + scripts), linter-clean

---

## 1. Executive summary

The image is a SteamCMD game-server template (Unraid-oriented). Its runtime model — root entrypoint that remaps UID/GID, downloads SteamCMD and game files at container start, then drops to a `steam` user — is workable, but the current state has **one critical structural problem (EOL base OS)** and **two high-severity supply-chain gaps (unverified HTTP download of SteamCMD, mutable/unpinned image references)**. The good news: the package footprint is already small (81 packages in base, no sudo/ssh/cron/git/curl), so "remove unneeded packages" is a minor win here; the real wins are base-OS migration, download verification, and secret handling. All high/medium findings have fixes implemented in `hardened/`.

| # | Severity | Finding | Status |
|---|----------|---------|--------|
| F-01 | **CRITICAL** | Base OS is Debian 11 bullseye — EOL since 2026-08-31, frozen archive sources, no further security updates | Fixed in `hardened/` (trixie-slim) |
| F-02 | **HIGH** | SteamCMD downloaded at runtime over plain **HTTP**, no checksum — MITM → code execution | Fixed in `hardened/` (HTTPS + SHA256 pin, fail-closed) |
| F-03 | **HIGH** | Mutable image references: `bullseye_amd64` tag (rebuilt 2026-12-09) and README's `ich777/steamcmd:latest` — no digest pinning | Fixed in `hardened/` (digest-pinned FROM) |
| F-04 | MEDIUM | Steam credentials via `PASSWRD` env var — visible in `docker inspect`, `/proc/*/environ`, and `ps` during login | Mitigated in `hardened/` (`STEAM_PASS_FILE`); residual risk documented |
| F-05 | MEDIUM | `UMASK=000` default — every game file created world-writable (persistence vector on shared volumes) | Fixed in `hardened/` (default `002`) |
| F-06 | MEDIUM | Root entrypoint with unvalidated numeric UID/GID remap; no cap-drop/no-new-priv guidance | Fixed in `hardened/` (validation); runtime flags documented |
| F-07 | MEDIUM | `tailscale.sh` (232 lines) is dead code in the master build; if used: `eval` on env-derived params, authkey in argv, unpinned runtime apt installs, unchecksummed binary download, `TS_STATE_DIR` typo bug | Documented; recommend deleting (palworld branch already did) |
| F-08 | LOW | Broken SIGTERM trap (`kill ${!}` empty expansion) — unclean shutdowns | Fixed in `hardened/` |
| F-09 | LOW | ~60 unquoted variable expansions (shellcheck SC2086) across all scripts | Fixed in `hardened/` |
| F-10 | LOW | `ADD` instead of `COPY`; no-op `ulimit -n 2048`; no HEALTHCHECK; no `.dockerignore` | Fixed in `hardened/` |
| F-11 | INFO | Upstream `ich777` master is **also** still on the bullseye base — rebasing onto upstream does not fix F-01 | Context |
| F-12 | INFO | Game binaries are downloaded from Valve's CDN at runtime by design — trust boundary is Valve; unfixable without changing the app's purpose | Context |

---

## 2. Detailed findings

### F-01 (CRITICAL) — End-of-life base distribution

**Evidence**
- `Dockerfile:1` — `FROM ich777/debian-baseimage:bullseye_amd64`
- Image config (crane): created **2026-12-09**, layer history shows apt sources:
  `deb http://archive.debian.org/debian bullseye ...` and `deb http://archive.debian.org/debian-security bullseye-security ...`
- Extracted `etc/debian_version` → `11.11`; 81 packages frozen at bullseye finals (e.g. `libssl1.1 1.1.1w-0+deb11u8`, `libgnutls30 3.7.1-5+deb11u10`, `libc6 2.31-13+deb11u14`, `perl-base 5.32.1-4+deb11u5`, `wget 1.21-1+deb11u2`).

**Why it matters**
Debian 11 left LTS on **2026-08-31** (3.5 months ago). The image is now rebuilt from a *frozen archive*, so **every CVE published in any of those 81 packages since September 2026 will never be fixed** by rebuilding. Notable frozen components: OpenSSL 1.1.1 (upstream EOL 2023), GnuTLS 3.7.1, glibc 2.31, krb5 1.18, PAM 1.4.0. Additionally, archive.debian.org is referenced over **plaintext HTTP** in the baked sources.list — a (build-time) MITM vector, and a sign the base is no longer maintained normally.

**Fix (implemented)** — migrate to `debian:trixie-slim` (current stable), digest-pinned. The fork's own `palworld` branch already made this move (`FROM ich777/debian-baseimage` → trixie-based, `libcurl4t64`), proving game workloads run fine on the newer base. Upstream has *not* made this move on master (F-11), so this must be done in this fork.

### F-02 (HIGH) — Unverified plain-HTTP SteamCMD download

**Evidence** (`scripts/start-server.sh:4`)
```bash
wget -q -O ${STEAMCMD_DIR}/steamcmd_linux.tar.gz http://media.steampowered.com/client/steamcmd_linux.tar.gz
tar --directory ${STEAMCMD_DIR} -xvzf /serverdata/steamcmd/steamcmd_linux.tar.gz
```
- Verified live (2026-12-19): `curl -I http://media.steampowered.com/client/steamcmd_linux.tar.gz` → **`HTTP/1.1 200 OK`, no redirect to HTTPS**. The download is genuinely plaintext.
- No checksum/signature verification anywhere; the extracted `steamcmd` binary then runs with the container's privileges and downloads/executes game code.
- Bonus bug: the `tar` path is hardcoded to `/serverdata/...`, ignoring a custom `STEAMCMD_DIR` env.

**Why it matters** — anyone with a network position (compromised router/DNS, malicious exit node, hostile Wi-Fi — relevant since the ecosystem here includes Tailscale exit-node configs) can swap the archive for a trojaned one and get **code execution at every container start**, plus persistence in the mounted volume. This is the classic supply-chain entry point the task asks about.

**Fix (implemented)** — HTTPS URL + pinned SHA256 (`cebf0046bfd08cf45da6bc094ae47aa39ebf4155e5ede41373b579b8f1071e7c`, computed 2026-12-19; the archive's ETag `5a4ecffe-250e91` shows Valve hasn't changed it since 2018-01-05, so pinning is stable). Fail-closed: mismatch or missing hash aborts startup unless `STEAMCMD_ALLOW_UNVERIFIED=1` is explicitly set.

*Alternative considered:* Debian ships a `steamcmd` package (trixie, `0~20180105-5`, non-free) — same 2018 upstream content, i386-only, needs debconf license acceptance. Signed-distro delivery is nice but it's the same binary with extra moving parts; kept as a documented option only.

### F-03 (HIGH) — Mutable, unpinned image references

**Evidence**
- `FROM ich777/debian-baseimage:bullseye_amd64` — mutable tag; crane shows the tag was **rebuilt 2026-12-09**, i.e. the same tag string has produced different images over time. Current digest: `sha256:826f47bcba36b33a1abb87de032d28abfb2487c84c2085276a6272b3ccda5d38`.
- README tells users to run `ich777/steamcmd:latest` — trust in a Docker Hub account + mutable tag, with no digest or signature verification (no cosign/notation anywhere in the repo).

**Fix (implemented)** — hardened Dockerfile pins `debian:trixie-slim@sha256:353279db7fe2...833747`. Deployment guidance: run the image you built by digest, and refresh base digests deliberately in CI.

### F-04 (MEDIUM) — Credential handling

**Evidence** — `PASSWRD` env var (README documents it) flows into `steamcmd.sh +login ${USERNAME} ${PASSWRD}`:
1. Env vars are readable via `docker inspect` / Unraid template UI / `/proc/<pid>/environ` (root-only, but the entrypoint *is* root and the game server can read its own).
2. steamcmd's CLI only accepts the password as an argument → visible in `ps` to every process in the container PID namespace during login (the game server runs as the same `steam` user).
3. The var is also exported into the `su -c` environment of the game server process tree.

**Fix (implemented)** — `STEAM_PASS_FILE` support (file-based secret: docker secret or `0400` bind mount), env var kept for backward compat. **Residual risk (documented, unfixable within steamcmd's CLI):** argv visibility during login. Mitigations: single-tenant containers, avoid `docker exec` during the update window, prefer anonymous login where the game allows it.

### F-05 (MEDIUM) — `UMASK=000`

Every file the game server creates is world-readable **and world-writable**. On a shared host or multi-container volume, any local account can write into the game dir — e.g. drop a SourceMod plugin for next start (persistence / code exec as the steam user). `DATA_PERM=770` only chmods at startup; umask governs everything created afterwards.

**Fix (implemented)** — default `UMASK=002` (group-writable for shared volumes, not world). `022` if no group sharing is needed.

### F-06 (MEDIUM) — Root entrypoint, unvalidated UID/GID remap

`start.sh` runs as root and does `usermod -u ${UID}` / `groupmod -g ${GID}` with raw env input: non-numeric or colliding values corrupt/match unrelated accounts. The pattern is inherent to the Unraid UID/GID template style (and needed for volume ownership), so the fix is validation + runtime hardening guidance, not removal:
- hardened `start.sh` validates UID/GID are numeric, fails fast otherwise;
- recommended run flags: `--cap-drop=ALL --security-opt=no-new-privileges --pids-limit=512` (game ports are unprivileged; `NET_ADMIN` only if Tailscale userspace networking is genuinely needed);
- scripts dir locked `root:root 750` after user hooks (original behavior, preserved).

Note: `/opt/custom/user.sh` and `/opt/scripts/user.sh` hooks execute **as root** — document that only trusted mounts belong there.

### F-07 (MEDIUM) — `tailscale.sh`: dead, dangerous if used

- Not referenced by the Dockerfile (`ADD /scripts/` only) or any start script on master → **dead code in the built image**, yet it ships in the repo and README-adjacent tooling. The `palworld` branch deletes it.
- If someone wires it up: `eval tailscaled ... ${TSD_PARAMS}` and `eval tailscale up ${TS_AUTH}...` execute env-derived strings (authkey lands in argv); it `apt-get install`s jq/wget/ca-certificates/iptables at runtime (unpinned, mutable); downloads the Tailscale tarball with no checksum; `TS_STATE_DIR` typo at line 119 (shellcheck SC2153) means the state-dir existence check tests an unset variable; requires `NET_ADMIN` + `/dev/net/tun`.

**Recommendation** — delete it from the build (as palworld did), or if Tailscale is a requirement, run it as a sidecar container and keep this image single-purpose.

### F-08/F-09/F-10 (LOW) — Correctness & hygiene

- `trap 'kill ${!}; term_handler' SIGTERM` — `${!}` expands to nothing (invalid indirect); SIGTERM handling is effectively broken → SIGKILL after stop timeout, game-server corruption risk. Hardened version tracks `CHILD_PID` and forwards SIGTERM properly; `exec srcds_run` so signals reach the server directly.
- ~60 SC2086 unquoted expansions (paths with spaces break; a password with shell metacharacters breaks login). All quoted in hardened scripts.
- `ADD` → `COPY`; `ulimit -n 2048` in a RUN layer is a no-op (removed); no HEALTHCHECK (omitted deliberately — UDP game servers give false negatives; add one per-game if a TCP RCON/query port exists); no `.dockerignore` (added — keeps `.git`, README, etc. out of the build context).

### F-11/F-12 (INFO) — Provenance & inherent trust boundaries

- Upstream `ich777/docker-steamcmd-server` master still uses the same bullseye base and the same HTTP SteamCMD download — **rebasing on upstream will not fix F-01/F-02**. (Upstream is still maintained: Docker Hub image updated 5 days ago, issues answered Sep 2026.)
- Game server binaries are downloaded from Valve's CDN at runtime with no pinning possible (games auto-update by design). That is the application's purpose; the trust boundary is Valve's CDN + the game itself. A game-server RCE is therefore always possible via the game; container hardening (cap-drop, non-root runtime user, volume scoping) limits the blast radius.
- This fork's `palworld` branch is the most recently active (newer commits than master) and already uses the trixie base + adds `start-backup.sh` — worth a separate review if that branch matters more than master.

---

## 3. CVE exposure (trivy 0.77.0 scan of `ich777/debian-baseimage:bullseye_amd64`)

Scanned 2026-12-19 (`trivy rootfs` over extracted image layers; Debian vuln DB current as of scan date; JSON output, machine-parsed).

**Result: 598 package-level findings covering 249 unique CVEs across 66 of the 81 installed packages:**

| Severity | Findings |
|----------|----------|
| CRITICAL | 5 |
| HIGH | 135 |
| MEDIUM | 276 |
| LOW | 171 |
| UNKNOWN (no NVD score) | 11 (libseccomp2, liblzma5) |

**The decisive fact: zero of the 598 findings has a fixed version available in bullseye.** Every CRITICAL/HIGH status is `affected` (no fix published), `fix_deferred`, or `will_not_fix` — the distro is frozen (EOL 2026-08-31), so these are permanent unless the base changes. This is why F-01's base migration is the single highest-value fix: on `debian:trixie-slim` all of these packages are on supported versions and the findings are fixed or not applicable.

Worst-affected clusters (findings per binary package):

| Cluster | Packages | Notable findings |
|---------|----------|------------------|
| Kerberos 1.18.3 | libgssapi-krb5-2, libk5crypto3, libkrb5-3, libkrb5support0 | 15 HIGH each — CVE-2026-112315…112323 (nine), CVE-2026-107364, CVE-2026-118380, CVE-2026-119079, CVE-2026-137717, CVE-2026-71199/71200 — all `affected`, no fix |
| util-linux 2.36.1 | bsdutils, libblkid1, libmount1, libsmartcols1, libuuid1, mount, util-linux | 5 HIGH each — CVE-2026-53613, CVE-2026-76642, CVE-2026-78408/78409/78410 |
| perl-base 5.32.1 | perl-base | **3 CRITICAL** (CVE-2026-13221, CVE-2026-42496, CVE-2026-8376) + 5 HIGH — all unfixed |
| OpenSSL 1.1.1w | openssl, libssl1.1 | 3 HIGH each (CVE-2026-107494, CVE-2026-124709, CVE-2026-84782) + 20 MEDIUM each — 1.1.1 line upstream-EOL since 2023-09 |
| zlib 1.2.11 | zlib1g | CVE-2023-45853 **CRITICAL** (will_not_fix) + CVE-2026-85091 HIGH (gz_vacate() heap overflow → possible code exec, no fix) |
| wget 1.21 | wget | CVE-2026-58471 + CVE-2026-58472 HIGH (fix_deferred) — heap overflow / memory corruption via server-supplied filenames |
| glibc 2.31 | libc6, libc-bin | CVE-2026-136270 HIGH + 27 MEDIUM |
| others | bash (CVE-2022-3715), dpkg (CVE-2026-91094), libgcrypt20 (CVE-2021-33560), libzstd1, libpcre2-8-0, ncurses, libsystemd0/libudev1, PAM, gnutls, tar, gpgv, sed | 1+ HIGH each, all unfixed |

### Before/after: same scanner, same DB, both rootfs scanned

| | bullseye (current base) | trixie (hardened base) |
|---|---|---|
| Findings (pkg×CVE) | **598** | **198** (−67%) |
| Unique CVEs | 249 | 103 |
| Affected packages | 66 / 81 | 43 |
| CRITICAL | **5** | **0** |
| HIGH | 135 | 48 (−64%) |
| MEDIUM | 276 | 69 |
| LOW | 171 | 66 |

(trixie numbers are for `debian:trixie-slim` alone; the hardened image adds wget + lib32 runtime libs, see residual-risk note below.)

**Runtime-download relevance (F-02):**
- **zlib1g CVE-2026-85091** (gz_vacate() heap overflow → possible code exec; the SteamCMD archive is gz-extracted) and **CVE-2023-45853** (CRITICAL, minizip) are **resolved in trixie** (`1:1.3.dfsg+really1.3.1-1+deb13u1` / `1:1.3.dfsg-2`). Eliminated.
- **wget CVE-2026-58471 / CVE-2026-58472** (heap overflow / memory corruption via server-supplied filenames — a hostile CDN response could corrupt the downloader): **still `open` in trixie** (affects wget through 1.25.0; fix exists only as unreleased upstream commit). The hardened image keeps wget for the minimal-dependency download path; exposure is mitigated, not eliminated — the HTTPS + SHA256 pinning (F-02) prevents a tampered archive from being *accepted*, but a memory-corruption attack against wget itself during download remains possible until upstream ships a fixed release. **Action:** track Debian bug #1141689 / the next wget DSA; if a fixed wget lands, `apt-get upgrade` picks it up automatically on trixie (unlike bullseye, where nothing will ever arrive).

**What remains HIGH on trixie (48 findings, 10 unique CVEs):** util-linux cluster CVE-2026-76642/78408/78409/78410 (36 findings across 9 binary packages), libsqlite3-0 CVE-2026-119373-119374-119379/119586, libsystemd0/libudev1 CVE-2026-16742, libacl1 CVE-2026-54369, ncurses CVE-2025-69720, dpkg CVE-2026-91094, perl-base CVE-2026-9538. All are `affected`/`fix_deferred` — **no fix published yet even in trixie**, but trixie is under active maintenance, so these will be resolved by point updates (deb13uX). The identical posture on bullseye is permanent: the distro is frozen.

Full machine-readable results: `/opt/data/cache/scratch/trivy-base.json` and `/opt/data/cache/scratch/trivy-trixie.json` (review host scratch dir).

---

## 4. Package inventory & attack-surface reduction

Base image (`ich777/debian-baseimage:bullseye_amd64`): **81 installed packages**, already lean — no `sudo`, `ssh`, `cron`, `git`, `curl`, `python3`, editors, or daemons. The only non-base additions are `wget`, `locales`, `procps`, `ca-certificates` (plus `apt-get -y upgrade` at build).

Final image adds: `lib32gcc-s1`, `lib32stdc++6`, `lib32z1` — **required** for 32-bit SteamCMD/`steamclient.so` and 32-bit SRCDS games (the majority of the ~100 supported titles). Keep.

Removal candidates (implemented in `hardened/`):

| Package | Verdict |
|---|---|
| `locales` + locale-gen | **Removed** — `LANG=C.UTF-8` is built into glibc; no locale generation needed |
| `procps` | **Removed** — not used by any start script (`kill`/`wait` are bash builtins). Re-add only if a specific game server shells out to `ps`/`pidof` |
| `wget` | **Kept** — needed for the SteamCMD download (the hardened version downloads over HTTPS with checksum). If you switch to Debian's `steamcmd` apt package instead, this can go too |
| `ca-certificates` | **Kept** — required for HTTPS + Steam CDN |
| Everything in the 81-package base | Replaced wholesale by `debian:trixie-slim` (~30 packages) + the 4 needed above |

Net effect of the hardened image: smaller, current, fully supported package set; no EOL libraries; no dead scripts in the repo context.

---

## 5. Hardened implementation (`security/hardening` branch)

```
hardened/
├── Dockerfile              # trixie-slim @ digest, minimal pkgs, UMASK=002,
│                           # COPY, pinned STEAMCMD_SHA256, no no-op ulimit
└── scripts/
    ├── start.sh            # set -u, UID/GID validation, fixed SIGTERM trap,
    │                       # quoted vars, root-locked scripts dir preserved
    └── start-server.sh     # HTTPS + SHA256 fail-closed SteamCMD install,
                            # STEAM_PASS_FILE secret support, tar-path bug fix,
                            # exec srcds_run for clean signal handling
.dockerignore               # in hardened/ — minimal self-contained build context
```

Build & verify:
```bash
docker build -f hardened/Dockerfile -t steamcmd-hardened hardened/
# runtime (recommended):
docker run -d --name cssource \
  --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=512 \
  -p 27015:27015 -p 27015:27015/udp \
  -e GAME_ID=232330 -e GAME_NAME=cstrike -e GAME_PORT=27015 \
  -e 'GAME_PARAMS=-secure +maxplayers 32 +map de_dust2' \
  -v /path/steamcmd:/serverdata/steamcmd \
  -v /path/cstrike:/serverdata/serverfiles \
  steamcmd-hardened
```

Verification status: hadolint clean (2 accepted warnings: DL3008 version pinning — deliberately not pinned on a rolling-stable base; DL3064 — legacy `PASSWRD` env kept for compatibility, documented). shellcheck clean (SC2317 trap-handler false positive suppressed with directive). **Not yet runtime-tested** — no Docker daemon in this environment; the hardened image needs a build + a CS:Source smoke test before deployment.

---

## 6. Deployment & supply-chain checklist (beyond the code)

1. **Pin by digest at deploy time** — `steamcmd-hardened@sha256:...` in the Unraid template / compose file.
2. **CI scanning** — run `trivy image` on every build; fail on HIGH/CRITICAL; subscribe to base-image digest updates (renovate/dependabot or a weekly cron).
3. **Secrets** — never `PASSWRD` in the Unraid template; use a `0400` file mount (`STEAM_PASS_FILE`). Remove the value from template history after first login (steamcmd caches its `ssfn` token afterwards).
4. **Volumes** — keep `/serverdata` on a dedicated filesystem; do not share it with other containers or users (world-write is now off by default, but defense in depth).
5. **Network** — publish only the game port(s); no `--network=host` needed; `NET_ADMIN` only if Tailscale sidecar is genuinely required.
6. **Backups** — the palworld branch adds `start-backup.sh`; if adopted, review it separately (it wasn't part of this review's master-branch scope).
7. **Game-server specific** — SRCDS RCON: set `rcon_password` (strong, unique) and bind RCON to the game port only; `-secure` on for VAC-enabled games.

## 7. Residual risks (accepted / out of scope)

- Game binaries from Valve's CDN are unpinnable by design (F-12).
- steamcmd password in argv during login (F-04 residual) — steamcmd CLI limitation.
- Root entrypoint required for the UID/GID remap pattern (F-06) — inherent to the Unraid template model; blast radius limited by cap-drop + no-new-privileges + non-root game process.
- ~100 game branches each carry their own Dockerfile/scripts variants (e.g. palworld's backup script) — each needs the same review before use; only master was in scope here.