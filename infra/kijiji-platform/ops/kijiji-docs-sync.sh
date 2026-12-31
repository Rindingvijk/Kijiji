#!/usr/bin/env bash
# Kijiji Neutral Platform VPS (`docs.getkijiji.com`) — Zero-Secret Sovereign Pull-Sync
# Runs via kijiji-docs-sync.timer every 5 minutes (or manually with --force).
#
# Security & Sovereignty Guarantees:
#   - Zero GitHub secrets or inbound CI SSH keys required (pulls public repo over HTTPS)
#   - Builds inside an ephemeral digest-pinned node:22.13.1-bookworm-slim container
#     (--cap-drop=ALL, --security-opt=no-new-privileges:true, memory/CPU capped)
#   - Fail-closed gates before symlink swap:
#       1. docs-site/scripts/sync-from-code.mjs --check
#       2. docs-site/scripts/lint-docs.mjs --source-only & --dist-only
#       3. docs-site/scripts/check-csp-hashes.mjs against live Caddyfile.platform
#   - Atomic zero-downtime release symlink flip with 5-release rollback history

set -euo pipefail

DOCS_REPO_URL="${DOCS_REPO_URL:-https://github.com/Rindingvijk/Kijiji.git}"
DOCS_BRANCH="${DOCS_BRANCH:-master}"
DOCS_BASE_DIR="${DOCS_BASE_DIR:-/srv/kijiji/docs-site}"
CADDYFILE_PATH="${CADDYFILE_PATH:-/opt/kijiji-platform/Caddyfile.platform}"
DOCS_KEEP_RELEASES="${DOCS_KEEP_RELEASES:-5}"
NODE_BUILDER_IMAGE="${NODE_BUILDER_IMAGE:-node@sha256:83fdfa2a4de32d7f8d79829ea259bd6a4821f8b2d123204ac467fbe3966450fc}"
LOCK_FILE="${LOCK_FILE:-/tmp/kijiji-docs-sync.lock}"

FORCE=0
if [ "${1:-}" = "--force" ]; then
  FORCE=1
fi

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  echo "[kijiji-docs-sync] Another sync is already running; exiting cleanly."
  exit 0
fi

REPO_DIR="${DOCS_BASE_DIR}/repo"
NPM_CACHE_DIR="${DOCS_BASE_DIR}/npm-cache"
RELEASES_DIR="${DOCS_BASE_DIR}/releases"
SHA_FILE="${DOCS_BASE_DIR}/.deployed-sha"

mkdir -p "$RELEASES_DIR" "$NPM_CACHE_DIR"

REMOTE_SHA="$(git ls-remote "$DOCS_REPO_URL" "refs/heads/${DOCS_BRANCH}" | awk '{print $1}')"
if ! [[ "$REMOTE_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo "[kijiji-docs-sync] ERROR: Could not resolve 40-char SHA for ${DOCS_REPO_URL} (${DOCS_BRANCH})" >&2
  exit 1
fi

PREV_SHA=""
if [ -f "$SHA_FILE" ]; then
  PREV_SHA="$(tr -d '[:space:]' < "$SHA_FILE" || true)"
fi

if [ "$FORCE" -eq 0 ] && [ "$REMOTE_SHA" = "$PREV_SHA" ]; then
  exit 0
fi

SHORT_SHA="${REMOTE_SHA:0:7}"
echo "[kijiji-docs-sync] Detected new ${DOCS_BRANCH} commit ${SHORT_SHA} (prev: ${PREV_SHA:-none})"

if [ ! -d "${REPO_DIR}/.git" ]; then
  rm -rf "$REPO_DIR"
  git clone --single-branch --branch "$DOCS_BRANCH" "$DOCS_REPO_URL" "$REPO_DIR"
else
  git -C "$REPO_DIR" fetch origin "$DOCS_BRANCH" --quiet
fi

git -C "$REPO_DIR" checkout --force "$REMOTE_SHA" --quiet
git -C "$REPO_DIR" clean -fdx -e docs-site/node_modules --quiet

# Skip full rebuild if previous SHA is known and no docs/brand/schema/CSP files changed
if [ "$FORCE" -eq 0 ] && [ -n "$PREV_SHA" ] && git -C "$REPO_DIR" cat-file -e "${PREV_SHA}^{commit}" 2>/dev/null; then
  CHANGED="$(git -C "$REPO_DIR" diff --name-only "$PREV_SHA" "$REMOTE_SHA" -- \
    docs-site/ design/ crates/core-types/src/error.rs crates/core-redaction/src/lib.rs \
    crates/app-runtime/src/ffi_cabi.rs services/relay-server/src/ migrations/ infra/kijiji-platform/Caddyfile.platform)"
  if [ -z "$CHANGED" ]; then
    echo "[kijiji-docs-sync] Commit ${SHORT_SHA} did not touch docs/brand/reference sources; recording SHA without rebuild."
    printf '%s\n' "$REMOTE_SHA" > "$SHA_FILE"
    exit 0
  fi
fi

if [ ! -f "${REPO_DIR}/docs-site/package.json" ]; then
  echo "[kijiji-docs-sync] ERROR: docs-site/package.json missing at ${SHORT_SHA}" >&2
  exit 1
fi

echo "[kijiji-docs-sync] Building docs-site inside pinned container ${NODE_BUILDER_IMAGE}..."
docker run --rm \
  --memory=768m \
  --cpus=0.75 \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp/npm-home \
  -e npm_config_cache=/npm-cache \
  -v "${REPO_DIR}:/work:rw" \
  -v "${NPM_CACHE_DIR}:/npm-cache:rw" \
  -v "${CADDYFILE_PATH}:/caddy/Caddyfile.platform:ro" \
  -w /work \
  "$NODE_BUILDER_IMAGE" \
  sh -eu -c '
    mkdir -p /tmp/npm-home
    node docs-site/scripts/sync-from-code.mjs --check
    npm --prefix docs-site ci --no-audit --no-fund
    npm --prefix docs-site run check
    npm --prefix docs-site run build
    node docs-site/scripts/check-csp-hashes.mjs --caddyfile /caddy/Caddyfile.platform
  '

DIST_SRC="${REPO_DIR}/docs-site/dist"
test -f "${DIST_SRC}/index.html"
test -f "${DIST_SRC}/llms.txt"
test -f "${DIST_SRC}/llms-full.txt"

STAMP="$(date -u +%Y%m%d-%H%M%S)"
RELEASE_NAME="${STAMP}-${SHORT_SHA}"
REL_DIR="${RELEASES_DIR}/${RELEASE_NAME}"

mkdir -p "$REL_DIR"
cp -a "${DIST_SRC}/." "${REL_DIR}/"
chmod -R a+rX "$REL_DIR"

ln -sfn "releases/${RELEASE_NAME}" "${DOCS_BASE_DIR}/dist.next"
mv -Tf "${DOCS_BASE_DIR}/dist.next" "${DOCS_BASE_DIR}/dist"

printf '%s\n' "$REMOTE_SHA" > "$SHA_FILE"

cd "$RELEASES_DIR"
TAIL_START=$((DOCS_KEEP_RELEASES + 1))
ls -1dt 20* 2>/dev/null | tail -n +"$TAIL_START" | xargs -r rm -rf --

echo "[kijiji-docs-sync] Live release updated -> $(readlink "${DOCS_BASE_DIR}/dist")"
