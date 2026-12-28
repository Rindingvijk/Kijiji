#!/usr/bin/env bash
# Kijiji Neutral Platform VPS (`getkijiji.com`) — Daily Atomic SQLite Backup
# Governed by ADR-0006 §18.4 & SEC-FC-12:
#   - Consistent online SQLite WAL snapshot (`.backup` + `PRAGMA integrity_check`)
#   - Gzip-compressed archive + `.sha256` sidecar under `/var/backups/kijiji-platform/` (`chmod 0600`)
#   - 14-day local retention designed for Hostnet Acronis off-box VPS snapshots
#   - Zero secret echoing; requires only `sqlite3` or `python3` (no extra packages)

set -euo pipefail
umask 077

DB_FILENAME="${DB_FILENAME:-platform-nip05.db}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/kijiji-platform}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
PLATFORM_CONTAINER="${PLATFORM_CONTAINER:-}"
PCA_DATA_DIR="${PCA_DATA_DIR:-}"

log_info() {
  printf '%s [INFO] kijiji-platform-backup: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

log_err() {
  printf '%s [ERROR] kijiji-platform-backup: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

if [[ ! "${RETENTION_DAYS}" =~ ^[0-9]+$ ]] || (( RETENTION_DAYS < 1 )); then
  log_err "RETENTION_DAYS must be a positive integer"
  exit 1
fi

if [[ ! "${DB_FILENAME}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  log_err "DB_FILENAME must match ^[A-Za-z0-9][A-Za-z0-9._-]*$"
  exit 1
fi

discover_platform_container() {
  if [[ -n "${PLATFORM_CONTAINER}" ]]; then
    printf '%s' "${PLATFORM_CONTAINER}"
    return 0
  fi
  if ! command -v docker >/dev/null 2>&1; then
    return 1
  fi
  local found=""
  found="$(docker ps -q --filter "status=running" --filter "label=com.docker.compose.service=platform-nip05" | head -n 1 || true)"
  if [[ -z "${found}" ]]; then
    found="$(docker ps -aq --filter "label=com.docker.compose.service=platform-nip05" | head -n 1 || true)"
  fi
  if [[ -n "${found}" ]]; then
    printf '%s' "${found}"
    return 0
  fi
  return 1
}

discover_data_dir() {
  if [[ -n "${PCA_DATA_DIR}" ]]; then
    printf '%s' "${PCA_DATA_DIR}"
    return 0
  fi
  local container=""
  container="$(discover_platform_container || true)"
  if [[ -n "${container}" ]] && command -v docker >/dev/null 2>&1; then
    local mount_src=""
    mount_src="$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/pca"}}{{.Source}}{{end}}{{end}}' "${container}" 2>/dev/null || true)"
    if [[ -n "${mount_src}" && -d "${mount_src}" ]]; then
      printf '%s' "${mount_src}"
      return 0
    fi
  fi
  if [[ -d "/var/lib/pca" && -f "/var/lib/pca/${DB_FILENAME}" ]]; then
    printf '%s' "/var/lib/pca"
    return 0
  fi
  return 1
}

RESOLVED_DATA_DIR="$(discover_data_dir || true)"
if [[ -z "${RESOLVED_DATA_DIR}" || ! -d "${RESOLVED_DATA_DIR}" ]]; then
  log_err "Could not discover host directory for /var/lib/pca; set PCA_DATA_DIR explicitly"
  exit 1
fi

SRC_DB="${RESOLVED_DATA_DIR}/${DB_FILENAME}"
if [[ ! -f "${SRC_DB}" || ! -s "${SRC_DB}" ]]; then
  log_err "Source SQLite database missing or empty: ${SRC_DB}"
  exit 1
fi

SRC_OWNER=""
if [[ "$(id -u)" -eq 0 ]]; then
  SRC_OWNER="$(stat -c '%u:%g' "${SRC_DB}" 2>/dev/null || true)"
fi

mkdir -p -m 0700 "${BACKUP_DIR}"
chmod 0700 "${BACKUP_DIR}"

TMP_DIR="$(mktemp -d "${BACKUP_DIR}/.tmp.XXXXXX")"
cleanup() {
  rm -rf "${TMP_DIR}"
  if [[ "$(id -u)" -eq 0 && -n "${SRC_OWNER}" ]]; then
    for sidecar in "${SRC_DB}-wal" "${SRC_DB}-shm"; do
      if [[ -e "${sidecar}" ]]; then
        chown "${SRC_OWNER}" "${sidecar}" 2>/dev/null || true
      fi
    done
  fi
}
trap cleanup EXIT

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
SNAP_DB="${TMP_DIR}/platform-nip05-${STAMP}.db"
ARCHIVE_NAME="platform-nip05-${STAMP}.db.gz"
ARCHIVE_TMP="${TMP_DIR}/${ARCHIVE_NAME}"
SHA_TMP="${TMP_DIR}/${ARCHIVE_NAME}.sha256"

run_sqlite_backup() {
  local src="$1"
  local dst="$2"
  if command -v sqlite3 >/dev/null 2>&1 \
    && [[ "${dst}" != *"'"* && "${dst}" != *'"'* && "${dst}" != *'\'* && "${dst}" != *$'\n'* && "${dst}" != *$'\r'* ]]; then
    sqlite3 -batch -bail -cmd ".timeout 30000" "${src}" ".backup '${dst}'"
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 - "${src}" "${dst}" <<'PY'
import sqlite3
import sys

src_path, dst_path = sys.argv[1], sys.argv[2]
src = sqlite3.connect(src_path, timeout=30.0)
try:
    dst = sqlite3.connect(dst_path)
    try:
        src.backup(dst, pages=256, sleep=0.05)
    finally:
        dst.close()
finally:
    src.close()
PY
    return 0
  fi
  log_err "Neither sqlite3 nor python3 is installed; cannot perform online SQLite backup"
  return 1
}

verify_sqlite_integrity() {
  local db_path="$1"
  local result=""
  if command -v sqlite3 >/dev/null 2>&1; then
    result="$(sqlite3 -batch -bail "${db_path}" "PRAGMA integrity_check;" | tr -d '\r')"
  elif command -v python3 >/dev/null 2>&1; then
    result="$(python3 - "${db_path}" <<'PY'
import sqlite3
import sys

conn = sqlite3.connect(sys.argv[1])
try:
    rows = [str(r[0]) for r in conn.execute("PRAGMA integrity_check;").fetchall()]
    print("\n".join(rows))
finally:
    conn.close()
PY
)"
  else
    log_err "Neither sqlite3 nor python3 is installed; cannot verify PRAGMA integrity_check"
    return 1
  fi

  if [[ "${result}" != "ok" ]]; then
    log_err "PRAGMA integrity_check failed on snapshot (expected 'ok')"
    return 1
  fi
  return 0
}

log_info "Starting atomic SQLite online backup from ${SRC_DB}"
run_sqlite_backup "${SRC_DB}" "${SNAP_DB}"

if [[ ! -s "${SNAP_DB}" ]]; then
  log_err "Snapshot database is empty; aborting"
  exit 1
fi

verify_sqlite_integrity "${SNAP_DB}"

gzip -6 -c "${SNAP_DB}" > "${ARCHIVE_TMP}"
(
  cd "${TMP_DIR}"
  sha256sum "${ARCHIVE_NAME}" > "${ARCHIVE_NAME}.sha256"
)

chmod 0600 "${ARCHIVE_TMP}" "${SHA_TMP}"
mv -f "${ARCHIVE_TMP}" "${BACKUP_DIR}/${ARCHIVE_NAME}"
mv -f "${SHA_TMP}" "${BACKUP_DIR}/${ARCHIVE_NAME}.sha256"

find "${BACKUP_DIR}" -maxdepth 1 -type f \
  \( -name 'platform-nip05-*.db.gz' -o -name 'platform-nip05-*.db.gz.sha256' \) \
  -mtime "+${RETENTION_DAYS}" -delete

ARCHIVE_SIZE="$(stat -c '%s' "${BACKUP_DIR}/${ARCHIVE_NAME}")"
ARCHIVE_SHA="$(awk 'NR==1 {print $1}' "${BACKUP_DIR}/${ARCHIVE_NAME}.sha256")"
log_info "Backup completed: file=${BACKUP_DIR}/${ARCHIVE_NAME} bytes=${ARCHIVE_SIZE} sha256=${ARCHIVE_SHA} retention_days=${RETENTION_DAYS}"
