#!/usr/bin/env bash
# Kijiji BYOR Sovereign Node — Verified SQLite Restore Script (1 GB RAM VPS-friendly)
#
# Verifies `.sha256` checksum and `PRAGMA integrity_check == ok` BEFORE touching the live
# relay, stops `relay-server`, archives the current DB + WAL/SHM sidecars as
# `relay.db.pre-restore-YYYYMMDDTHHMMSSZ`, restores with safe `65534:65534` ownership and
# `0600` mode, restarts `relay-server`, and waits until Docker reports `healthy`.
#
# Usage:
#   kijiji-byor-restore.sh /var/backups/kijiji-byor/relay-YYYYMMDDTHHMMSSZ.db.gz [--yes]
#
# Environment overrides (optional):
#   PCA_DATA_DIR                 Host path backing `/var/lib/pca` (auto-discovered if unset)
#   RELAY_CONTAINER              Relay container name (auto-discovered if unset)
#   DB_FILENAME                  SQLite database filename (default: relay.db)
#   RESTORE_HEALTH_TIMEOUT_SECS  Seconds to wait for healthy status (default: 90)
#   KIJIJI_RESTORE_CONFIRM       Set to "yes" to skip interactive confirmation prompt

set -euo pipefail
umask 077

DB_FILENAME="${DB_FILENAME:-relay.db}"
RELAY_CONTAINER="${RELAY_CONTAINER:-}"
PCA_DATA_DIR="${PCA_DATA_DIR:-}"
RESTORE_HEALTH_TIMEOUT_SECS="${RESTORE_HEALTH_TIMEOUT_SECS:-90}"
AUTO_CONFIRM="${KIJIJI_RESTORE_CONFIRM:-no}"
BACKUP_FILE=""

log_info() {
  printf '%s [INFO] kijiji-byor-restore: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

log_err() {
  printf '%s [ERROR] kijiji-byor-restore: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

usage() {
  printf 'Usage: %s <path-to-relay-YYYYMMDDTHHMMSSZ.db.gz> [--yes]\n' "$0" >&2
}

for arg in "$@"; do
  case "${arg}" in
    --yes|-y)
      AUTO_CONFIRM="yes"
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    -*)
      log_err "Unknown option: ${arg}"
      usage
      exit 1
      ;;
    *)
      if [[ -n "${BACKUP_FILE}" ]]; then
        log_err "Unexpected extra positional argument"
        usage
        exit 1
      fi
      BACKUP_FILE="${arg}"
      ;;
  esac
done

if [[ -z "${BACKUP_FILE}" ]]; then
  usage
  exit 1
fi

# Fail fast BEFORE decompressing, stopping relay-server, or touching live DB files
if [[ "$(id -u)" -ne 0 ]]; then
  log_err "kijiji-byor-restore.sh must run as root (for chown 65534:65534 and Docker volume access); please re-run with sudo"
  exit 1
fi

if [[ ! "${RESTORE_HEALTH_TIMEOUT_SECS}" =~ ^[0-9]+$ ]] || (( RESTORE_HEALTH_TIMEOUT_SECS < 5 )); then
  log_err "RESTORE_HEALTH_TIMEOUT_SECS must be an integer >= 5"
  exit 1
fi

if [[ ! "${DB_FILENAME}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  log_err "DB_FILENAME must match ^[A-Za-z0-9][A-Za-z0-9._-]*$ (no leading '-', slashes, or metacharacters)"
  exit 1
fi

if [[ ! -f "${BACKUP_FILE}" || ! -r "${BACKUP_FILE}" ]]; then
  log_err "Backup archive not found or not readable: ${BACKUP_FILE}"
  exit 1
fi

SHA_FILE="${BACKUP_FILE}.sha256"
if [[ ! -f "${SHA_FILE}" || ! -r "${SHA_FILE}" ]]; then
  log_err "Missing required checksum file: ${SHA_FILE}"
  exit 1
fi

EXPECTED_SHA="$(awk 'NR==1 {print tolower($1)}' "${SHA_FILE}")"
if [[ ! "${EXPECTED_SHA}" =~ ^[0-9a-f]{64}$ ]]; then
  log_err "Malformed SHA-256 digest in ${SHA_FILE}"
  exit 1
fi

ACTUAL_SHA="$(sha256sum "${BACKUP_FILE}" | awk '{print tolower($1)}')"
if [[ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]]; then
  log_err "SHA-256 checksum mismatch for ${BACKUP_FILE} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})"
  exit 1
fi
log_info "SHA-256 checksum verified: ${ACTUAL_SHA}"

if ! command -v docker >/dev/null 2>&1; then
  log_err "docker CLI not found in PATH"
  exit 1
fi

discover_relay_container() {
  if [[ -n "${RELAY_CONTAINER}" ]]; then
    printf '%s' "${RELAY_CONTAINER}"
    return 0
  fi
  if docker container inspect compose-relay-server-1 >/dev/null 2>&1; then
    printf '%s' "compose-relay-server-1"
    return 0
  fi
  local found=""
  found="$(docker ps -aq --filter "label=com.docker.compose.service=relay-server" | head -n 1 || true)"
  if [[ -n "${found}" ]]; then
    printf '%s' "${found}"
    return 0
  fi
  return 1
}

CONTAINER_NAME="$(discover_relay_container || true)"
if [[ -z "${CONTAINER_NAME}" ]]; then
  log_err "Could not find relay-server container; set RELAY_CONTAINER explicitly"
  exit 1
fi

if [[ -z "${PCA_DATA_DIR}" ]]; then
  PCA_DATA_DIR="$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/pca"}}{{.Source}}{{end}}{{end}}' "${CONTAINER_NAME}" 2>/dev/null || true)"
fi
if [[ -z "${PCA_DATA_DIR}" || ! -d "${PCA_DATA_DIR}" ]]; then
  log_err "Could not resolve host /var/lib/pca mount for ${CONTAINER_NAME}; set PCA_DATA_DIR explicitly"
  exit 1
fi

TARGET_DB="${PCA_DATA_DIR}/${DB_FILENAME}"

# Stage decompression on the same persistent filesystem as relay.db (avoids exhausting RAM tmpfs /tmp
# on 1 GB VPSs and guarantees atomic same-FS rename). Never delete TARGET_DB or PRE_RESTORE_DB in cleanup.
TMP_DIR=""
STAGED_TARGET=""
cleanup() {
  if [[ -n "${STAGED_TARGET}" && -e "${STAGED_TARGET}" ]]; then
    rm -f "${STAGED_TARGET}"
  fi
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT

TMP_DIR="$(mktemp -d "${PCA_DATA_DIR}/.kijiji-byor-restore.XXXXXX")"
VERIFIED_DB="${TMP_DIR}/restored.db"
gzip -dc "${BACKUP_FILE}" > "${VERIFIED_DB}"

if [[ ! -s "${VERIFIED_DB}" ]]; then
  log_err "Decompressed database is empty; aborting before stopping relay-server"
  exit 1
fi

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
    log_err "PRAGMA integrity_check failed on backup database (expected 'ok')"
    return 1
  fi
  return 0
}

verify_sqlite_integrity "${VERIFIED_DB}"
log_info "PRAGMA integrity_check passed (ok) on decompressed backup"

if [[ "${AUTO_CONFIRM}" != "yes" ]]; then
  if [[ ! -t 0 ]]; then
    log_err "Non-interactive restore requires --yes or KIJIJI_RESTORE_CONFIRM=yes"
    exit 1
  fi
  printf 'About to stop %s and restore %s -> %s.\nType RESTORE to continue: ' "${CONTAINER_NAME}" "${BACKUP_FILE}" "${TARGET_DB}"
  read -r REPLY_CONFIRM
  if [[ "${REPLY_CONFIRM}" != "RESTORE" ]]; then
    log_err "Restore cancelled by operator"
    exit 1
  fi
fi

WAS_RUNNING="$(docker inspect --format '{{.State.Running}}' "${CONTAINER_NAME}" 2>/dev/null || printf 'false')"
if [[ "${WAS_RUNNING}" == "true" ]]; then
  log_info "Stopping container ${CONTAINER_NAME}"
  docker stop "${CONTAINER_NAME}" >/dev/null
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
PRE_RESTORE_DB="${PCA_DATA_DIR}/${DB_FILENAME}.pre-restore-${STAMP}"
if [[ -e "${TARGET_DB}" ]]; then
  mv -f "${TARGET_DB}" "${PRE_RESTORE_DB}"
  chmod 0600 "${PRE_RESTORE_DB}" 2>/dev/null || true
  log_info "Archived previous database to ${PRE_RESTORE_DB}"
fi

# Move stale WAL/SHM sidecars out of the way so old WAL frames never corrupt the restored DB
for suffix in "-wal" "-shm"; do
  if [[ -e "${TARGET_DB}${suffix}" ]]; then
    mv -f "${TARGET_DB}${suffix}" "${PRE_RESTORE_DB}${suffix}"
    chmod 0600 "${PRE_RESTORE_DB}${suffix}" 2>/dev/null || true
  fi
done

STAGED_TARGET="${PCA_DATA_DIR}/.${DB_FILENAME}.restoring.${STAMP}"
mv -f "${VERIFIED_DB}" "${STAGED_TARGET}"
chown 65534:65534 "${STAGED_TARGET}"
chmod 0600 "${STAGED_TARGET}"
mv -f "${STAGED_TARGET}" "${TARGET_DB}"
STAGED_TARGET=""
log_info "Installed restored database at ${TARGET_DB} (owner=65534:65534 mode=0600)"

log_info "Starting container ${CONTAINER_NAME}"
docker start "${CONTAINER_NAME}" >/dev/null

DEADLINE=$(( $(date +%s) + RESTORE_HEALTH_TIMEOUT_SECS ))
LAST_STATUS="unknown"
while (( $(date +%s) < DEADLINE )); do
  LAST_STATUS="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "${CONTAINER_NAME}" 2>/dev/null || printf 'unknown')"
  if [[ "${LAST_STATUS}" == "healthy" ]]; then
    log_info "Restore succeeded: ${CONTAINER_NAME} is healthy (pre-restore archive: ${PRE_RESTORE_DB})"
    exit 0
  fi
  if [[ "${LAST_STATUS}" == "exited" || "${LAST_STATUS}" == "dead" ]]; then
    break
  fi
  sleep 2
done

log_err "Container ${CONTAINER_NAME} did not reach healthy status within ${RESTORE_HEALTH_TIMEOUT_SECS}s (last status: ${LAST_STATUS})"
log_err "Rollback hint: stop ${CONTAINER_NAME}, restore ${PRE_RESTORE_DB} (+ -wal/-shm if present) to ${TARGET_DB}, chown 65534:65534, and start ${CONTAINER_NAME}"
exit 1
