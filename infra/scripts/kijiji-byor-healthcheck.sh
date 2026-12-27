#!/usr/bin/env bash
# Kijiji BYOR Sovereign Node — Periodic Healthcheck & Alerting Script (1 GB RAM VPS-friendly)
#
# Verifies:
#   1. Docker relay container (`compose-relay-server-1` or compose service label) is running & healthy
#   2. Disk utilization across `/` (and data/backup mountpoints): WARN >= 80%, CRITICAL >= 90% (exits non-zero)
#   3. Latest backup archive age in BACKUP_DIR: WARN if missing or > 36 hours old
#   4. Public HTTPS `GET https://${PCA_RELAY_HOST}/` returns HTTP 200 with valid NIP-11 JSON
#   5. Public HTTPS `GET https://${PCA_RELAY_HOST}/admin/` returns HTTP 200
#   6. Optional HTTPS webhook alert (`KIJIJI_ALERT_WEBHOOK_URL`, unset by default) on WARN or CRITICAL
#
# Exit codes:
#   0 = OK or WARN (soft warning logged & optionally alerted)
#   2 = CRITICAL (service unhealthy, disk >= 90%, or HTTPS NIP-11 / Admin check failed)
#
# Environment overrides (optional):
#   PCA_RELAY_HOST            Relay public FQDN (auto-discovered from Caddy container or PCA_ENV_FILE if unset)
#   PCA_ENV_FILE              Optional path to infra/compose/.env (parsed read-only for PCA_RELAY_HOST only)
#   RELAY_CONTAINER           Relay container name (default: compose-relay-server-1 / compose label)
#   CADDY_CONTAINER           Caddy container name (default: compose-caddy-1 / compose label)
#   PCA_DATA_DIR              Optional host data dir to include in disk utilization check
#   BACKUP_DIR                Directory holding relay-*.db.gz backups (default: /var/backups/kijiji-byor)
#   DISK_WARN_PCT             Disk warning threshold percentage (default: 80)
#   DISK_CRIT_PCT             Disk critical threshold percentage (default: 90)
#   BACKUP_MAX_AGE_HOURS      Maximum backup age before WARN (default: 36)
#   HTTP_TIMEOUT_SECS         Curl timeout per HTTPS probe (default: 10)
#   KIJIJI_ALERT_WEBHOOK_URL  Optional HTTPS webhook URL for WARN/CRITICAL alerts (unset by default; never logged)

set -euo pipefail
umask 077

RELAY_CONTAINER="${RELAY_CONTAINER:-}"
CADDY_CONTAINER="${CADDY_CONTAINER:-}"
PCA_RELAY_HOST="${PCA_RELAY_HOST:-}"
PCA_ENV_FILE="${PCA_ENV_FILE:-}"
PCA_DATA_DIR="${PCA_DATA_DIR:-}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/kijiji-byor}"
DISK_WARN_PCT="${DISK_WARN_PCT:-80}"
DISK_CRIT_PCT="${DISK_CRIT_PCT:-90}"
BACKUP_MAX_AGE_HOURS="${BACKUP_MAX_AGE_HOURS:-36}"
HTTP_TIMEOUT_SECS="${HTTP_TIMEOUT_SECS:-10}"
KIJIJI_ALERT_WEBHOOK_URL="${KIJIJI_ALERT_WEBHOOK_URL:-}"

WARNINGS=()
CRITICALS=()

for num_var in DISK_WARN_PCT DISK_CRIT_PCT BACKUP_MAX_AGE_HOURS HTTP_TIMEOUT_SECS; do
  if [[ ! "${!num_var}" =~ ^[0-9]+$ ]]; then
    printf '%s [CRITICAL] kijiji-byor-healthcheck: %s must be a non-negative integer\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${num_var}" >&2
    exit 2
  fi
done

add_warn() {
  WARNINGS+=("$1")
}

add_crit() {
  CRITICALS+=("$1")
}

discover_container() {
  local explicit="$1"
  local default_name="$2"
  local service_label="$3"
  if [[ -n "${explicit}" ]]; then
    printf '%s' "${explicit}"
    return 0
  fi
  if ! command -v docker >/dev/null 2>&1; then
    return 1
  fi
  if docker container inspect "${default_name}" >/dev/null 2>&1; then
    printf '%s' "${default_name}"
    return 0
  fi
  local found=""
  found="$(docker ps -aq --filter "label=com.docker.compose.service=${service_label}" | head -n 1 || true)"
  if [[ -n "${found}" ]]; then
    printf '%s' "${found}"
    return 0
  fi
  return 1
}

# Safely read PCA_RELAY_HOST from an env file without sourcing executable shell code
extract_relay_host_from_env_file() {
  local env_file="$1"
  if [[ ! -f "${env_file}" || ! -r "${env_file}" ]]; then
    return 1
  fi
  local raw=""
  raw="$(grep -E '^[[:space:]]*PCA_RELAY_HOST=' "${env_file}" | tail -n 1 | sed -E 's/^[[:space:]]*PCA_RELAY_HOST=//; s/[[:space:]]*#.*$//; s/^["'"'"']//; s/["'"'"']$//; s/[[:space:]]+$//' || true)"
  if [[ -n "${raw}" ]]; then
    printf '%s' "${raw}"
    return 0
  fi
  return 1
}

discover_relay_host() {
  if [[ -n "${PCA_RELAY_HOST}" ]]; then
    printf '%s' "${PCA_RELAY_HOST}"
    return 0
  fi
  if [[ -n "${PCA_ENV_FILE}" ]]; then
    local from_file=""
    from_file="$(extract_relay_host_from_env_file "${PCA_ENV_FILE}" || true)"
    if [[ -n "${from_file}" ]]; then
      printf '%s' "${from_file}"
      return 0
    fi
  fi
  local caddy_name=""
  caddy_name="$(discover_container "${CADDY_CONTAINER}" "compose-caddy-1" "caddy" || true)"
  if [[ -n "${caddy_name}" ]] && command -v docker >/dev/null 2>&1; then
    local from_caddy=""
    from_caddy="$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "${caddy_name}" 2>/dev/null | awk -F= '$1=="PCA_RELAY_HOST" {print $2; exit}' || true)"
    if [[ -n "${from_caddy}" ]]; then
      printf '%s' "${from_caddy}"
      return 0
    fi
  fi
  return 1
}

# 1. Docker relay-server health check
RESOLVED_RELAY_CONTAINER="$(discover_container "${RELAY_CONTAINER}" "compose-relay-server-1" "relay-server" || true)"
if ! command -v docker >/dev/null 2>&1; then
  add_crit "docker CLI not available"
elif [[ -z "${RESOLVED_RELAY_CONTAINER}" ]]; then
  add_crit "relay-server container not found (expected compose-relay-server-1)"
else
  RELAY_RUNNING="$(docker inspect --format '{{.State.Running}}' "${RESOLVED_RELAY_CONTAINER}" 2>/dev/null || printf 'false')"
  RELAY_HEALTH="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "${RESOLVED_RELAY_CONTAINER}" 2>/dev/null || printf 'unknown')"
  if [[ "${RELAY_RUNNING}" != "true" || "${RELAY_HEALTH}" != "healthy" ]]; then
    add_crit "container ${RESOLVED_RELAY_CONTAINER} unhealthy (running=${RELAY_RUNNING}, health=${RELAY_HEALTH})"
  fi
  if [[ -z "${PCA_DATA_DIR}" ]]; then
    PCA_DATA_DIR="$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/pca"}}{{.Source}}{{end}}{{end}}' "${RESOLVED_RELAY_CONTAINER}" 2>/dev/null || true)"
  fi
fi

# 2. Disk usage check (WARN >= 80%, CRITICAL >= 90%)
CHECK_PATHS=("/")
if [[ -n "${PCA_DATA_DIR}" && -d "${PCA_DATA_DIR}" ]]; then
  CHECK_PATHS+=("${PCA_DATA_DIR}")
fi
if [[ -d "${BACKUP_DIR}" ]]; then
  CHECK_PATHS+=("${BACKUP_DIR}")
fi

SEEN_MOUNTS="|"
for target_path in "${CHECK_PATHS[@]}"; do
  DF_LINE="$(df -P "${target_path}" 2>/dev/null | awk 'NR==2 {print $5 " " $6}' || true)"
  if [[ -z "${DF_LINE}" ]]; then
    add_warn "could not read disk utilization for ${target_path}"
    continue
  fi
  USE_PCT="${DF_LINE%% *}"
  USE_PCT="${USE_PCT%%%}"
  MOUNT_PT="${DF_LINE#* }"
  if [[ "${SEEN_MOUNTS}" == *"|${MOUNT_PT}|"* ]]; then
    continue
  fi
  SEEN_MOUNTS="${SEEN_MOUNTS}${MOUNT_PT}|"

  if [[ ! "${USE_PCT}" =~ ^[0-9]+$ ]]; then
    add_warn "unexpected disk usage output for ${MOUNT_PT}"
    continue
  fi
  if (( USE_PCT >= DISK_CRIT_PCT )); then
    add_crit "disk usage on ${MOUNT_PT} is ${USE_PCT}% (>= ${DISK_CRIT_PCT}% critical threshold)"
  elif (( USE_PCT >= DISK_WARN_PCT )); then
    add_warn "disk usage on ${MOUNT_PT} is ${USE_PCT}% (>= ${DISK_WARN_PCT}% warning threshold)"
  fi
done

# 3. Latest backup age check (> 36h warns)
if [[ ! -d "${BACKUP_DIR}" ]]; then
  add_warn "backup directory missing: ${BACKUP_DIR}"
else
  LATEST_LINE="$(find "${BACKUP_DIR}" -maxdepth 1 -type f -name 'relay-*.db.gz' -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -n 1 || true)"
  if [[ -z "${LATEST_LINE}" ]]; then
    add_warn "no relay-*.db.gz backup archive found in ${BACKUP_DIR}"
  else
    LATEST_EPOCH_RAW="${LATEST_LINE%% *}"
    LATEST_EPOCH="${LATEST_EPOCH_RAW%%.*}"
    LATEST_FILE="${LATEST_LINE#* }"
    NOW_EPOCH="$(date +%s)"
    AGE_SECS=$(( NOW_EPOCH - LATEST_EPOCH ))
    MAX_AGE_SECS=$(( BACKUP_MAX_AGE_HOURS * 3600 ))
    if (( AGE_SECS > MAX_AGE_SECS )); then
      AGE_HOURS=$(( AGE_SECS / 3600 ))
      add_warn "latest backup $(basename "${LATEST_FILE}") is ${AGE_HOURS}h old (> ${BACKUP_MAX_AGE_HOURS}h threshold)"
    fi
    if [[ ! -f "${LATEST_FILE}.sha256" ]]; then
      add_warn "latest backup missing checksum sidecar: $(basename "${LATEST_FILE}").sha256"
    fi
  fi
fi

# 4 & 5. HTTPS NIP-11 (`GET https://${PCA_RELAY_HOST}/`) & Admin Dashboard (`GET https://${PCA_RELAY_HOST}/admin/`)
RESOLVED_RELAY_HOST="$(discover_relay_host || true)"
if [[ -z "${RESOLVED_RELAY_HOST}" ]]; then
  add_crit "PCA_RELAY_HOST is unset and could not be discovered from Caddy container"
elif [[ ! "${RESOLVED_RELAY_HOST}" =~ ^[A-Za-z0-9][A-Za-z0-9.-]{1,252}[A-Za-z0-9]$ ]]; then
  add_crit "PCA_RELAY_HOST contains invalid hostname characters"
elif ! command -v curl >/dev/null 2>&1; then
  add_crit "curl CLI not available for HTTPS endpoint probes"
else
  TMP_NIP11="$(mktemp)"
  trap 'rm -f "${TMP_NIP11}"' EXIT

  NIP11_STATUS="$(curl -sS --max-time "${HTTP_TIMEOUT_SECS}" --proto '=https' --tlsv1.2 \
    -H 'Accept: application/nostr+json' \
    -o "${TMP_NIP11}" -w '%{http_code}' \
    "https://${RESOLVED_RELAY_HOST}/" 2>/dev/null || true)"
  NIP11_STATUS="${NIP11_STATUS:-000}"

  if [[ "${NIP11_STATUS}" != "200" ]]; then
    add_crit "HTTPS NIP-11 probe https://${RESOLVED_RELAY_HOST}/ returned HTTP ${NIP11_STATUS} (expected 200)"
  elif ! grep -q '"supported_nips"' "${TMP_NIP11}"; then
    add_crit "HTTPS NIP-11 probe https://${RESOLVED_RELAY_HOST}/ returned HTTP 200 without valid NIP-11 JSON"
  fi

  ADMIN_STATUS="$(curl -sS --max-time "${HTTP_TIMEOUT_SECS}" --proto '=https' --tlsv1.2 \
    -o /dev/null -w '%{http_code}' \
    "https://${RESOLVED_RELAY_HOST}/admin/" 2>/dev/null || true)"
  ADMIN_STATUS="${ADMIN_STATUS:-000}"

  if [[ "${ADMIN_STATUS}" != "200" ]]; then
    add_crit "HTTPS Admin Dashboard probe https://${RESOLVED_RELAY_HOST}/admin/ returned HTTP ${ADMIN_STATUS} (expected 200)"
  fi
fi

# Determine overall status
STATUS="OK"
EXIT_CODE=0
if (( ${#CRITICALS[@]} > 0 )); then
  STATUS="CRITICAL"
  EXIT_CODE=2
elif (( ${#WARNINGS[@]} > 0 )); then
  STATUS="WARN"
  EXIT_CODE=0
fi

STAMP_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
HOST_LABEL="${RESOLVED_RELAY_HOST:-unknown-host}"

SUMMARY_PARTS=()
if (( ${#CRITICALS[@]} > 0 )); then
  for item in "${CRITICALS[@]}"; do
    SUMMARY_PARTS+=("CRIT: ${item}")
  done
fi
if (( ${#WARNINGS[@]} > 0 )); then
  for item in "${WARNINGS[@]}"; do
    SUMMARY_PARTS+=("WARN: ${item}")
  done
fi

if (( ${#SUMMARY_PARTS[@]} == 0 )); then
  SUMMARY="all checks passed (container=${RESOLVED_RELAY_CONTAINER:-n/a}, host=${HOST_LABEL})"
else
  SUMMARY="${SUMMARY_PARTS[0]}"
  for (( idx = 1; idx < ${#SUMMARY_PARTS[@]}; idx += 1 )); do
    SUMMARY="${SUMMARY}; ${SUMMARY_PARTS[idx]}"
  done
fi

printf '%s [%s] kijiji-byor-healthcheck: %s\n' "${STAMP_UTC}" "${STATUS}" "${SUMMARY}"

# 6. Optional HTTPS webhook alert on WARN or CRITICAL (passed via curl stdin config; never in argv or logs)
if [[ "${STATUS}" != "OK" && -n "${KIJIJI_ALERT_WEBHOOK_URL}" ]]; then
  WEBHOOK_FORBIDDEN_RE='[[:cntrl:][:space:]"\\]'
  if [[ "${KIJIJI_ALERT_WEBHOOK_URL}" != https://* ]] \
    || [[ "${KIJIJI_ALERT_WEBHOOK_URL}" == https:// ]] \
    || [[ "${KIJIJI_ALERT_WEBHOOK_URL}" =~ ${WEBHOOK_FORBIDDEN_RE} ]]; then
    printf '%s [WARN] kijiji-byor-healthcheck: refusing invalid or non-HTTPS KIJIJI_ALERT_WEBHOOK_URL\n' "${STAMP_UTC}" >&2
  elif command -v curl >/dev/null 2>&1; then
    if command -v python3 >/dev/null 2>&1; then
      PAYLOAD="$(python3 - "${STATUS}" "${HOST_LABEL}" "${STAMP_UTC}" "${SUMMARY}" <<'PY'
import json
import sys

print(json.dumps({
    "service": "kijiji-byor-healthcheck",
    "status": sys.argv[1],
    "relay_host": sys.argv[2],
    "timestamp_utc": sys.argv[3],
    "summary": sys.argv[4],
}))
PY
)"
    else
      SAFE_SUMMARY="$(printf '%s' "${SUMMARY}" | tr '\n\r\t' '   ' | sed 's/\\/\\\\/g; s/"/\\"/g')"
      PAYLOAD="{\"service\":\"kijiji-byor-healthcheck\",\"status\":\"${STATUS}\",\"relay_host\":\"${HOST_LABEL}\",\"timestamp_utc\":\"${STAMP_UTC}\",\"summary\":\"${SAFE_SUMMARY}\"}"
    fi
    if ! printf 'url = "%s"\n' "${KIJIJI_ALERT_WEBHOOK_URL}" | curl -fsS --config - --max-time 10 --proto '=https' --tlsv1.2 \
      -H 'Content-Type: application/json' \
      -d "${PAYLOAD}" >/dev/null 2>&1; then
      printf '%s [WARN] kijiji-byor-healthcheck: alert webhook delivery failed\n' "${STAMP_UTC}" >&2
    fi
  fi
fi

exit "${EXIT_CODE}"
