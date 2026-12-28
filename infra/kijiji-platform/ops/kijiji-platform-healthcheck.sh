#!/usr/bin/env bash
# Kijiji Neutral Platform VPS (`getkijiji.com`) — 5-Minute Non-Spending Synthetic Healthcheck
# Governed by ADR-0006 §18.4 & SEC-FC-12:
#   1. Loopback `platform-nip05` `/readyz` probe via container native `--healthcheck` & Docker status
#   2. Public `https://${PCA_PLATFORM_DOMAIN}/.well-known/nostr.json?name=__kijiji_probe__`
#      returns HTTP 200 with exact zero-enumeration body `{"names":{}}`
#   3. Public `https://docs.${PCA_PLATFORM_DOMAIN}/` returns HTTP 200
#   4. TLS certificate validity >= 14 days on BOTH `${PCA_PLATFORM_DOMAIN}` and `docs.${PCA_PLATFORM_DOMAIN}`
#   5. Disk utilization (`WARN >= 80%`, `CRIT >= 90%`) and latest backup age (`WARN > 36h`)
#   6. Strictly non-spending & zero secret echoing
#
# Exit codes:
#   0 = OK or WARN
#   2 = CRITICAL

set -euo pipefail
umask 077

PCA_PLATFORM_DOMAIN="${PCA_PLATFORM_DOMAIN:-getkijiji.com}"
PLATFORM_CONTAINER="${PLATFORM_CONTAINER:-}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/kijiji-platform}"
DISK_WARN_PCT="${DISK_WARN_PCT:-80}"
DISK_CRIT_PCT="${DISK_CRIT_PCT:-90}"
BACKUP_MAX_AGE_HOURS="${BACKUP_MAX_AGE_HOURS:-36}"
TLS_MIN_DAYS="${TLS_MIN_DAYS:-14}"
HTTP_TIMEOUT_SECS="${HTTP_TIMEOUT_SECS:-10}"

WARNINGS=()
CRITICALS=()

for num_var in DISK_WARN_PCT DISK_CRIT_PCT BACKUP_MAX_AGE_HOURS TLS_MIN_DAYS HTTP_TIMEOUT_SECS; do
  if [[ ! "${!num_var}" =~ ^[0-9]+$ ]]; then
    printf '%s [CRITICAL] kijiji-platform-healthcheck: %s must be a non-negative integer\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${num_var}" >&2
    exit 2
  fi
done

if [[ ! "${PCA_PLATFORM_DOMAIN}" =~ ^[A-Za-z0-9][A-Za-z0-9.-]{1,252}[A-Za-z0-9]$ ]]; then
  printf '%s [CRITICAL] kijiji-platform-healthcheck: invalid PCA_PLATFORM_DOMAIN\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >&2
  exit 2
fi

add_warn() {
  WARNINGS+=("$1")
}

add_crit() {
  CRITICALS+=("$1")
}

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

# 1. Loopback `platform-nip05` `/readyz` probe (via native `/relay-server --healthcheck` inside container)
RESOLVED_CONTAINER="$(discover_platform_container || true)"
if ! command -v docker >/dev/null 2>&1; then
  add_crit "docker CLI not available"
elif [[ -z "${RESOLVED_CONTAINER}" ]]; then
  add_crit "platform-nip05 container not found"
else
  RUNNING="$(docker inspect --format '{{.State.Running}}' "${RESOLVED_CONTAINER}" 2>/dev/null || printf 'false')"
  HEALTH="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "${RESOLVED_CONTAINER}" 2>/dev/null || printf 'unknown')"
  if [[ "${RUNNING}" != "true" || "${HEALTH}" != "healthy" ]]; then
    add_crit "platform-nip05 container unhealthy (running=${RUNNING}, health=${HEALTH})"
  elif ! docker exec "${RESOLVED_CONTAINER}" /relay-server --healthcheck >/dev/null 2>&1; then
    add_crit "platform-nip05 loopback /readyz probe failed"
  fi
fi

# 2 & 3. Public non-spending synthetic HTTPS probes
if ! command -v curl >/dev/null 2>&1; then
  add_crit "curl CLI not available for HTTPS probes"
else
  TMP_NOSTR="$(mktemp)"
  trap 'rm -f "${TMP_NOSTR}"' EXIT

  NOSTR_STATUS="$(curl -sS --max-time "${HTTP_TIMEOUT_SECS}" --proto '=https' --tlsv1.2 \
    -o "${TMP_NOSTR}" -w '%{http_code}' \
    "https://${PCA_PLATFORM_DOMAIN}/.well-known/nostr.json?name=__kijiji_probe__" 2>/dev/null || true)"
  NOSTR_STATUS="${NOSTR_STATUS:-000}"
  NOSTR_BODY="$(tr -d ' \t\r\n' < "${TMP_NOSTR}")"

  if [[ "${NOSTR_STATUS}" != "200" ]]; then
    add_crit "NIP-05 probe https://${PCA_PLATFORM_DOMAIN}/.well-known/nostr.json returned HTTP ${NOSTR_STATUS} (expected 200)"
  elif [[ "${NOSTR_BODY}" != '{"names":{}}' ]]; then
    add_crit "NIP-05 zero-enumeration probe returned unexpected JSON body"
  fi

  DOCS_STATUS="$(curl -sS --max-time "${HTTP_TIMEOUT_SECS}" --proto '=https' --tlsv1.2 \
    -o /dev/null -w '%{http_code}' \
    "https://docs.${PCA_PLATFORM_DOMAIN}/" 2>/dev/null || true)"
  DOCS_STATUS="${DOCS_STATUS:-000}"

  if [[ "${DOCS_STATUS}" != "200" ]]; then
    add_crit "Docs portal probe https://docs.${PCA_PLATFORM_DOMAIN}/ returned HTTP ${DOCS_STATUS} (expected 200)"
  fi
fi

# 4. TLS certificate validity >= TLS_MIN_DAYS (default 14 days) on root & docs origins
check_tls_cert_days() {
  local host="$1"
  if ! command -v openssl >/dev/null 2>&1; then
    add_warn "openssl CLI not available to verify TLS expiry for ${host}"
    return 0
  fi
  local end_date=""
  end_date="$(timeout "${HTTP_TIMEOUT_SECS}" openssl s_client -servername "${host}" -connect "${host}:443" </dev/null 2>/dev/null \
    | openssl x509 -noout -enddate 2>/dev/null | sed 's/^notAfter=//' || true)"
  if [[ -z "${end_date}" ]]; then
    add_crit "unable to read TLS certificate expiry for ${host}:443"
    return 0
  fi
  local exp_epoch=""
  exp_epoch="$(date -u -d "${end_date}" +%s 2>/dev/null || true)"
  if [[ -z "${exp_epoch}" || ! "${exp_epoch}" =~ ^[0-9]+$ ]]; then
    add_warn "unable to parse TLS certificate expiry date for ${host}"
    return 0
  fi
  local now_epoch=""
  now_epoch="$(date -u +%s)"
  local days_left=$(( (exp_epoch - now_epoch) / 86400 ))
  if (( days_left < TLS_MIN_DAYS )); then
    add_crit "TLS certificate for ${host} expires in ${days_left}d (< ${TLS_MIN_DAYS}d threshold)"
  fi
}

check_tls_cert_days "${PCA_PLATFORM_DOMAIN}"
check_tls_cert_days "docs.${PCA_PLATFORM_DOMAIN}"

# 5. Disk usage (`WARN >= 80%`, `CRIT >= 90%`) and backup freshness (`> 36h` warns)
DF_LINE="$(df -P / 2>/dev/null | awk 'NR==2 {print $5 " " $6}' || true)"
if [[ -n "${DF_LINE}" ]]; then
  USE_PCT="${DF_LINE%% *}"
  USE_PCT="${USE_PCT%%%}"
  if [[ "${USE_PCT}" =~ ^[0-9]+$ ]]; then
    if (( USE_PCT >= DISK_CRIT_PCT )); then
      add_crit "root filesystem usage is ${USE_PCT}% (>= ${DISK_CRIT_PCT}% critical)"
    elif (( USE_PCT >= DISK_WARN_PCT )); then
      add_warn "root filesystem usage is ${USE_PCT}% (>= ${DISK_WARN_PCT}% warning)"
    fi
  fi
fi

if [[ ! -d "${BACKUP_DIR}" ]]; then
  add_warn "backup directory missing: ${BACKUP_DIR}"
else
  LATEST_LINE="$(find "${BACKUP_DIR}" -maxdepth 1 -type f -name 'platform-nip05-*.db.gz' -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -n 1 || true)"
  if [[ -z "${LATEST_LINE}" ]]; then
    add_warn "no platform-nip05-*.db.gz backup archive found in ${BACKUP_DIR}"
  else
    LATEST_EPOCH_RAW="${LATEST_LINE%% *}"
    LATEST_EPOCH="${LATEST_EPOCH_RAW%%.*}"
    LATEST_FILE="${LATEST_LINE#* }"
    NOW_EPOCH="$(date -u +%s)"
    AGE_SECS=$(( NOW_EPOCH - LATEST_EPOCH ))
    if (( AGE_SECS > BACKUP_MAX_AGE_HOURS * 3600 )); then
      add_warn "latest backup $(basename "${LATEST_FILE}") is $(( AGE_SECS / 3600 ))h old (> ${BACKUP_MAX_AGE_HOURS}h)"
    fi
    if [[ ! -f "${LATEST_FILE}.sha256" ]]; then
      add_warn "latest backup missing checksum sidecar: $(basename "${LATEST_FILE}").sha256"
    fi
  fi
fi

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
printf '%s [%s] kijiji-platform-healthcheck domain=%s warnings=%d criticals=%d\n' \
  "${STAMP_UTC}" "${STATUS}" "${PCA_PLATFORM_DOMAIN}" "${#WARNINGS[@]}" "${#CRITICALS[@]}"

for w in "${WARNINGS[@]}"; do
  printf '%s [WARN] %s\n' "${STAMP_UTC}" "${w}"
done
for c in "${CRITICALS[@]}"; do
  printf '%s [CRITICAL] %s\n' "${STAMP_UTC}" "${c}" >&2
done

exit "${EXIT_CODE}"
