#!/usr/bin/env bash
# Dispara el replay de 100 flujos (80 benignos + 20 ataques) durante la defensa.
#
# Uso:
#   ./deploy/run_demo_replay.sh            # https://$SENTINEL_API_DOMAIN
#   ./deploy/run_demo_replay.sh --local    # http://127.0.0.1:8000 (sin TLS)
#
# Token del sensor: variable SENTINEL_SENSOR_TOKEN o, si no está definida, deploy/.sensor.env.
# Dominio: variable SENTINEL_API_DOMAIN o, si no está definida, deploy/.env.prod.
# CSV: SENTINEL_REPLAY_CSV_FILE (por defecto SentinelAI-Model/data/Wednesday-workingHours.pcap_ISCX.csv).
set -Eeuo pipefail

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$DEPLOY_DIR")"
PYTHON_BIN="$REPO_DIR/SentinelAI-Backend/.venv/bin/python"
MODE="remote"

die() { printf '[x] %s\n' "$*" >&2; exit 1; }

case "${1:-}" in
    --local) MODE="local" ;;
    -h|--help) sed -n '2,10p' "${BASH_SOURCE[0]}"; exit 0 ;;
    "") ;;
    *) die "Opción desconocida: $1 (usar --local o --help)" ;;
esac

# Lee VAR=valor sin ejecutar el archivo (no hace source de secretos).
read_var() {
    local file="$1" var="$2"
    [[ -r "$file" ]] || return 0
    sed -n "s/^${var}=//p" "$file" | head -n1
}

if [[ -z "${SENTINEL_SENSOR_TOKEN:-}" ]]; then
    SENTINEL_SENSOR_TOKEN="$(read_var "$DEPLOY_DIR/.sensor.env" SENTINEL_SENSOR_TOKEN)"
fi
[[ -n "${SENTINEL_SENSOR_TOKEN:-}" ]] \
    || die "Falta SENTINEL_SENSOR_TOKEN (exportarlo o ejecutar bootstrap_ec2.sh para generar deploy/.sensor.env)."
export SENTINEL_SENSOR_TOKEN

if [[ "$MODE" == "local" ]]; then
    BASE_URL="http://127.0.0.1:8000"
else
    DOMAIN="${SENTINEL_API_DOMAIN:-$(read_var "$DEPLOY_DIR/.env.prod" SENTINEL_API_DOMAIN)}"
    DOMAIN="${DOMAIN:-$(read_var /etc/caddy/sentinel.env SENTINEL_API_DOMAIN)}"
    [[ -n "$DOMAIN" ]] || die "No se pudo determinar SENTINEL_API_DOMAIN (usar --local o exportarlo)."
    BASE_URL="https://${DOMAIN}"
fi

[[ -x "$PYTHON_BIN" ]] || die "Falta $PYTHON_BIN (ejecutar bootstrap_ec2.sh)."
export SENTINEL_REPLAY_CSV_FILE="${SENTINEL_REPLAY_CSV_FILE:-$REPO_DIR/SentinelAI-Model/data/Wednesday-workingHours.pcap_ISCX.csv}"
[[ -f "$SENTINEL_REPLAY_CSV_FILE" ]] \
    || die "No existe el CSV de replay: $SENTINEL_REPLAY_CSV_FILE (copiarlo con scp o exportar SENTINEL_REPLAY_CSV_FILE)."

printf '[*] Verificando %s/health ...\n' "$BASE_URL"
HEALTH="$(curl -fsS --max-time 10 "$BASE_URL/health")" \
    || die "La API no responde en $BASE_URL/health (¿DNS, Security Group o servicio caído?)."
[[ "$HEALTH" == *'"status":"ok"'* ]] || die "La API respondió degradada: $HEALTH"

export SENTINEL_API_URL="$BASE_URL/ingest"
printf '[*] Iniciando replay de 100 flujos hacia %s\n' "$SENTINEL_API_URL"
cd "$REPO_DIR/SentinelAI-Edge"
exec "$PYTHON_BIN" demo_replay.py
