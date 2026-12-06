#!/usr/bin/env bash
# Bootstrap idempotente de SentinelAI en Ubuntu 24.04 LTS (AWS EC2 t3.medium).
#
# Uso (como root, con el repositorio clonado en /opt/sentinelai):
#   cp deploy/.env.prod.example deploy/.env.prod   # editar y reemplazar CHANGE_ME
#   sudo ./deploy/bootstrap_ec2.sh
#
# Variables opcionales:
#   SENTINEL_SITE_SLUG / SENTINEL_SITE_NAME / SENTINEL_SENSOR_NAME
#   SENTINEL_DEMO_ACTIVE_RESPONSE=1   Aprovisiona el sitio con respuesta activa
#                                     y modo informativo deshabilitado.
#   SENTINEL_SKIP_CADDY=1             No instala/configura Caddy (pruebas sin dominio).
#   SENTINEL_SWAP_SIZE_GB=2           Tamaño del swapfile si no hay swap.
set -Eeuo pipefail

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$DEPLOY_DIR")"
BACKEND_DIR="$REPO_DIR/SentinelAI-Backend"
ENV_FILE="$DEPLOY_DIR/.env.prod"
SENSOR_ENV_FILE="$DEPLOY_DIR/.sensor.env"
COMPOSE=(docker compose -f "$DEPLOY_DIR/docker-compose.prod.yml" --env-file "$ENV_FILE")
PYTHON_BIN="$BACKEND_DIR/.venv/bin/python"
SERVICE_USER="sentinelai"
SHIM_DIR="/usr/local/lib/sentinelai/bin"
SITE_SLUG="${SENTINEL_SITE_SLUG:-deposito-central}"
SITE_NAME="${SENTINEL_SITE_NAME:-Depósito Central}"
SENSOR_NAME="${SENTINEL_SENSOR_NAME:-sensor-demo}"
SWAP_SIZE_GB="${SENTINEL_SWAP_SIZE_GB:-2}"

export DEBIAN_FRONTEND=noninteractive

log() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
trap 'die "Falló la línea $LINENO (comando: $BASH_COMMAND)"' ERR

# Carga .env.prod en el entorno del proceso actual (solo en subshells que lo piden).
with_env() { ( set -a; . "$ENV_FILE"; set +a; "$@" ); }

preflight() {
    [[ $EUID -eq 0 ]] || die "Ejecutar como root: sudo $0"
    if [[ -r /etc/os-release ]]; then
        . /etc/os-release
        if [[ "${ID:-}" != "ubuntu" || "${VERSION_ID:-}" != "24.04" ]]; then
            warn "Pensado para Ubuntu 24.04 LTS (detectado: ${PRETTY_NAME:-desconocido})."
        fi
    fi
    [[ -f "$BACKEND_DIR/main.py" ]] || die "No se encontró $BACKEND_DIR/main.py"
    [[ -f "$ENV_FILE" ]] || die "Falta $ENV_FILE. Copiar deploy/.env.prod.example y completarlo."
    if grep -Eq '^[^#].*CHANGE_ME' "$ENV_FILE"; then
        die "$ENV_FILE todavía contiene valores CHANGE_ME: reemplazarlos antes de continuar."
    fi
    local var
    for var in SENTINEL_API_DOMAIN POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB \
               DATABASE_URL SENTINEL_ADMIN_TOKEN_SHA256 SENTINEL_LOG_DIR; do
        grep -Eq "^${var}=.+" "$ENV_FILE" || die "Falta ${var} en $ENV_FILE"
    done
    grep -Eq '^SENTINEL_ADMIN_TOKEN_SHA256=[0-9a-fA-F]{64}$' "$ENV_FILE" \
        || die "SENTINEL_ADMIN_TOKEN_SHA256 debe ser un SHA-256 hexadecimal de 64 caracteres."
    chmod 600 "$ENV_FILE"
    [[ -f "$REPO_DIR/SentinelAI-Model/models/sentinel_model.h5" \
        && -f "$REPO_DIR/SentinelAI-Model/models/sentinel_scaler.save" ]] \
        || die "Faltan sentinel_model.h5 / sentinel_scaler.save en SentinelAI-Model/models/ (el .h5 no está versionado: copiarlo con scp)."
    ok "Chequeos previos correctos (repo: $REPO_DIR)"
}

install_base_packages() {
    log "Instalando paquetes base"
    apt-get update -qq
    apt-get install -y -qq ca-certificates curl gnupg openssl iptables \
        python3 python3-venv python3-pip docker.io docker-compose-v2 >/dev/null
    systemctl enable --now docker >/dev/null
    ok "Paquetes base y Docker listos"
}

ensure_swap() {
    if [[ -n "$(swapon --show --noheadings)" ]]; then
        ok "Swap ya configurado: $(swapon --show --noheadings | awk '{print $1, $3}' | paste -sd ';')"
        return
    fi
    if [[ -e /swapfile ]]; then
        warn "/swapfile existe pero está inactivo; se intenta activarlo."
    else
        log "Creando swapfile de ${SWAP_SIZE_GB} GB"
        fallocate -l "${SWAP_SIZE_GB}G" /swapfile 2>/dev/null \
            || dd if=/dev/zero of=/swapfile bs=1M count=$((SWAP_SIZE_GB * 1024)) status=none
        chmod 600 /swapfile
        mkswap /swapfile >/dev/null
    fi
    swapon /swapfile
    grep -qs '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    ok "Swap activo"
}

ensure_service_user() {
    if ! id "$SERVICE_USER" >/dev/null 2>&1; then
        useradd --system --home-dir /var/lib/sentinelai --shell /usr/sbin/nologin "$SERVICE_USER"
        ok "Usuario de servicio $SERVICE_USER creado"
    fi
    # El servicio debe poder recorrer y leer el repositorio (no sirve /home/<usuario>, modo 750).
    runuser -u "$SERVICE_USER" -- test -r "$BACKEND_DIR/main.py" \
        || die "El usuario $SERVICE_USER no puede leer $REPO_DIR. Clonar el repo en /opt/sentinelai."
}

setup_python() {
    log "Preparando entorno virtual y dependencias (TensorFlow tarda varios minutos)"
    [[ -x "$PYTHON_BIN" ]] || python3 -m venv "$BACKEND_DIR/.venv"
    "$PYTHON_BIN" -m pip install --quiet --upgrade pip
    "$PYTHON_BIN" -m pip install --quiet --no-cache-dir -r "$BACKEND_DIR/requirements.txt"
    ok "Dependencias de Python instaladas"
}

install_iptables_shim() {
    # El backend ejecuta `sudo -n iptables ...`; el servicio no usa sudo (solo CAP_NET_ADMIN).
    # Este shim descarta las opciones de sudo y ejecuta únicamente iptables.
    install -d -m 755 "$SHIM_DIR"
    cat > "$SHIM_DIR/sudo" <<'SHIM'
#!/bin/sh
# Shim de sudo para sentinelai-backend.service: solo reenvía iptables.
while [ "${1#-}" != "$1" ]; do shift; done
if [ "$1" = "iptables" ]; then
    shift
    exec /usr/sbin/iptables "$@"
fi
echo "sudo-shim: comando no permitido: $1" >&2
exit 1
SHIM
    chmod 755 "$SHIM_DIR/sudo"
    # iptables -w usa /run/xtables.lock; un usuario sin DAC_OVERRIDE necesita poder abrirlo.
    echo 'f /run/xtables.lock 0666 root root -' > /etc/tmpfiles.d/sentinelai-xtables.conf
    systemd-tmpfiles --create /etc/tmpfiles.d/sentinelai-xtables.conf
    ok "Shim de iptables instalado en $SHIM_DIR"
}

start_postgres() {
    log "Levantando PostgreSQL 16 (solo 127.0.0.1:5432)"
    "${COMPOSE[@]}" up -d
    local i status
    for i in $(seq 1 60); do
        status="$(docker inspect -f '{{.State.Health.Status}}' sentinel-postgres-prod 2>/dev/null || true)"
        [[ "$status" == "healthy" ]] && { ok "PostgreSQL saludable"; return; }
        sleep 2
    done
    docker logs --tail 30 sentinel-postgres-prod >&2 || true
    die "PostgreSQL no alcanzó estado healthy"
}

run_migrations() {
    log "Ejecutando migraciones"
    (
        cd "$BACKEND_DIR"
        export PYTHONDONTWRITEBYTECODE=1 TF_CPP_MIN_LOG_LEVEL=3
        set -a; . "$ENV_FILE"; set +a
        # Esquema nuevo (idempotente) y luego la migración del bloque 75 % (idempotente).
        "$PYTHON_BIN" -c 'from database import create_database_tables; create_database_tables()'
        "$PYTHON_BIN" migrate_75.py
    )
    ok "Esquema y triggers de auditoría listos"
}

provision_demo_site() {
    if [[ -s "$SENSOR_ENV_FILE" ]]; then
        ok "Sensor demo ya aprovisionado ($SENSOR_ENV_FILE); se omite"
        return
    fi
    log "Aprovisionando sitio '$SITE_SLUG' y sensor '$SENSOR_NAME'"
    local extra=() output token
    if [[ "${SENTINEL_DEMO_ACTIVE_RESPONSE:-0}" == "1" ]]; then
        extra=(--active-response --disable-informative-only)
    fi
    if ! output="$(cd "$BACKEND_DIR" && with_env env PYTHONDONTWRITEBYTECODE=1 "$PYTHON_BIN" provision_sensor.py \
            --site-slug "$SITE_SLUG" --site-name "$SITE_NAME" --sensor-name "$SENSOR_NAME" "${extra[@]}" 2>&1)"; then
        printf '%s\n' "$output" >&2
        die "No se pudo aprovisionar el sensor. Si ya existe, su token no es recuperable: usar otro SENTINEL_SENSOR_NAME."
    fi
    token="$(printf '%s\n' "$output" | sed -n 's/^SENTINEL_SENSOR_TOKEN=//p' | head -n1)"
    [[ -n "$token" ]] || die "provision_sensor.py no devolvió un token"
    ( umask 077; printf 'SENTINEL_SENSOR_TOKEN=%s\n' "$token" > "$SENSOR_ENV_FILE" )
    # Que el usuario que invocó sudo pueda leerlo para run_demo_replay.sh.
    [[ -n "${SUDO_USER:-}" ]] && chown "$SUDO_USER" "$SENSOR_ENV_FILE" "$ENV_FILE" || true
    ok "Token del sensor guardado en $SENSOR_ENV_FILE (modo 600; no se imprime)"
}

install_caddy() {
    if [[ "${SENTINEL_SKIP_CADDY:-0}" == "1" ]]; then
        warn "SENTINEL_SKIP_CADDY=1: se omite Caddy (la API solo será accesible en 127.0.0.1:8000)"
        return
    fi
    local domain
    domain="$(sed -n 's/^SENTINEL_API_DOMAIN=//p' "$ENV_FILE" | head -n1)"
    if ! command -v caddy >/dev/null 2>&1; then
        log "Instalando Caddy (repositorio oficial)"
        install -d -m 755 /usr/share/keyrings
        curl -fsSL 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
            | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
        curl -fsSL 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
            > /etc/apt/sources.list.d/caddy-stable.list
        apt-get update -qq
        apt-get install -y -qq caddy >/dev/null
    fi
    log "Configurando Caddy para $domain"
    [[ -f /etc/caddy/Caddyfile.orig ]] || cp -n /etc/caddy/Caddyfile /etc/caddy/Caddyfile.orig 2>/dev/null || true
    install -m 644 "$DEPLOY_DIR/Caddyfile" /etc/caddy/Caddyfile
    # Solo el dominio llega a Caddy: nunca exponerle .env.prod completo.
    printf 'SENTINEL_API_DOMAIN=%s\n' "$domain" > /etc/caddy/sentinel.env
    chmod 644 /etc/caddy/sentinel.env
    install -d /etc/systemd/system/caddy.service.d
    printf '[Service]\nEnvironmentFile=/etc/caddy/sentinel.env\n' \
        > /etc/systemd/system/caddy.service.d/sentinelai.conf
    systemctl daemon-reload
    ( set -a; . /etc/caddy/sentinel.env; set +a
      caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null )
    systemctl enable caddy >/dev/null
    systemctl restart caddy
    ok "Caddy activo (TLS 1.3 mínimo, certificado vía Let's Encrypt si el DNS ya apunta a este host)"
}

install_service() {
    log "Instalando unidad systemd"
    sed "s#/opt/sentinelai#${REPO_DIR}#g" "$DEPLOY_DIR/sentinelai-backend.service" \
        > /etc/systemd/system/sentinelai-backend.service
    systemctl daemon-reload
    systemctl enable sentinelai-backend >/dev/null
    systemctl restart sentinelai-backend
    ok "Servicio sentinelai-backend habilitado e iniciado"
}

wait_for_health() {
    log "Validando http://127.0.0.1:8000/health (la carga de TensorFlow puede tardar)"
    local i body
    for i in $(seq 1 90); do
        body="$(curl -fsS --max-time 5 http://127.0.0.1:8000/health 2>/dev/null || true)"
        if [[ "$body" == *'"status":"ok"'* ]]; then
            ok "Backend saludable: $body"
            return
        fi
        sleep 2
    done
    journalctl -u sentinelai-backend -n 40 --no-pager >&2 || true
    die "El backend no respondió status=ok en /health (última respuesta: ${body:-ninguna})"
}

main() {
    preflight
    install_base_packages
    ensure_swap
    ensure_service_user
    setup_python
    install_iptables_shim
    start_postgres
    run_migrations
    provision_demo_site
    install_service
    wait_for_health
    install_caddy
    ok "Bootstrap completo. Siguiente paso: apuntar el DNS del dominio a la IP pública y ejecutar deploy/run_demo_replay.sh"
}

main "$@"
