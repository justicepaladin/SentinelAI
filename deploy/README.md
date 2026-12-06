# Despliegue productivo de SentinelAI en AWS EC2 (RNF-07)

Kit para publicar el backend detrás de **Caddy con TLS 1.3 mínimo** en una instancia **EC2 `t3.medium`** (AWS Academy, Ubuntu 24.04 LTS). Todo lo de esta carpeta es aditivo: no modifica el backend, el modelo ni los tests.

| Archivo | Función |
| --- | --- |
| `docker-compose.prod.yml` | PostgreSQL 16 en `127.0.0.1:5432`, volumen persistente, healthcheck. |
| `.env.prod.example` | Plantilla de variables (copiar a `.env.prod`, ignorado por git). |
| `Caddyfile` | HTTPS con `protocols tls1.3`, headers de seguridad y bloqueo externo de `/metrics`, `/docs`, `/redoc`, `/openapi.json`. |
| `sentinelai-backend.service` | Uvicorn en `127.0.0.1:8000`, 1 worker, `CAP_NET_ADMIN` para `iptables`. |
| `bootstrap_ec2.sh` | Instalación idempotente completa. |
| `run_demo_replay.sh` | Replay de 100 flujos durante la defensa. |

```
Internet ──443/TLS1.3──▶ Caddy ──127.0.0.1:8000──▶ Uvicorn (1 worker) ──127.0.0.1:5432──▶ PostgreSQL
```

## 1. Instancia y Security Group

- AMI **Ubuntu Server 24.04 LTS**, tipo **t3.medium** (2 vCPU, 4 GB), disco **≥ 20 GB** (TensorFlow ocupa ~2 GB).
- Asociar una **Elastic IP** si el laboratorio lo permite; si no, la IP pública cambia en cada arranque (ver paso 6).
- Security Group de entrada:

| Puerto | Origen | Motivo |
| --- | --- | --- |
| 22/TCP | Tu IP pública (`/32`) | SSH. Nunca `0.0.0.0/0`. |
| 80/TCP | `0.0.0.0/0` | Desafío HTTP-01 de Let's Encrypt y redirección a HTTPS. |
| 443/TCP | `0.0.0.0/0` | API (sensores y consola web). |

No abrir 5432 ni 8000: ambos escuchan solo en loopback.

## 2. DNS en Cloudflare

Registro **A** `api.sentinelai.ar` → IP pública de la instancia, en modo **DNS only** (nube gris). Con el proxy naranja de Cloudflare el TLS 1.3 de Caddy no sería el que ve el cliente y la emisión del certificado se complica.

## 3. Código y artefactos del modelo

```bash
sudo git clone <URL_DEL_REPO> /opt/sentinelai
sudo chown -R "$USER": /opt/sentinelai
cd /opt/sentinelai && git checkout 100
```

Clonar en `/opt/sentinelai` (no en `/home`): el usuario de servicio `sentinelai` debe poder leer el repositorio. El `.h5` no está versionado; copiarlo desde tu máquina:

```bash
scp SentinelAI-Model/models/sentinel_model.h5 SentinelAI-Model/models/sentinel_scaler.save \
    ubuntu@<IP>:/opt/sentinelai/SentinelAI-Model/models/
# Solo para la demo en vivo (el replay lee este CSV):
scp SentinelAI-Model/data/Wednesday-workingHours.pcap_ISCX.csv \
    ubuntu@<IP>:/opt/sentinelai/SentinelAI-Model/data/
```

## 4. Configuración

```bash
cp deploy/.env.prod.example deploy/.env.prod && chmod 600 deploy/.env.prod
openssl rand -hex 24                                   # → POSTGRES_PASSWORD (y en DATABASE_URL)
TOKEN_ADMIN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
printf '%s' "$TOKEN_ADMIN" | sha256sum | cut -d' ' -f1  # → SENTINEL_ADMIN_TOKEN_SHA256
echo "$TOKEN_ADMIN"                                    # guardarlo FUERA del servidor
nano deploy/.env.prod                                  # reemplazar todos los CHANGE_ME
```

Los umbrales ya vienen cargados: P99.9 como `SENTINEL_CRITICAL_MSE` y P90 como umbral global por defecto del backend (se ajusta por sitio, no por variable de entorno).

## 5. Instalación

```bash
sudo ./deploy/bootstrap_ec2.sh
```

Hace, de forma idempotente (se puede repetir): swap de 2 GB si no existe, Docker, Python venv + dependencias, PostgreSQL, migraciones, sitio `deposito-central` con sensor `sensor-demo`, servicio systemd, Caddy, y valida `http://127.0.0.1:8000/health`. Tarda ~10 minutos la primera vez (TensorFlow).

- El token del sensor se guarda **una sola vez** en `deploy/.sensor.env` (modo 600). No se imprime.
- Por defecto el sitio queda con respuesta activa **deshabilitada** y modo informativo **habilitado**. Para la demo con bloqueo real, ejecutar el bootstrap con `SENTINEL_DEMO_ACTIVE_RESPONSE=1` en la primera corrida, o activarlo con la API de administración:

```bash
curl -X PUT -H "Authorization: Bearer $TOKEN_ADMIN" -H 'Content-Type: application/json' \
  -d '{"active_response_enabled":true,"informative_only_mode":false}' \
  https://api.sentinelai.ar/sites/1/config
```

Comprobaciones:

```bash
curl -s https://api.sentinelai.ar/health                    # {"status":"ok",...}
curl -s -o /dev/null -w '%{http_code}\n' https://api.sentinelai.ar/docs   # 403 desde fuera
curl --tlsv1.2 --tls-max 1.2 -sS https://api.sentinelai.ar/health        # debe fallar (solo TLS 1.3)
sudo systemctl status sentinelai-backend caddy
sudo journalctl -u sentinelai-backend -f
```

## 6. Cada vez que reinicies el laboratorio (IP pública nueva)

1. Copiar la nueva IP pública de la consola EC2.
2. Cloudflare → DNS → editar el registro **A** `api.sentinelai.ar` con esa IP (TTL *Auto* o 2 min).
3. Esperar la propagación (`dig +short api.sentinelai.ar`) y reiniciar Caddy para que reintente el certificado si hace falta: `sudo systemctl restart caddy`.

PostgreSQL, el backend y Caddy arrancan solos con la instancia (`restart: unless-stopped` y `systemctl enable`).

## 7. Durante la defensa

```bash
./deploy/run_demo_replay.sh            # https://api.sentinelai.ar/ingest
./deploy/run_demo_replay.sh --local    # http://127.0.0.1:8000/ingest (sin DNS/TLS)
```

Verifica `/health`, toma el token de `deploy/.sensor.env` y envía 100 flujos (80 benignos + 20 ataques). Con respuesta activa, observar las reglas con `sudo watch -n1 iptables -L INPUT -n`; cada cuarentena dura 60 s y queda en `mitigation_events`.

## Notas operativas

- **Un solo worker**: los timers de cuarentena, el lock de `iptables` y la limitación de escrituras viven en memoria; no subir `--workers`.
- **`iptables` sin root**: el backend ejecuta `sudo -n iptables`. El servicio no usa `sudo` (solo tiene `CAP_NET_ADMIN`); el bootstrap instala un shim en `/usr/local/lib/sentinelai/bin/sudo` que reenvía únicamente `iptables`, y un `tmpfiles.d` para que `/run/xtables.lock` sea accesible. Las reglas aplican a la cadena `INPUT` del propio host.
- **Secretos**: `.env.prod` y `.sensor.env` están en `deploy/.gitignore`. Caddy solo recibe `SENTINEL_API_DOMAIN` (`/etc/caddy/sentinel.env`).
- **Logs JSONL**: `/var/log/sentinelai/` (rotación diaria UTC y por 50 MiB).
- **Backup**: el volumen `sentinelai-prod_sentinel_pgdata` contiene la auditoría inmutable; hacer `docker exec sentinel-postgres-prod pg_dump -U sentinel sentinel_db > backup.sql` antes de destruir la instancia.
