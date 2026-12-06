# Benchmark RNF-03, RNF-05 y RNF-06

**Medición:** 2026-12-06T11:30:06+00:00 · 500 peticiones POST /ingest en total (repartidas entre los tres modos), 500 inferencias puras y 5 calentamientos por fase.

| Medición | n | Media (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Máximo (ms) | Detecciones | Llamadas al firewall | Tasa por detección |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Inferencia pura (scaler + autoencoder) | 500 | 32.616 | 32.195 | 34.061 | 34.977 | 144.418 | — | — | — |
| POST /ingest · todos los modos | 500 | 33.921 | 33.821 | 35.513 | 37.606 | 38.817 | 500 | 167 | 33.4% |
| POST /ingest · respuesta activa | 167 | 33.816 | 33.650 | 35.158 | 37.210 | 37.983 | 167 | 167 | 100.0% |
| POST /ingest · enlace degradado | 167 | 33.950 | 33.860 | 35.615 | 37.414 | 37.785 | 167 | 0 | 0.0% |
| POST /ingest · modo informativo | 166 | 33.998 | 33.901 | 35.413 | 37.072 | 38.817 | 166 | 0 | 0.0% |

## Método y alcance

Se usaron el scaler y el autoencoder entrenados, sin reemplazar la inferencia. El vector sintético usó el valor 0.1 en cada una de las 78 entradas. Su MSE de 0.00228448189 supera tanto P99.9 como el umbral crítico efectivo del sitio. En los tres modos se verificó que cada petición generara una alerta de severidad `critical`.

Cada POST pasó por el stack ASGI de FastAPI en el mismo proceso; la serialización del request se hizo antes del cronómetro. La inferencia pura incluye preparación del DataFrame, scaler, autoencoder y cálculo del MSE. Las latencias son de reloj monotónico y los percentiles usan interpolación lineal sobre las muestras medidas. El cliente ASGI revisa la finalización a intervalos de 1 ms; esa espera está incluida en el tiempo extremo a extremo.

Durante las mediciones, la autenticación se resolvió en memoria, los logs se contaron en memoria y PostgreSQL, Telegram e iptables fueron sustituidos por dobles. La columna de firewall cuenta invocaciones al punto de aplicación de reglas; no representa reglas instaladas en el host. El test falla si se pierde alguna detección, si el modo activo no invoca el firewall, o si los modos degradado e informativo lo invocan. Esta prueba no mide latencia de red, disco, PostgreSQL ni iptables reales.

La degradación se simuló con `link_degraded=true` en el payload; no se desconectó una interfaz física ni se introdujo pérdida de paquetes.

No se encontró en los archivos versionados un límite numérico de aceptación para RNF-03. Estos percentiles permiten compararlo con el valor pactado en la cátedra, pero el informe no declara cumplimiento sin ese criterio.

## Entorno

- Python 3.12.16; FastAPI 0.141.1; TensorFlow 2.21.0; scikit-learn 1.9.0.
- Linux-7.3.3-200.fc44.x86_64-x86_64-with-glibc2.43; CPU: 11th Gen Intel(R) Core(TM) i9-11950H @ 2.60GHz (16 CPU lógicas informadas).
- Modelo: `SentinelAI-Model/models/sentinel_model.h5`; scaler: `SentinelAI-Model/models/sentinel_scaler.save`.
- Comando: `SentinelAI-Backend/.venv/bin/python scripts/benchmark_rnf.py --requests 500 --warmup 5`.
