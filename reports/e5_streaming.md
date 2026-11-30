# E5 — Streaming sobre un pcap de clones (cifra persistida)

Generado por `scripts/demo_e5.py` el 2026-11-30T23:56:08+00:00 (commit `316f1af9a7b9856a4af426998ba32991700e7cbb`).

| Métrica | Valor |
|---|---|
| pcap | `data/pcap_clones/clones_000.pcap` |
| sha256 del pcap | `6a237d2145114736de121b30aa5067d4a50afa8d0ec0e4654aa2b17cfcd25353` |
| Ventanas procesadas | 1014 |
| Alarmas de identidad | 62 |
| Latencia media por ventana (ms) | 0.0097 |
| Latencia mediana (ms) | 0.0099 |
| Latencia p95 (ms) | 0.0151 |
| n de latencias (deque maxlen=1000) | 1000 |
| Python | 3.14.9 |
| CPU | AMD EPYC 9354P 32-Core Processor |

La latencia depende de la máquina (CPU, carga, versión de Python); las ventanas y las alarmas de identidad son deterministas: solo dependen del pcap.

Configuración: `MotorStreaming(modelo=None, con_identidad=True, red_local="10.20.0.0/16")` sobre `src.ventanas.leer_pcap(pcap)`, igual que la celda 11 de `docs/historial/final_report_cierre_anterior.ipynb`.

`resumen_metricas()`: `{"tramas": 6803, "ventanas": 1014, "alarmas_supervisado": 0, "alarmas_identidad": 62, "alertas_vigilante": 0, "latencia_ms_media": 0.01, "latencia_ms_max": 0.036}`
