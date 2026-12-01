# INFORME — Cierre de los pendientes de entrega (2)

Pedido: `docs/historial/PEDIDO-ENTREGA-2.md` (antes en la raíz). Punto de partida `316f1af`.
Ejecución: 2026-11-30 (el último paso terminó pasada la medianoche UTC, ya 2026-12-01).
Sin `git push`. Todo offline: sin red real, sin root, sin `ebtables`, sin captura en vivo.

| Bloque | Commit | Qué |
|---|---|---|
| 0 | dentro de `9eea353` | Línea base (sin archivos propios; su salida está en `docs/ESTADO.md` y aquí) |
| 1 | `9eea353` | `scripts/demo_e5.py` → `reports/e5_streaming.json` / `.md`; texto de E5 corregido |
| 2 | `766adae` | «Línea base 2026-11-30» en `docs/ESTADO.md` |
| 3 | el de este informe | verificación final, este informe, pedido archivado, puntero en `ESTADO.md` |

## Bloque 0 — Línea base

```
$ timeout 900 .venv/bin/python -m pytest -o addopts="" -q
203 passed, 7 xfailed in 369.81s (0:06:09)          # código de salida 0

$ sha256sum data/dataset_lab.csv data/pcap_clones/clones_000.pcap
7f06d099477a474b12db73001f3ee56a8e14e93bb41501c8b49ee94e4032a945  data/dataset_lab.csv
6a237d2145114736de121b30aa5067d4a50afa8d0ec0e4654aa2b17cfcd25353  data/pcap_clones/clones_000.pcap

$ .venv/bin/python -c "import xgboost,sklearn,scapy,sys;print(sys.version);print(xgboost.__version__,sklearn.__version__,scapy.__version__)"
3.14.9 (main, Oct 21 2026, 17:48:02) [Clang 23.1.3 ]
3.4.1 1.9.1 2.8.0

$ grep -m1 'model name' /proc/cpuinfo
model name	: AMD EPYC 9354P 32-Core Processor
```

`data/pcap_clones/` tiene 80 archivos (`clones_000` … `clones_039`, `.pcap` + `.clones.json`).

## Bloque 1 — Cifra de E5 persistida

`scripts/demo_e5.py` repite la celda 11 de `docs/historial/final_report_cierre_anterior.ipynb`:
`MotorStreaming(modelo=None, con_identidad=True, red_local="10.20.0.0/16")` sobre
`leer_pcap(data/pcap_clones/clones_000.pcap)`. Escribe `reports/e5_streaming.json` (pcap, sha256,
ventanas, alarmas, latencia media/mediana/p95/n, `resumen_metricas`, python, dependencias, cpu,
fecha, commit) y `reports/e5_streaming.md` (tabla + la línea «la latencia depende de la máquina…
ventanas y alarmas son deterministas»). Ningún `reports/*` anterior se tocó; tampoco `scripts/lab/`,
`data/` ni `models/`.

Ejecución oficial, con la máquina libre después de la suite (`python scripts/demo_e5.py`, código 0):

```
$ python3 -c "import json;d=json.load(open('reports/e5_streaming.json'));print(d['ventanas'],d['alarmas_identidad'],d['latencia_ms']['media'],d['latencia_ms']['mediana'],d['latencia_ms']['p95'],d['latencia_ms']['n'],d['fecha'],d['commit'])"
1014 62 0.0097 0.0099 0.0151 1000 2026-11-30T23:56:08+00:00 316f1af9a7b9856a4af426998ba32991700e7cbb
```

`resumen_metricas()`: `tramas 6803, ventanas 1014, alarmas_supervisado 0, alarmas_identidad 62,
alertas_vigilante 0, latencia_ms_media 0.01, latencia_ms_max 0.036`.

Una ejecución de prueba anterior (con la suite corriendo a la vez) dio 1014 / 62 / 0,0102 ms: ventanas
y alarmas se repiten; la latencia varía con la carga.

### Cifras antes / después

| Cifra | Texto anterior | `reports/e5_streaming.json` | ¿Cambia? |
|---|---|---|---|
| Ventanas procesadas | 1014 | 1014 | no |
| Alarmas de identidad | 62 | 62 | no |
| Latencia media por ventana | 0,011 ms | **0,0097 ms** (mediana 0,0099; p95 0,0151; n = 1000) | **sí** (depende de la máquina) |
| Persistida en `reports/` | no | sí | — |

Texto corregido (la cifra nueva manda) en los cinco sitios del pedido:

- `docs/INFORME_E5.md`: recuadro «Procedencia de las cifras» reescrito; dice qué decía antes y por qué.
- `docs/ESTADO.md`: fila de E5 (0,0097 ms, con remisión al JSON) y nota `\*`.
- `docs/INFORME_E7.md`: línea de E5 y nota `\*`.
- `doc_proyecto/culminacion_doc.md`: línea de E5.
- `notebooks/cierre_e7.ipynb`: celda markdown §6 (solo texto, **sin ejecutar** el cuaderno). También
  la fila «6. Despliegue» de la tabla de la celda 0, que decía «sin JSON en `reports/`» (ver Desviaciones).

Criterio:

```
$ grep -rn "no persistida" --include='*.md' --include='*.ipynb' .
docs/historial/PEDIDO-ENTREGA-2.md:41:   sitios que hoy la citan como no persistida y declara el diff en el informe:
docs/historial/PEDIDO-ENTREGA-2.md:53:JSON imprime las cuatro cifras; `grep -rn "no persistida" --include='*.md' --include='*.ipynb' .` devuelve **0**
```

(Salida filtrada para no contar este informe, que cita el comando y su salida en este mismo bloque.)
0 líneas vigentes: las dos que quedan son el propio pedido, archivado como historial. La que había en
`INFORME-ENTREGA.md` (el informe del pedido anterior) se reescribió en pasado, sin borrarla, con una
remisión a este informe.

## Bloque 2 — Línea base en `docs/ESTADO.md`

La sección «Línea base 2026-11-25» pasa a «Línea base 2026-11-30», con el comando, el entorno, los
sha256, la salida real con corpus y el estado sin corpus. Reparto comprobado hoy con
`pytest -rxs tests/test_separabilidad.py tests/test_data.py tests/test_holdout.py`
(`15 passed, 6 xfailed in 7.54s`) y `pytest --collect-only` (`210 tests collected`):
las 9 pruebas que dependen de `data/dataset_lab.csv` se saltan sin él; con él, 3 pasan
(`test_data` 2, `test_holdout` 1 → 200 + 3 = 203) y 6 son xfail estricto (`test_separabilidad`,
las desviaciones declaradas de E1 → 1 + 6 = 7). Ambos estados suman 210.

```
$ grep -n "203 passed" docs/ESTADO.md
43:- Resultado 2026-11-30, **con corpus**: `203 passed, 7 xfailed in 369.81s (0:06:09)`; código de
$ grep -n "307" docs/ESTADO.md
44:  salida 0. (El pedido citaba 307,5 s en otra ejecución del mismo día: la duración depende de la
```

## Bloque 3 — Verificación final

```
$ python scripts/verificar_demo_pcap.py        # código de salida 0; últimas líneas:
9827 tramas, 1640 flujos, tipos: TCP 8185, ARP 821, DNS 469, ICMP 179, UDP 93, LLC/STP 75, LLDP 5
OK: el pcap trae ARP, TCP con opciones y cambios de IP-ID

$ timeout 900 .venv/bin/python -m pytest -o addopts="" -q     # en 766adae (bloques 1 y 2 aplicados)
203 passed, 7 xfailed in 333.17s (0:05:33)                     # código de salida 0
```

## Desviaciones

1. **Latencia de E5: 0,011 → 0,0097 ms.** Ventanas (1014) y alarmas (62) coinciden exactamente; la
   latencia es más baja en esta máquina. Se corrigió el texto en los cinco sitios con la cifra nueva y
   la advertencia de que depende de la máquina.
2. **La latencia se resume sobre n = 1000, no sobre las 1014 ventanas.** `motor.metricas["latencia_ms"]`
   es `deque(maxlen=1000)` (`src/streaming.py:79`), y el pedido pide usar esa fuente. Las 14 primeras
   ventanas quedan fuera. Está declarado en el JSON (`latencia_ms.n` y `latencia_ms.fuente`), en el
   `.md` y en el recuadro de `INFORME_E5.md`. No se tocó el motor.
3. **Duración de la suite: 369,81 s (línea base) y 333,17 s (final), no los 307,5 s del pedido.** El
   reparto (203 / 7) es idéntico; la duración depende de la carga. Por eso `grep -n "307" docs/ESTADO.md`
   encuentra la cifra del pedido, citada como tal, y no la duración medida, que es 369,81 s.
4. **Sin corpus no se volvió a medir.** Para hacerlo había que quitar `data/dataset_lab.csv`, y `data/`
   no se toca. El estado «200 passed, 1 xfailed, 9 skipped» viene de la medición del 2026-11-25
   (`31431f8`), que ya estaba en `ESTADO.md`. Se citan su fecha y su commit, y el reparto se comprobó hoy
   pieza a pieza (ver bloque 2).
5. **Celda 0 del cuaderno.** El pedido nombra solo la celda §6, pero la tabla de la celda 0 decía
   «sin JSON en `reports/`» para E5/E6, que ahora es falso. Se corrigió esa fila; tampoco se ejecutó.
   Las salidas guardadas de la celda de código §6 son antiguas: dicen «cifra no encontrada» incluso
   para E6. No se tocaron, porque habría que ejecutar el cuaderno. Al reejecutarlo, esa celda
   encontrará `e5_streaming.json` (busca «streaming» en el nombre).
6. **`INFORME-ENTREGA.md` (informe del pedido anterior).** Tres frases sobre E5 pasan a pasado y
   remiten a este informe, para que el criterio de «0 líneas vigentes» se cumpla sin borrar historial.
7. **El campo `commit` del JSON es `316f1af`** (HEAD al ejecutar, con `scripts/demo_e5.py` aún sin
   commitear). El script se commiteó tal cual en `9eea353`.
8. **Lint previo:** `ruff check src/ tests/ scripts/` da 60 errores en archivos que este pedido no toca
   (`src/attack_simulator.py`, `src/models.py`, `src/pipeline.py`, `tests/…`: orden de imports y
   nombres `X_*`). `scripts/demo_e5.py` pasa limpio. El CI no ejecuta ruff
   (`.github/workflows/tests.yml:32`). Se dejan como estaban, fuera del alcance.
9. **Identidad de git.** El entorno no tenía `user.name`/`user.email` legibles. Los commits se hicieron
   con `git -c` usando el autor de los commits anteriores, sin modificar ninguna configuración.
