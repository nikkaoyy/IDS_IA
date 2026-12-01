# PEDIDO — Cierre de los pendientes de entrega (2)

Repo: `nikkaoyy/IDS_IA` · rama `main` · punto de partida **`316f1af`** (árbol limpio, `origin/main` al día).
Fecha del pedido: 2026-11-30. Autor del pedido: ARIA (Hermes), a petición de Nicolás.

**La verdad es el repositorio.** Si algo de este pedido contradice el código o los datos, manda el repositorio:
no recodifiques cifras para cuadrar el texto y reporta cada desviación con su evidencia (`archivo:línea`).

## Contexto verificado hoy (compruébalo al abrir)

- Suite completa con el corpus presente (`data/dataset_lab.csv`, sha256 `7f06d099…a945`):
  **203 passed, 7 xfailed en 307,5 s** (Python 3.14.9). Sin corpus son 200 passed, 1 xfailed, 9 skipped.
  Las dos cuentas suman **210** pruebas: reconcilian.
- `data/pcap_clones/` **está completo**: `clones_000.pcap` … `clones_039.pcap` con sus `.clones.json`.
  El `INFORME-ENTREGA.md` decía que faltaba; hoy está, así que **la cifra de E5 sí se puede recalcular**.
- La cifra de E5 citada en el texto (1014 ventanas, 62 alarmas de identidad, latencia media 0,011 ms) sigue
  **sin persistir en `reports/`**. Es el pendiente principal de este pedido.
- La convención del 382 quedó cerrada en `PEDIDO-2-DESVIACIONES.md`: **no la reabras**.

## Bloque 0 — Línea base (commit propio o incluido en el 1, tú decides; dilo)

1. `timeout 900 .venv/bin/python -m pytest -o addopts="" -q` y guarda la última línea real.
2. `sha256sum data/dataset_lab.csv data/pcap_clones/clones_000.pcap`.
3. Anota versión de Python, `xgboost`, `scikit-learn` y `scapy` (`.venv/bin/python -c "import xgboost,sklearn,scapy,sys;print(sys.version);print(xgboost.__version__,sklearn.__version__,scapy.__version__)"`)
   y el modelo de CPU (`grep -m1 'model name' /proc/cpuinfo`).

## Bloque 1 — Persistir la cifra de E5 en `reports/` (el pendiente)

1. Crea `scripts/demo_e5.py`. Debe hacer lo mismo que la celda 11 del cuaderno archivado
   (`docs/historial/final_report_cierre_anterior.ipynb`):
   `MotorStreaming(modelo=None, con_identidad=True, red_local="10.20.0.0/16")` sobre
   `data/pcap_clones/clones_000.pcap` leído con `src.ventanas.leer_pcap`, y calcular:
   ventanas procesadas, alarmas de identidad (suma de `r.alarma_identidad`), latencia media/mediana/p95
   por ventana desde `motor.metricas["latencia_ms"]`, y `motor.resumen_metricas()`.
   CLI: `python scripts/demo_e5.py [--pcap RUTA] [--salida reports/e5_streaming.json]`.
2. Escribe `reports/e5_streaming.json` con: `pcap`, `sha256_pcap`, `ventanas`, `alarmas_identidad`,
   `latencia_ms` (media, mediana, p95, n), `resumen_metricas`, `python`, `dependencias`, `cpu`,
   `fecha`, `commit`. Y `reports/e5_streaming.md` con una tabla y **una línea que diga que la latencia
   depende de la máquina y que ventanas y alarmas son deterministas**.
3. Compara con 1014 / 62 / 0,011. **La cifra nueva manda**: si difiere, corrige el texto en los cinco
   sitios que hoy la citan como no persistida y declara el diff en el informe:
   - `docs/INFORME_E5.md` (el recuadro «Procedencia de las cifras» de la cabecera),
   - `docs/ESTADO.md` (fila de E5 y la nota `\*` al pie de la tabla),
   - `docs/INFORME_E7.md` (línea de E5 y el `\*` final),
   - `doc_proyecto/culminacion_doc.md` (línea de E5),
   - la celda markdown §6 de `notebooks/cierre_e7.ipynb` (solo el texto; **no ejecutes el cuaderno entero**).
   Redacción nueva: «cifra de E5 persistida en `reports/e5_streaming.json` (`scripts/demo_e5.py`); la latencia
   depende de la máquina, ventanas y alarmas no».
4. **No toques** ningún `reports/*` anterior, ni los generadores de `scripts/lab/`, ni `data/`, ni `models/`
   (todo eso es corpus y cifras congeladas).

Criterio: `python scripts/demo_e5.py` corre desde la raíz sin error y escribe el JSON; `python3 -c` sobre el
JSON imprime las cuatro cifras; `grep -rn "no persistida" --include='*.md' --include='*.ipynb' .` devuelve **0**
líneas vigentes (las que hablen del estado anterior deben quedar reescritas, no borradas del historial).

## Bloque 2 — Línea base de pruebas al día en `docs/ESTADO.md`

Sustituye la sección «Línea base 2026-11-25» por «Línea base 2026-11-30» con la salida **real** del bloque 0,
el comando, y dos estados explicados: con corpus (203 passed, 7 xfailed) y sin corpus (200 passed, 1 xfailed,
9 skipped), diciendo que **ambos suman 210** y por qué cambia el reparto. Nada de cifras de memoria.

Criterio: `grep -n "203 passed" docs/ESTADO.md` devuelve la línea con la fecha de hoy; `grep -n "307"` la duración.

## Bloque 3 — Cierre

1. `python scripts/verificar_demo_pcap.py` y `timeout 900 .venv/bin/python -m pytest -o addopts="" -q`; pega la
   salida real en el informe.
2. Escribe `INFORME-CIERRE-2.md` (raíz): qué se hizo, la salida real de cada comando, la tabla de cifras antes/
   después y una sección «Desviaciones» (incluida cualquier cifra que haya cambiado respecto al texto anterior).
3. Mueve este pedido a `docs/historial/PEDIDO-ENTREGA-2.md` y añade una línea en `docs/ESTADO.md`
   apuntando al informe.
4. Un commit por bloque, mensajes `bloque N: …`. **No hagas `git push`.**

## Lo que NO se toca

- `reports/` existentes, `scripts/lab/` (generadores congelados), `data/`, `models/`, `docs/historial/` salvo
  lo dicho, la bóveda `/vault`, secretos y configuración de Claude.
- Nada de red real, `ebtables`, root ni captura en vivo: todo es offline.
- Ningún servidor en primer plano. Nada de `pip install` de dependencias nuevas: el `.venv` ya las tiene.

## Fuera del alcance

- El About del repo en GitHub (lo ajusta ARIA con la API).
- Reescribir el guion de exposición.
- Cualquier cambio de modelo o de umbral.

## Instrucción de corte

Si la cuota de la ventana se agota a mitad: deja el árbol en verde (suite corriendo), commitea lo que esté
terminado con un mensaje `estado al cortar: …` y dilo en la última línea del resultado. No dejes archivos a
medio escribir sin commit ni la suite en rojo.
