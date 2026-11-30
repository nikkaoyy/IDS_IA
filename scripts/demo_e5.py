#!/usr/bin/env python3
"""
Persistencia de la cifra de E5 (OE2: huella en tiempo real; Fig. 1 «Captura» → «Huella» → «Identidad»).

`docs/INFORME_E7.md` y `docs/INFORME_E5.md` citaban para E5 las ventanas procesadas, las alarmas de
identidad y la latencia por ventana del motor de streaming sobre `data/pcap_clones/clones_000.pcap`.
Esa cifra salía de la celda 11 del cuaderno archivado
(`docs/historial/final_report_cierre_anterior.ipynb`) y no estaba en `reports/`. Este script repite
**exactamente** esa celda, offline y sin root:

    MotorStreaming(modelo=None, con_identidad=True, red_local="10.20.0.0/16")
    motor.reproducir(leer_pcap(pcap))

y escribe el resultado en JSON y Markdown. Ventanas y alarmas son deterministas (dependen solo del
pcap); la latencia depende de la máquina.

Nota: `motor.metricas["latencia_ms"]` es una `deque(maxlen=1000)` (`src/streaming.py`), así que la
latencia se resume sobre las últimas `n` ≤ 1000 ventanas; `n` queda en el JSON.

Uso:
    python scripts/demo_e5.py [--pcap RUTA] [--salida reports/e5_streaming.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import platform
import subprocess
import sys
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import numpy as np

_RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_RAIZ))

from src.streaming import MotorStreaming  # noqa: E402
from src.ventanas import leer_pcap  # noqa: E402

PCAP_E5: Path = _RAIZ / "data" / "pcap_clones" / "clones_000.pcap"
SALIDA_E5: Path = _RAIZ / "reports" / "e5_streaming.json"
RED_LOCAL: str = "10.20.0.0/16"
DEPENDENCIAS: tuple[str, ...] = ("scapy", "numpy", "pandas", "scikit-learn", "xgboost")


def _sha256(ruta: Path) -> str:
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest()


def _cpu() -> str:
    try:
        for linea in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if linea.startswith("model name"):
                return linea.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def _commit() -> str | None:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=_RAIZ, capture_output=True,
                              text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def _version(paquete: str) -> str | None:
    try:
        return version(paquete)
    except PackageNotFoundError:
        return None


def _relativa(ruta: Path) -> str:
    try:
        return str(ruta.resolve().relative_to(_RAIZ))
    except ValueError:
        return str(ruta)


def demo_streaming(pcap: Path) -> dict:
    """Celda 11 del cuaderno archivado: motor de streaming solo con identidad sobre un pcap."""
    motor = MotorStreaming(modelo=None, con_identidad=True, red_local=RED_LOCAL)
    res = motor.reproducir(leer_pcap(pcap))
    lat = np.array(list(motor.metricas["latencia_ms"]), dtype=float)
    return {
        "ventanas": int(motor.metricas["ventanas"]),
        "alarmas_identidad": int(sum(r.alarma_identidad for r in res)),
        "latencia_ms": {
            "media": round(float(lat.mean()), 4) if lat.size else None,
            "mediana": round(float(np.median(lat)), 4) if lat.size else None,
            "p95": round(float(np.percentile(lat, 95)), 4) if lat.size else None,
            "n": int(lat.size),
            "fuente": "motor.metricas['latencia_ms'] (deque maxlen=1000: últimas n ventanas)",
        },
        "resumen_metricas": motor.resumen_metricas(),
    }


def _markdown(r: dict) -> str:
    lat = r["latencia_ms"]
    return "\n".join([
        "# E5 — Streaming sobre un pcap de clones (cifra persistida)",
        "",
        f"Generado por `scripts/demo_e5.py` el {r['fecha']} (commit `{r['commit']}`).",
        "",
        "| Métrica | Valor |",
        "|---|---|",
        f"| pcap | `{r['pcap']}` |",
        f"| sha256 del pcap | `{r['sha256_pcap']}` |",
        f"| Ventanas procesadas | {r['ventanas']} |",
        f"| Alarmas de identidad | {r['alarmas_identidad']} |",
        f"| Latencia media por ventana (ms) | {lat['media']} |",
        f"| Latencia mediana (ms) | {lat['mediana']} |",
        f"| Latencia p95 (ms) | {lat['p95']} |",
        f"| n de latencias (deque maxlen=1000) | {lat['n']} |",
        f"| Python | {r['python'].split()[0]} |",
        f"| CPU | {r['cpu']} |",
        "",
        "La latencia depende de la máquina (CPU, carga, versión de Python); las ventanas y las "
        "alarmas de identidad son deterministas: solo dependen del pcap.",
        "",
        "Configuración: `MotorStreaming(modelo=None, con_identidad=True, red_local=\"10.20.0.0/16\")` "
        "sobre `src.ventanas.leer_pcap(pcap)`, igual que la celda 11 de "
        "`docs/historial/final_report_cierre_anterior.ipynb`.",
        "",
        f"`resumen_metricas()`: `{json.dumps(r['resumen_metricas'], ensure_ascii=False)}`",
        "",
    ])


def main() -> None:
    """Corre la demo de streaming y escribe JSON y Markdown."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--pcap", type=Path, default=PCAP_E5)
    ap.add_argument("--salida", type=Path, default=SALIDA_E5)
    args = ap.parse_args()
    logging.basicConfig(level=logging.ERROR)
    if not args.pcap.exists():
        sys.exit(f"No existe {args.pcap}: regenera data/pcap_clones con los generadores congelados.")
    resultado = {
        "etapa": "E5",
        "procedencia": ("scripts/demo_e5.py; repite la celda 11 de "
                        "docs/historial/final_report_cierre_anterior.ipynb, offline"),
        "pcap": _relativa(args.pcap),
        "sha256_pcap": _sha256(args.pcap),
        **demo_streaming(args.pcap),
        "python": sys.version,
        "dependencias": {p: _version(p) for p in DEPENDENCIAS},
        "cpu": _cpu(),
        "fecha": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "commit": _commit(),
        "nota": "la latencia depende de la máquina; ventanas y alarmas son deterministas",
    }
    args.salida.parent.mkdir(parents=True, exist_ok=True)
    args.salida.write_text(json.dumps(resultado, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.salida.with_suffix(".md").write_text(_markdown(resultado), encoding="utf-8")
    print(json.dumps(resultado, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
