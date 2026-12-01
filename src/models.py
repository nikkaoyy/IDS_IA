"""
Módulo de clasificación (bloque "Clasificación (Random Forest / XGBoost)"
de la Fig. 1). Entrena, evalúa y persiste ambos modelos para su comparación
(objetivo específico 2 y Fase 3 de la metodología).
"""

from __future__ import annotations

import os
import sys
from datetime import datetime
from pathlib import Path

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from xgboost import XGBClassifier

if __package__ in (None, ""):
    _RAIZ = str(Path(__file__).resolve().parent.parent)
    if _RAIZ not in sys.path:
        sys.path.insert(0, _RAIZ)

from src.data import RANDOM_STATE  # noqa: E402
from src.feature_schema import COLUMNAS_MODELO, VERSION_ESQUEMA  # noqa: E402

MODELOS_DIR = Path(__file__).resolve().parent.parent / "models"

# Hilos de XGBoost. Con n_jobs=-1, un solo núcleo ocupado por otro proceso basta para que
# la sincronización de OpenMP espere al hilo rezagado: medido en E2, 32 s frente a 1,5 s por
# ajuste con 8 hilos (60 000 filas). El resultado no depende del número de hilos (predicciones
# idénticas bit a bit con 4, 8, 12, 15 y 16 hilos).
N_HILOS_XGB = max(1, min(8, (os.cpu_count() or 2) // 2))


def entrenar_random_forest(X_train, y_train, semilla: int = RANDOM_STATE) -> RandomForestClassifier:  # noqa: N803
    modelo = RandomForestClassifier(
        n_estimators=200, max_depth=None, random_state=semilla, n_jobs=-1, class_weight="balanced"
    )
    modelo.fit(X_train, y_train)
    return modelo


def entrenar_xgboost(X_train, y_train, semilla: int = RANDOM_STATE) -> XGBClassifier:  # noqa: N803
    # Estimación de desbalance para scale_pos_weight
    n_neg = (y_train == 0).sum()
    n_pos = (y_train == 1).sum()
    scale_pos = float(n_neg / n_pos) if n_pos > 0 else 1.0

    modelo = XGBClassifier(
        n_estimators=200, max_depth=6, learning_rate=0.1,
        eval_metric="logloss", scale_pos_weight=scale_pos,
        random_state=semilla, n_jobs=N_HILOS_XGB,
    )
    modelo.fit(X_train, y_train)
    return modelo


def evaluar(modelo, X_test, y_test, nombre: str) -> dict:  # noqa: N803
    y_pred = modelo.predict(X_test)
    # labels=[0, 1] asegura que la matriz de confusión siempre devuelva 4 elementos (tn, fp, fn, tp)
    # incluso si y_test contiene solo una clase (e.g. en evaluación de ataque con y todo = 1).
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    metricas = {
        "modelo": nombre,
        "accuracy": accuracy_score(y_test, y_pred),
        "precision": precision_score(y_test, y_pred, zero_division=0),
        "recall": recall_score(y_test, y_pred, zero_division=0),
        "f1_score": f1_score(y_test, y_pred, zero_division=0),
        "tasa_falsos_positivos": fpr,
    }

    # ROC-AUC (solo si hay más de una clase en el conjunto de prueba)
    if len(set(y_test)) > 1 and hasattr(modelo, "predict_proba"):
        try:
            y_prob = modelo.predict_proba(X_test)[:, 1]
            metricas["roc_auc"] = roc_auc_score(y_test, y_prob)
        except Exception:
            metricas["roc_auc"] = None
    else:
        metricas["roc_auc"] = None

    return metricas


def guardar_modelo(modelo, nombre: str) -> Path:
    MODELOS_DIR.mkdir(parents=True, exist_ok=True)
    ruta = MODELOS_DIR / f"{nombre}.joblib"
    joblib.dump(modelo, ruta)
    return ruta


def guardar_artefacto_completo(modelo, scaler, columnas: list[str], nombre: str, metadata: dict | None = None) -> Path:
    """Guarda modelo + scaler + columnas + metadata como un único artefacto autocontenido."""
    MODELOS_DIR.mkdir(parents=True, exist_ok=True)
    ruta = MODELOS_DIR / f"{nombre}_artefacto.joblib"
    artefacto = {
        "modelo": modelo,
        "scaler": scaler,
        "columnas": columnas,
        "metadata": metadata or {},
        "timestamp": datetime.now().isoformat(),
        "version": "0.1.0",
        "version_esquema": VERSION_ESQUEMA,
    }
    joblib.dump(artefacto, ruta)
    return ruta


def validar_artefacto(artefacto: dict) -> dict:
    """Comprueba que un artefacto corresponde al contrato vigente (inferencia, OE2).

    Raises:
        ValueError: Si faltan piezas o su esquema o columnas no coinciden.
    """
    faltantes = {"modelo", "scaler", "columnas", "version_esquema"} - set(artefacto)
    if faltantes:
        raise ValueError(f"Artefacto incompleto, faltan: {sorted(faltantes)}")
    if artefacto["version_esquema"] != VERSION_ESQUEMA:
        raise ValueError(
            f"Esquema del artefacto {artefacto['version_esquema']} distinto de {VERSION_ESQUEMA}"
        )
    if list(artefacto["columnas"]) != COLUMNAS_MODELO:
        raise ValueError("Las columnas del artefacto no coinciden con COLUMNAS_MODELO")
    return artefacto


def cargar_artefacto(nombre: str) -> dict:
    """Carga y valida un artefacto autocontenido de `models/`."""
    return validar_artefacto(joblib.load(MODELOS_DIR / f"{nombre}_artefacto.joblib"))


def cargar_modelo(nombre: str):
    ruta = MODELOS_DIR / f"{nombre}.joblib"
    return joblib.load(ruta)
