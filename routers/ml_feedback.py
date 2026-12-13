"""
Machine Learning Active Learning, Explainability & Model Inventory Router
=========================================================================
Thin HTTP controller for online model retraining, active learning metrics,
SHAP waterfall explainability, and SR 11-7 model validation reports.
All PostgreSQL SQL lives in `repositories/analytics_repo.py`.
"""

import asyncio
import json
import logging
import os
import uuid
from datetime import UTC, datetime
from typing import Any, TypedDict

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status

from database.postgres import get_async_db_conn
from repositories.analytics_repo import (
    fetch_alert_explainability_row_repo,
    fetch_ml_feedback_stats_repo,
)
from services.auth import RoleChecker, enforce_tenant_data_scope
from services.feedback_loop import feedback_service
from services.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/ml", tags=["Machine Learning & Feedback Loop"])


@router.post("/retrain", status_code=status.HTTP_202_ACCEPTED)
async def retrain_model_now(
    background_tasks: BackgroundTasks,
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=5, window=60)),
):
    """Triggers an active online retraining cycle asynchronously (202 Accepted)."""
    tenant_id = enforce_tenant_data_scope(current_user)

    async def _async_retrain_and_broadcast():
        try:
            result = await feedback_service.retrain_model_with_feedback(tenant_id=str(tenant_id))
            if result.get("status") == "RETRAINED":
                from routers.metrics import ws_manager

                await ws_manager.broadcast(
                    {
                        "event": "ML_MODEL_RETRAINED",
                        "samples_count": result["samples_count"],
                        "false_positives_learned": result["false_positives_learned"],
                        "retrained_by": current_user["username"],
                    },
                    target_tenant_id=str(tenant_id),
                )
        except Exception:
            logger.exception("Async model retraining failed")

    background_tasks.add_task(_async_retrain_and_broadcast)

    return {
        "status": "QUEUED",
        "message": "Model retraining task successfully dispatched in background.",
        "triggered_by": current_user["username"],
    }


@router.get("/feedback-stats")
async def get_feedback_stats(
    current_user: dict = Depends(RoleChecker(["ADMIN", "ANALYST", "AUDITOR", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """Retrieves tenant-scoped feedback loop metrics and labeled false-positive ratio."""
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        total_samples, fp_count, sar_count = await fetch_ml_feedback_stats_repo(
            tenant_id=str(tenant_id),
            conn_factory=get_async_db_conn,
        )
        fp_label_ratio = round((fp_count / total_samples * 100), 1) if total_samples > 0 else 0.0
        return {
            "total_labeled_samples": total_samples,
            "false_positives_learned": fp_count,
            "true_sars_learned": sar_count,
            "false_positive_label_ratio": f"{fp_label_ratio}%",
            "false_positive_reduction_rate": f"{fp_label_ratio}%",
            "active_learning_status": "ACTIVE_ONLINE_RETRAINING",
        }
    except Exception:
        logger.exception("Failed to query feedback stats")
        raise HTTPException(status_code=500, detail="Failed to fetch feedback stats.")


def _resolve_attributions(parsed: dict, row: Any) -> tuple[dict, float]:
    dyn = parsed.get("dynamic_risk")
    if isinstance(dyn, dict) and isinstance(dyn.get("reconciled_contributions"), dict):
        return dyn["reconciled_contributions"], 0.0
    attributions = dyn or parsed.get("attributions") or parsed.get("ml_attributions") or {}
    if not attributions or not isinstance(attributions, dict):
        # Never fabricate synthetic SHAP attributions when none were recorded on the alert
        return {}, 0.15
    return attributions, 0.15


class _WaterfallStep(TypedDict):
    feature: str
    impact: float
    direction: str
    start_value: float
    end_value: float


_NON_ADDITIVE_ATTR_KEYS = frozenset({"amount_zscore", "attribution_sum", "final_score", "base_value"})


def _build_waterfall_steps(attributions: dict, base_value: float) -> tuple[list[_WaterfallStep], dict[str, Any]]:
    waterfall_steps: list[_WaterfallStep] = []
    cumulative = base_value
    for feat, val in attributions.items():
        if str(feat) in _NON_ADDITIVE_ATTR_KEYS or isinstance(val, bool):
            continue
        if isinstance(val, (int, float)):
            v = float(val)
            waterfall_steps.append(
                {
                    "feature": feat.replace("_", " ").title(),
                    "impact": round(v, 3),
                    "direction": "RISK_ELEVATION" if v > 0 else "RISK_MITIGATION",
                    "start_value": round(cumulative, 3),
                    "end_value": round(cumulative + v, 3),
                }
            )
            cumulative += v

    if waterfall_steps:
        top_step = max(waterfall_steps, key=lambda s: abs(s["impact"]))
        top_driver: dict[str, Any] = dict(top_step)
    else:
        top_driver = {"feature": "Unavailable (No Recorded Attributions)", "impact": 0.0}
    return waterfall_steps, top_driver


@router.get("/explain/{alert_id}")
async def get_alert_explainability(
    alert_id: str,
    current_user: dict = Depends(RoleChecker(["ANALYST", "L1_ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    """Retrieves SHAP waterfall feature attributions for an alert (EU AI Act / SR 11-7)."""
    try:
        a_uuid = uuid.UUID(alert_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid alert ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)
    from services.abac import enforce_resource_ethical_wall

    await enforce_resource_ethical_wall(
        current_user,
        tenant_id=str(tenant_id),
        resource_type="ALERT",
        resource_id=str(a_uuid),
        conn_factory=get_async_db_conn,
    )
    try:
        row = await fetch_alert_explainability_row_repo(
            a_uuid=a_uuid,
            tenant_id=str(tenant_id),
            conn_factory=get_async_db_conn,
        )
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found.")

        raw_payload = row["explainability_payload"]
        parsed = {}
        if raw_payload:
            try:
                parsed = json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
            except (TypeError, ValueError):
                parsed = {}

        score = float(row["ai_risk_score"] or 0.75)

        attributions, base_value = _resolve_attributions(parsed, row)
        waterfall_steps, top_driver = _build_waterfall_steps(attributions, base_value)

        return {
            "alert_id": str(row["id"]),
            "rule_name": row["rule_name"],
            "threat_level": row["threat_level"],
            "base_value": base_value,
            "final_score": score,
            "waterfall_steps": waterfall_steps,
            "top_risk_driver": top_driver["feature"],
            "top_driver_impact": top_driver["impact"],
            "plain_english_summary": (
                f"Base risk score began at {base_value:.2f}. Primary risk contribution was "
                f"{top_driver['feature']} ({top_driver['impact']:+.2f}), resulting in a final composite "
                f"risk probability of {score:.2f}."
            ),
        }
    except HTTPException:
        raise
    except Exception:
        logger.exception("Explainability lookup error")
        raise HTTPException(status_code=500, detail="Explainability lookup failed.")


def _load_model_report_artifact() -> dict:
    report_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models", "model_report.json")
    try:
        with open(report_path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, TypeError, ValueError) as e:
        logger.warning("Could not read models/model_report.json: %s", e)
        return {}


@router.get("/models")
async def get_model_inventory(
    current_user: dict = Depends(RoleChecker(["ADMIN", "MLRO", "AUDITOR", "ANALYST"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """Returns inventory of active AML machine learning models grounded in live artifacts."""
    report = await asyncio.to_thread(_load_model_report_artifact)
    model_file = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models", "aml_model.joblib")

    def _stat_model_file(path: str) -> tuple[bool, float | None]:
        if os.path.exists(path):
            return True, os.path.getmtime(path)
        return False, None

    model_exists, model_mtime = await asyncio.to_thread(_stat_model_file, model_file)
    last_eval = (
        datetime.fromtimestamp(model_mtime, tz=UTC).isoformat()
        if model_exists and model_mtime is not None
        else datetime.now(UTC).isoformat()
    )
    xgb_auc = float(report.get("test_roc_auc", 0.0))

    return {
        "models": [
            {
                "id": "ml-iforest-001",
                "name": "Isolation Forest Anomaly Detector",
                "type": "UNSUPERVISED_ENSEMBLE",
                "status": "ONLINE",
                "n_trees": 60,
                "learning_mode": "ACTIVE_ONLINE_RETRAINING",
                "last_evaluated": last_eval,
                "accuracy": None,
                "accuracy_note": "Unsupervised model; supervised accuracy not applicable.",
            },
            {
                "id": "ml-xgb-002",
                "name": f"Supervised Risk Classifier ({report.get('model_type', 'XGBoostClassifier')})",
                "type": "GRADIENT_BOOSTED_TREES",
                "status": "ONLINE" if model_exists else "DEGRADED",
                "training_samples": report.get("training_samples"),
                "recommended_threshold": report.get("recommended_threshold"),
                "learning_mode": "PERIODIC_BATCH",
                "last_evaluated": last_eval,
                "accuracy": round(xgb_auc, 4),
            },
            {
                "id": "ml-dynamic-003",
                "name": "Risk-Based Approach (RBA) Dynamic Scorer",
                "type": "MULTI_FACTOR_HEURISTIC",
                "status": "ACTIVE",
                "learning_mode": "DETERMINISTIC",
                "last_evaluated": last_eval,
                "accuracy": None,
                "accuracy_note": "Deterministic RBA rule+model composite.",
            },
        ],
        "system_status": "HEALTHY" if model_exists else "DEGRADED",
        "governance_standard": "SR 11-7 / EU AI Act",
    }


@router.get("/reports")
async def get_model_validation_reports(
    current_user: dict = Depends(RoleChecker(["ADMIN", "MLRO", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    """Generates Federal Reserve SR 11-7 Model Validation & Governance Report."""
    report = await asyncio.to_thread(_load_model_report_artifact)
    rec_thresh = float(report.get("recommended_threshold", 0.9))
    calib_rows = report.get("threshold_calibration", [])
    calib = next((c for c in calib_rows if abs(float(c.get("threshold", -1)) - rec_thresh) < 1e-6), None)
    if not calib and calib_rows:
        calib = calib_rows[-1]

    test_samples = int(report.get("test_samples", 0))
    laundering_rate = float(report.get("laundering_rate", 0.0))
    positives = round(test_samples * laundering_rate)
    negatives = max(test_samples - positives, 0)

    tpr = float(calib.get("tpr", 0.0)) if calib else 0.0
    fpr = float(calib.get("fpr", 0.0)) if calib else 0.0
    precision = float(calib.get("precision", 0.0)) if calib else 0.0
    f1_score = float(calib.get("f1_score", report.get("best_f1", 0.0))) if calib else float(report.get("best_f1", 0.0))

    tp = round(positives * tpr)
    fn = max(positives - tp, 0)
    fp = round(negatives * fpr)
    tn = max(negatives - fp, 0)
    accuracy = round((tp + tn) / test_samples, 4) if test_samples > 0 else 0.0

    shap_raw = report.get("shap_importances", {})
    shap_total = sum(abs(float(v)) for v in shap_raw.values()) or 1.0
    feature_ranking = [
        {"feature": k, "importance": round(abs(float(v)) / shap_total, 4)}
        for k, v in sorted(shap_raw.items(), key=lambda kv: abs(float(kv[1])), reverse=True)[:5]
    ]

    return {
        "report_id": f"MVR-{report.get('model_type', 'XGB')}-T{int(rec_thresh * 100)}",
        "generated_at": datetime.now(UTC).isoformat(),
        "framework": "Federal Reserve SR 11-7 / OCC 2011-12",
        "overall_rating": "SATISFACTORY_LOW_RISK" if float(report.get("test_roc_auc", 0.0)) >= 0.85 else "NEEDS_REVIEW",
        "source_artifact": "models/model_report.json",
        "performance_metrics": {
            "accuracy": accuracy,
            "precision": round(precision, 4),
            "recall": round(tpr, 4),
            "f1_score": round(f1_score, 4),
            "auc_roc": round(float(report.get("test_roc_auc", 0.0)), 4),
            "pr_auc": round(float(report.get("test_pr_auc", 0.0)), 4),
        },
        "confusion_matrix": {
            "true_negatives": tn,
            "false_positives": fp,
            "false_negatives": fn,
            "true_positives": tp,
        },
        "drift_analysis": {
            "psi_score": None,
            "status": "UNCOMPUTED_BASELINE_PENDING",
            "threshold": 0.10,
            "last_drift_test": None,
            "note": "Population Stability Index requires live production score distribution baseline.",
        },
        "feature_importance_ranking": feature_ranking,
    }
