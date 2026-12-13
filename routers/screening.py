"""
Sanctions, PEP & Live Adverse Media Screening Router
====================================================
Thin HTTP controller delegating multi-tiered sanctions/PEP scoring to
`services/screening_engine.py` and live OSINT screening to `services/adverse_media.py`.
"""

import asyncio
import logging

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import Field, field_validator

from database.elasticsearch_db import get_async_elasticsearch_client
from observability.sanitizer import sanitize_text
from schemas.base import StrictBaseModel
from services.auth import ScopeChecker, enforce_tenant_data_scope
from services.rate_limiter import RateLimiter
from services.screening_engine import (
    HOMOGLYPH_MAP,
    HOMOGLYPH_TRANS,
    OFAC_SDN_LIST,
    SANCTIONS_BASELINE,
    UN_SANCTIONS_LIST,
    UNKNOWN_LIST,
    ZERO_WIDTH_RE,
    get_watchlist_cache_version,
    levenshtein_ratio,
    name_similarity_score,
    normalize_screening_name,
    perform_pep_search,
    perform_sanctions_search,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/screening", tags=["Screening"])

__all__ = [
    "HOMOGLYPH_MAP",
    "HOMOGLYPH_TRANS",
    "OFAC_SDN_LIST",
    "SANCTIONS_BASELINE",
    "UNKNOWN_LIST",
    "UN_SANCTIONS_LIST",
    "ZERO_WIDTH_RE",
    "levenshtein_ratio",
    "name_similarity_score",
    "normalize_screening_name",
    "perform_pep_search",
    "perform_sanctions_search",
    "router",
]


class ScreeningRequest(StrictBaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    date_of_birth: str | None = Field(None, max_length=10, pattern=r"^\d{4}-\d{2}-\d{2}$")
    threshold: float = Field(0.80, ge=0.50, le=1.00)

    @field_validator("name", mode="before")
    @classmethod
    def sanitize_name(cls, v: str) -> str:
        return sanitize_text(v)


@router.get("")
@router.get("/search")
async def get_screening(
    name: str = Query(..., min_length=1, max_length=200),
    threshold: float = Query(0.80, ge=0.50, le=1.00),
    date_of_birth: str | None = Query(None, max_length=10, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    es=Depends(get_async_elasticsearch_client),
    current_user: dict = Depends(ScopeChecker("screening:query", fallback_roles=["ADMIN", "ANALYST", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """RESTful idempotent identity screening query via GET."""
    from pydantic import ValidationError

    try:
        req = ScreeningRequest(name=name, threshold=threshold, date_of_birth=date_of_birth)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail="Invalid screening query parameters: name must contain non-empty text.",
        ) from exc
    return await search_sanctions_and_pep(payload=req, es=es, current_user=current_user, _rate_limit=_rate_limit)


@router.post("/search")
async def search_sanctions_and_pep(
    payload: ScreeningRequest,
    es=Depends(get_async_elasticsearch_client),
    current_user: dict = Depends(ScopeChecker("screening:query", fallback_roles=["ADMIN", "ANALYST", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """Multi-tiered identity screening querying Global Sanctions + PEP databases."""
    from services.cache_aside import cache_aside

    tenant_id = enforce_tenant_data_scope(current_user)

    async def _compute_combined() -> dict:
        sanctions_res = await perform_sanctions_search(payload.name, payload.threshold, es, tenant_id=tenant_id)
        pep_res = await perform_pep_search(payload.name, payload.threshold, es, tenant_id=tenant_id)

        has_sanctions_hit = sanctions_res.get("match_found", False)
        has_pep_hit = pep_res.get("match_found", False)

        if has_sanctions_hit:
            source_list_val = sanctions_res.get("source_list")
        elif has_pep_hit:
            source_list_val = pep_res.get("source_list")
        else:
            source_list_val = "Clean"

        return {
            "query_name": payload.name,
            "threshold": payload.threshold,
            "match_found": has_sanctions_hit or has_pep_hit,
            "sanctions_hit": sanctions_res,
            "pep_hit": pep_res,
            "source_list": source_list_val,
            "score": max(sanctions_res.get("score", 0.0), pep_res.get("score", 0.0)),
            "matched_entry": sanctions_res.get("matched_entry") or pep_res.get("matched_entry"),
        }

    try:
        wl_ver = await get_watchlist_cache_version()
        dob_part = payload.date_of_birth or ""
        return await cache_aside.get_or_load(
            namespace="screening_combined",
            tenant_id=str(tenant_id),
            key=f"{normalize_screening_name(payload.name)}:{payload.threshold:.4f}:{dob_part}:v{wl_ver}",
            loader=_compute_combined,
            base_ttl=3600,
        )
    except HTTPException:
        raise
    except Exception:
        logger.exception("Screening query failed")
        raise HTTPException(status_code=500, detail="Screening query failed.")


class BatchScreeningRequest(StrictBaseModel):
    entities: list[ScreeningRequest] = Field(..., min_length=1, max_length=50)


@router.post("/batch")
async def batch_screen_sanctions_and_pep(
    payload: BatchScreeningRequest,
    es=Depends(get_async_elasticsearch_client),
    current_user: dict = Depends(ScopeChecker("screening:query", fallback_roles=["ADMIN", "ANALYST", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    """
    Bounded Batch Sanctions & PEP Screening API (up to 50 entities per request).
    Executes up to 10 concurrent Redis cache-aside lookups via asyncio.Semaphore,
    preserving deterministic input ordering.
    """
    from services.cache_aside import cache_aside

    tenant_id = enforce_tenant_data_scope(current_user)
    sem = asyncio.Semaphore(10)

    async def _screen_one(item: ScreeningRequest) -> dict:
        async with sem:
            async def _compute_combined() -> dict:
                sanctions_res = await perform_sanctions_search(item.name, item.threshold, es, tenant_id=tenant_id)
                pep_res = await perform_pep_search(item.name, item.threshold, es, tenant_id=tenant_id)
                has_sanctions = sanctions_res.get("match_found", False)
                has_pep = pep_res.get("match_found", False)
                if has_sanctions:
                    source_list_val = sanctions_res.get("source_list")
                elif has_pep:
                    source_list_val = pep_res.get("source_list")
                else:
                    source_list_val = "Clean"
                return {
                    "query_name": item.name,
                    "threshold": item.threshold,
                    "match_found": has_sanctions or has_pep,
                    "sanctions_hit": sanctions_res,
                    "pep_hit": pep_res,
                    "source_list": source_list_val,
                    "score": max(sanctions_res.get("score", 0.0), pep_res.get("score", 0.0)),
                    "matched_entry": sanctions_res.get("matched_entry") or pep_res.get("matched_entry"),
                }

            wl_ver = await get_watchlist_cache_version()
            dob_part = item.date_of_birth or ""
            return await cache_aside.get_or_load(
                namespace="screening_combined",
                tenant_id=str(tenant_id),
                key=f"{normalize_screening_name(item.name)}:{item.threshold:.4f}:{dob_part}:v{wl_ver}",
                loader=_compute_combined,
                base_ttl=3600,
            )

    try:
        results = await asyncio.gather(*(_screen_one(e) for e in payload.entities))
        matched_count = sum(1 for r in results if r.get("match_found"))
        return {
            "total": len(results),
            "matched_count": matched_count,
            "results": list(results),
        }
    except HTTPException:
        raise
    except Exception:
        logger.exception("Batch screening query failed")
        raise HTTPException(status_code=500, detail="Batch screening query failed.")


class LiveAdverseMediaRequest(StrictBaseModel):
    subject_name: str = Field(..., min_length=2, max_length=200)
    country: str | None = Field(default=None, max_length=64)
    entity_type: str | None = Field(default=None, pattern=r"^(INDIVIDUAL|CORPORATE)$")
    max_articles: int = Field(default=8, ge=1, le=20)


@router.post("/adverse-media/live")
async def screen_live_adverse_media_endpoint(
    payload: LiveAdverseMediaRequest,
    current_user: dict = Depends(
        ScopeChecker("screening:query", fallback_roles=["L1_ANALYST", "L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN", "AUDITOR"])
    ),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """P2-5 Live Adverse Media NLP Screening & Entity Disambiguation."""
    from services.adverse_media import screen_live_adverse_media

    enforce_tenant_data_scope(current_user)
    return await screen_live_adverse_media(
        subject_name=payload.subject_name,
        country=payload.country,
        entity_type=payload.entity_type,
        max_articles=payload.max_articles,
    )
