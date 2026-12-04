"""
Sanctions, PEP & Live Adverse Media Screening Router
====================================================
Thin HTTP controller for multi-tiered sanctions/PEP search and live OSINT
adverse media screening.
All PostgreSQL fallback queries live in `repositories/ops_repo.py`.
"""

import logging
import re
import unicodedata

import rapidfuzz
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import Field, field_validator

from config import SANCTIONS_INDEX
from database.elasticsearch_db import get_async_elasticsearch_client
from observability.sanitizer import sanitize_text
from repositories.ops_repo import query_pep_entities_pg_repo
from schemas.base import StrictBaseModel
from services.auth import ScopeChecker, enforce_tenant_data_scope
from services.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/screening", tags=["Screening"])


class ScreeningRequest(StrictBaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    date_of_birth: str | None = Field(None, max_length=10, pattern=r"^\d{4}-\d{2}-\d{2}$")
    threshold: float = Field(0.80, ge=0.50, le=1.00)

    @field_validator("name", mode="before")
    @classmethod
    def sanitize_name(cls, v: str) -> str:
        return sanitize_text(v)


HOMOGLYPH_MAP = {
    "\u0430": "a", "\u0410": "A",
    "\u0435": "e", "\u0415": "E",
    "\u043E": "o", "\u041E": "O",
    "\u0440": "p", "\u0420": "P",
    "\u0441": "c", "\u0421": "C",
    "\u0442": "t", "\u0422": "T",
    "\u0443": "y", "\u0423": "Y",
    "\u0445": "x", "\u0425": "X",
    "\u0456": "i", "\u0406": "I",
    "\u0458": "j", "\u0408": "J",
    "\u0455": "s", "\u0405": "S",
    "\u0432": "b", "\u0412": "B",
    "\u043C": "m", "\u041C": "M",
    "\u043D": "h", "\u041D": "H",
    "\u043A": "k", "\u041A": "K",
    "\u0391": "A", "\u03B1": "a",
    "\u0392": "B", "\u03B2": "b",
    "\u0395": "E", "\u03B5": "e",
    "\u0397": "H", "\u03B7": "h",
    "\u0399": "I", "\u03B9": "i",
    "\u039A": "K", "\u03BA": "k",
    "\u039C": "M",
    "\u039D": "N",
    "\u039F": "O", "\u03BF": "o",
    "\u03A1": "P", "\u03C1": "p",
    "\u03A4": "T", "\u03C4": "t",
    "\u03A5": "Y", "\u03C5": "y",
    "\u03A7": "X", "\u03C7": "x",
}
HOMOGLYPH_TRANS = str.maketrans(HOMOGLYPH_MAP)
ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200D\uFEFF\u00A0\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]")


def normalize_screening_name(text: str) -> str:
    if not text:
        return ""
    cleaned = ZERO_WIDTH_RE.sub("", text)
    cleaned = cleaned.translate(HOMOGLYPH_TRANS)
    nfkd = unicodedata.normalize("NFKD", cleaned)
    stripped = "".join(c for c in nfkd if unicodedata.category(c) != "Mn")
    return " ".join(stripped.split()).lower()


def levenshtein_ratio(s1: str, s2: str) -> float:
    norm_s1 = normalize_screening_name(s1)
    norm_s2 = normalize_screening_name(s2)
    max_len = len(norm_s1) + len(norm_s2)
    if max_len == 0:
        return 1.0
    dist = rapidfuzz.distance.Levenshtein.distance(norm_s1, norm_s2, weights=(1, 1, 2))
    return (max_len - dist) / max_len


def name_similarity_score(s1: str, s2: str) -> float:
    norm_s1 = normalize_screening_name(s1)
    norm_s2 = normalize_screening_name(s2)
    if not norm_s1 and not norm_s2:
        return 1.0
    if not norm_s1 or not norm_s2:
        return 0.0

    lev = levenshtein_ratio(norm_s1, norm_s2)
    jw = rapidfuzz.distance.JaroWinkler.similarity(norm_s1, norm_s2)
    token_sort = rapidfuzz.fuzz.token_sort_ratio(norm_s1, norm_s2) / 100.0

    len_ratio = min(len(norm_s1), len(norm_s2)) / max(len(norm_s1), len(norm_s2))
    token_set = (rapidfuzz.fuzz.token_set_ratio(norm_s1, norm_s2) / 100.0) * (len_ratio ** 0.15)

    return max(lev, jw, token_sort, token_set)


OFAC_SDN_LIST = "OFAC SDN List"
UN_SANCTIONS_LIST = "UN Consolidated Sanctions List"
UNKNOWN_LIST = "Unknown List"

SANCTIONS_BASELINE = [
    {"name": "Vladimir Smirnov", "source_list": OFAC_SDN_LIST, "entity_type": "Individual", "program": "UKRAINE-EO13661"},
    {"name": "Wladimir Smirnow", "source_list": OFAC_SDN_LIST, "entity_type": "Individual", "program": "UKRAINE-EO13661"},
    {"name": "V. Smirnov LLC", "source_list": OFAC_SDN_LIST, "entity_type": "Entity", "program": "RUSSIA-SANCTIONS"},
    {"name": "Ivan Petrov Trading Gmbh", "source_list": OFAC_SDN_LIST, "entity_type": "Entity", "program": "CYBER-EO13694"},
    {"name": "Al-Nusra Front Syndicate", "source_list": OFAC_SDN_LIST, "entity_type": "Group", "program": "SDGT-TERRORISM"},
    {"name": "Ansar Allah Syndicate", "source_list": UN_SANCTIONS_LIST, "entity_type": "Entity", "program": "YEMEN-SANCTIONS"},
    {"name": "Central Bank of Al-Aqsa", "source_list": UN_SANCTIONS_LIST, "entity_type": "Entity", "program": "ISIL-AL-QAIDA"},
    {"name": "General Security Bureau Committee", "source_list": UN_SANCTIONS_LIST, "entity_type": "Group", "program": "DPRK-SANCTIONS"},
]


def _extract_candidate_names(source: dict) -> list[str]:
    names_to_check = [source.get("name", "")]
    aliases = source.get("aliases", [])
    if isinstance(aliases, list):
        names_to_check.extend(aliases)
    elif isinstance(aliases, str):
        names_to_check.append(aliases)
    return [n for n in names_to_check if n]


async def _search_es_sanctions_hits(es, name: str, norm_name: str) -> list[dict]:
    query = {
        "query": {
            "bool": {
                "should": [
                    {"match": {"name": {"query": name, "fuzziness": "AUTO", "prefix_length": 1}}},
                    {"match": {"name": {"query": norm_name, "fuzziness": "AUTO", "prefix_length": 1}}},
                ]
            }
        }
    }
    response = await es.search(index=SANCTIONS_INDEX, body=query, size=10)
    return response.get("hits", {}).get("hits", [])


def _eval_es_sanctions_hits(hits: list[dict], name: str) -> tuple[float, str, str]:
    best_similarity = 0.0
    best_source_list = UNKNOWN_LIST
    best_matched_name = ""
    for hit in hits:
        source = hit.get("_source", {})
        src_list = source.get("source_list", UNKNOWN_LIST)
        for candidate_name in _extract_candidate_names(source):
            sim = name_similarity_score(name, candidate_name)
            if sim > best_similarity:
                best_similarity = sim
                best_source_list = src_list
                best_matched_name = source.get("name", candidate_name)
    return best_similarity, best_source_list, best_matched_name


async def _eval_pg_sanctions(name: str, tenant_id: str | None) -> tuple[float, str, str]:
    best_similarity = 0.0
    best_source_list = UNKNOWN_LIST
    best_matched_name = ""
    try:
        rows = await query_pep_entities_pg_repo(
            name=name,
            tenant_id=tenant_id,
            columns="name, tier, country",
        )
        for row in rows:
            p_name = row["name"]
            sim = name_similarity_score(name, p_name)
            if sim > best_similarity:
                best_similarity = sim
                tier_val = row.get("tier") if hasattr(row, "get") else None
                src_val = row.get("source_database") if hasattr(row, "get") else None
                best_source_list = src_val or f"PostgreSQL Watchlist ({tier_val or 'PEP'})"
                best_matched_name = p_name
    except Exception as pg_err:  # noqa: BLE001
        logger.warning("PostgreSQL sanctions query fallback warning: %s", pg_err)
    return best_similarity, best_source_list, best_matched_name


def _eval_baseline_sanctions(name: str) -> tuple[float, str, str]:
    best_similarity = 0.0
    best_source_list = UNKNOWN_LIST
    best_matched_name = ""
    for rec in SANCTIONS_BASELINE:
        c_name = rec["name"]
        sim = name_similarity_score(name, c_name)
        if sim > best_similarity:
            best_similarity = sim
            best_source_list = rec["source_list"]
            best_matched_name = c_name
    return best_similarity, best_source_list, best_matched_name


async def perform_sanctions_search(name: str, threshold: float, es=None, tenant_id: str | None = None) -> dict:
    from services.cache_aside import cache_aside

    norm_name = normalize_screening_name(name)

    async def _compute_sanctions() -> dict:
        best_similarity = 0.0
        best_source_list = UNKNOWN_LIST
        best_matched_name = ""

        es_succeeded = False
        if es is not None:
            try:
                hits = await _search_es_sanctions_hits(es, name, norm_name)
                es_succeeded = True
                es_sim, es_src, es_match = _eval_es_sanctions_hits(hits, name)
                if es_sim > best_similarity:
                    best_similarity, best_source_list, best_matched_name = es_sim, es_src, es_match
            except Exception as es_err:  # noqa: BLE001
                logger.warning("Elasticsearch sanctions search offline/bypass (%s); falling back to PostgreSQL...", es_err)

        if not es_succeeded:
            pg_sim, pg_src, pg_match = await _eval_pg_sanctions(name, tenant_id)
            if pg_sim > best_similarity:
                best_similarity, best_source_list, best_matched_name = pg_sim, pg_src, pg_match

        base_sim, base_src, base_match = _eval_baseline_sanctions(name)
        if base_sim > best_similarity:
            best_similarity, best_source_list, best_matched_name = base_sim, base_src, base_match

        match_found = best_similarity >= threshold
        return {
            "match_found": match_found,
            "score": round(best_similarity, 2),
            "source_list": best_source_list if best_similarity > 0.0 else None,
            "matched_entry": {
                "name": best_matched_name,
                "reason": f"Fuzzy similarity match of {int(best_similarity * 100)}%",
            }
            if best_similarity > 0.0
            else None,
        }

    return await cache_aside.get_or_load(
        namespace="screening_sanctions",
        tenant_id=tenant_id or "global",
        key=f"{norm_name}:{threshold:.2f}",
        loader=_compute_sanctions,
        base_ttl=300,
    )


def _build_pep_dict(candidate_name: str, source: dict, sim: float, threshold: float) -> dict:
    return {
        "match_found": sim >= threshold,
        "score": round(sim, 2),
        "pep_tier": source.get("pep_tier", "TIER_2_GOVERNMENT_OFFICIAL"),
        "position": source.get("position", "Senior Official"),
        "country": source.get("country", "GLOBAL"),
        "rca_flag": source.get("rca_flag", False),
        "source_list": source.get("source_database", "FATF PEP Register"),
        "matched_entry": {
            "name": source.get("name", candidate_name),
            "edd_required": True,
            "recommendation": "Enhanced Due Diligence (EDD) Required — Source of Wealth verification mandatory.",
        },
    }


async def _search_es_pep(es, name: str, threshold: float) -> dict | None:
    from config import PEP_INDEX

    query = {
        "query": {
            "match": {
                "name": {
                    "query": name,
                    "fuzziness": "AUTO",
                    "prefix_length": 2,
                }
            }
        }
    }
    response = await es.search(index=PEP_INDEX, body=query, size=10)
    hits = response.get("hits", {}).get("hits", [])
    best_res = None
    best_score = 0.0
    for hit in hits:
        source = hit.get("_source", {})
        for candidate_name in _extract_candidate_names(source):
            sim = name_similarity_score(name, candidate_name)
            if sim > best_score:
                best_score = sim
                best_res = _build_pep_dict(candidate_name, source, sim, threshold)
    return best_res


async def _search_pg_pep(name: str, threshold: float, tenant_id: str | None) -> dict | None:
    best_res = None
    best_score = 0.0
    try:
        rows = await query_pep_entities_pg_repo(
            name=name,
            tenant_id=tenant_id,
            columns="name, tier, position, country",
        )
        for row in rows:
            p_name = row["name"]
            sim = name_similarity_score(name, p_name)
            if sim > best_score:
                best_score = sim
                pos = (row.get("position") if hasattr(row, "get") else row["position"]) or "Senior Official"
                tier_val = (
                    (row.get("tier") if hasattr(row, "get") else None)
                    or (row.get("pep_tier") if hasattr(row, "get") else None)
                    or "TIER_2_GOVERNMENT_OFFICIAL"
                )
                country_val = (row.get("country") if hasattr(row, "get") else row["country"]) or "GLOBAL"
                src_val = (row.get("source_database") if hasattr(row, "get") else None) or "PostgreSQL PEP Registry"
                rca_raw = row.get("rca_flag") if hasattr(row, "get") else None
                is_rca = bool(rca_raw) if rca_raw is not None else any(
                    k in pos.lower() for k in ("associate", "relative", "family")
                )
                best_res = {
                    "match_found": sim >= threshold,
                    "score": round(sim, 2),
                    "pep_tier": tier_val,
                    "position": pos,
                    "country": country_val,
                    "rca_flag": is_rca,
                    "source_list": src_val,
                    "matched_entry": {
                        "name": p_name,
                        "edd_required": True,
                        "recommendation": "Enhanced Due Diligence (EDD) Required — Source of Wealth verification mandatory.",
                    },
                }
    except Exception as e:  # noqa: BLE001
        logger.warning("PostgreSQL PEP query fallback bypass: %s", e)
    return best_res


async def perform_pep_search(name: str, threshold: float, es, tenant_id: str | None = None) -> dict:
    try:
        es_res = await _search_es_pep(es, name, threshold)
        if es_res and es_res["match_found"]:
            return es_res
    except Exception as e:  # noqa: BLE001
        logger.warning("Elasticsearch PEP search bypass/fallback: %s", e)

    pg_res = await _search_pg_pep(name, threshold, tenant_id)
    if pg_res and pg_res["match_found"]:
        return pg_res
    if pg_res:
        return pg_res

    return {
        "match_found": False,
        "score": 0.0,
        "pep_tier": None,
        "source_list": None,
        "matched_entry": None,
    }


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
    req = ScreeningRequest(name=name, threshold=threshold, date_of_birth=date_of_birth)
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
        return await cache_aside.get_or_load(
            namespace="screening_combined",
            tenant_id=str(tenant_id),
            key=f"{payload.name.lower().strip()}:{payload.threshold}",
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
    import asyncio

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
                source_list_val = (
                    sanctions_res.get("source_list")
                    if has_sanctions
                    else (pep_res.get("source_list") if has_pep else "Clean")
                )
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

            return await cache_aside.get_or_load(
                namespace="screening_combined",
                tenant_id=str(tenant_id),
                key=f"{item.name.lower().strip()}:{item.threshold}",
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
