"""
Sanctions & PEP Multi-Tiered Screening Application Service (Section 16)
=======================================================================
Extracted from `routers/screening.py` to satisfy the Clean Architecture
Dependency Rule: application services (`services/rules.py`, `services/pkyc_and_qa.py`,
`services/watchlist_sync.py`) depend on this service module — never on HTTP
controllers in `routers/`.
"""

from __future__ import annotations

import logging
import re
import sys
import unicodedata
from typing import Any

import rapidfuzz

from config import SANCTIONS_INDEX
from repositories.ops_repo import query_pep_entities_pg_repo, query_sanctions_entries_pg_repo

# Retain canonical screening logger name for existing SIEM/QA alerting & log assertions
logger = logging.getLogger("routers.screening")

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
ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200D\uFEFF]")
UNICODE_SPACE_RE = re.compile(r"[\u00A0\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]")
_WATCHLIST_CACHE_VERSION = 1
_WATCHLIST_VER_KEY = "aml:watchlist:cache_version"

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


def normalize_screening_name(text: str) -> str:
    if not text:
        return ""
    cleaned = UNICODE_SPACE_RE.sub(" ", text)
    cleaned = ZERO_WIDTH_RE.sub("", cleaned)
    cleaned = cleaned.translate(HOMOGLYPH_TRANS)
    nfkd = unicodedata.normalize("NFKD", cleaned)
    stripped = "".join(c for c in nfkd if unicodedata.category(c) != "Mn")
    return " ".join(stripped.split()).lower()


async def get_watchlist_cache_version() -> int:
    try:
        from database.redis_db import get_async_redis_client

        redis = await get_async_redis_client()
        if redis:
            val = await redis.get(_WATCHLIST_VER_KEY)
            if val is not None:
                return int(val)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Watchlist cache version read skipped: %s", exc)
    return _WATCHLIST_CACHE_VERSION


async def bump_watchlist_cache_version() -> int:
    global _WATCHLIST_CACHE_VERSION
    _WATCHLIST_CACHE_VERSION += 1
    try:
        from database.redis_db import get_async_redis_client

        redis = await get_async_redis_client()
        if redis:
            new_val = await redis.incr(_WATCHLIST_VER_KEY)
            if new_val is not None:
                _WATCHLIST_CACHE_VERSION = int(new_val)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Watchlist cache version bump skipped: %s", exc)
    return _WATCHLIST_CACHE_VERSION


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
    token_set = (rapidfuzz.fuzz.token_set_ratio(norm_s1, norm_s2) / 100.0) * (len_ratio ** 0.5)

    return max(lev, jw, token_sort, token_set)


def _extract_candidate_names(source: dict) -> list[str]:
    names_to_check = [source.get("name", "")]
    aliases = source.get("aliases", [])
    if isinstance(aliases, list):
        names_to_check.extend(aliases)
    elif isinstance(aliases, str):
        names_to_check.append(aliases)
    return [n for n in names_to_check if n]


async def _search_es_sanctions_hits(es: Any, name: str, norm_name: str) -> list[dict]:
    query = {
        "query": {
            "bool": {
                "should": [
                    {"match": {"name": {"query": name, "fuzziness": "AUTO", "prefix_length": 1}}},
                    {"match": {"name": {"query": norm_name, "fuzziness": "AUTO", "prefix_length": 1}}},
                    {"match": {"aliases": {"query": name, "fuzziness": "AUTO", "prefix_length": 1}}},
                    {"match": {"aliases": {"query": norm_name, "fuzziness": "AUTO", "prefix_length": 1}}},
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
    norm_name = normalize_screening_name(name)

    # 1. Primary PostgreSQL-native sanctions table (`sanctions_entries` via GIN pg_trgm)
    try:
        import json

        sanctions_rows = await query_sanctions_entries_pg_repo(
            norm_name=norm_name,
            tenant_id=tenant_id,
        )
        for row in sanctions_rows:
            primary_name = str(row["name"] or "")
            raw_aliases = row.get("aliases") if hasattr(row, "get") else row["aliases"]
            if isinstance(raw_aliases, str):
                try:
                    raw_aliases = json.loads(raw_aliases)
                except ValueError:
                    raw_aliases = []
            candidates = [primary_name] + [str(a) for a in (raw_aliases or []) if a]
            src_list = str(
                (row.get("source_list") if hasattr(row, "get") else row["source_list"]) or UNKNOWN_LIST
            )
            for cand in candidates:
                sim = name_similarity_score(name, cand)
                if sim > best_similarity:
                    best_similarity = sim
                    best_source_list = src_list
                    best_matched_name = primary_name or cand
    except Exception as sanc_err:  # noqa: BLE001
        logger.debug("PostgreSQL sanctions_entries lookup skipped: %s", sanc_err)

    # 2. Secondary fallback against `pep_entities` (pg_trgm + ILIKE)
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


def _resolve_patched_override(symbol: str, default_fn: Any) -> Any:
    """Honors legacy unit-test patches on `routers.screening.<symbol>` without static router coupling."""
    mod = sys.modules.get("routers.screening")
    if mod is not None:
        candidate = getattr(mod, symbol, None)
        if candidate is not None and candidate is not default_fn:
            return candidate
    return default_fn


async def perform_sanctions_search(name: str, threshold: float, es: Any = None, tenant_id: str | None = None) -> dict:
    override = _resolve_patched_override("perform_sanctions_search", perform_sanctions_search)
    if override is not perform_sanctions_search:
        res = override(name, threshold, es, tenant_id=tenant_id)
        return await res if hasattr(res, "__await__") else res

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

        if not es_succeeded or best_similarity < threshold:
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

    wl_ver = await get_watchlist_cache_version()
    return await cache_aside.get_or_load(
        namespace="screening_sanctions",
        tenant_id=tenant_id or "global",
        key=f"{norm_name}:{threshold:.4f}:v{wl_ver}",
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


async def _search_es_pep(es: Any, name: str, threshold: float) -> dict | None:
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


async def perform_pep_search(name: str, threshold: float, es: Any, tenant_id: str | None = None) -> dict:
    override = _resolve_patched_override("perform_pep_search", perform_pep_search)
    if override is not perform_pep_search:
        res = override(name, threshold, es, tenant_id=tenant_id)
        return await res if hasattr(res, "__await__") else res

    from services.cache_aside import cache_aside

    norm_name = normalize_screening_name(name)

    async def _compute_pep() -> dict:
        if es is not None:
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

    wl_ver = await get_watchlist_cache_version()
    return await cache_aside.get_or_load(
        namespace="screening_pep",
        tenant_id=tenant_id or "global",
        key=f"{norm_name}:{threshold:.4f}:v{wl_ver}",
        loader=_compute_pep,
        base_ttl=300,
    )
