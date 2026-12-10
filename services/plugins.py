"""
Sandboxed Enterprise AML Plugin Architecture (Section 15)
=========================================================
Provides an allowlisted, timeout-isolated (`500ms` default), fail-isolated
extension framework for compliance lifecycle hooks without ever permitting
untrusted code execution (`eval`, `exec`, or dynamic arbitrary module loading).

Supported Lifecycle Hooks:
  - `on_transaction_pre_score`: Enrich transaction context/surcharges prior to scoring
  - `on_alert_created`: Emit custom executive notifications or routing tags
  - `on_case_closed`: Sync closed disposition metadata to downstream GRC systems
  - `on_sar_drafted`: Validate custom institution SAR checklists before MLRO review
"""

from __future__ import annotations

import asyncio
import copy
import logging
import time
from abc import ABC
from collections.abc import Mapping
from typing import Any, ClassVar

from config import settings
from observability.prometheus import record_plugin_execution

logger = logging.getLogger("aml.plugins")

SUPPORTED_PLUGIN_HOOKS: frozenset[str] = frozenset(
    {
        "on_transaction_pre_score",
        "on_alert_created",
        "on_case_closed",
        "on_sar_drafted",
    }
)


class AMLPlugin(ABC):
    """Base contract for strictly allowlisted, sandboxed AML Sentinel plugins."""

    key: str = ""
    name: str = ""
    version: str = "1.0.0"
    description: str = ""
    supported_hooks: tuple[str, ...] = ()
    default_config: ClassVar[dict[str, Any]] = {}

    def validate_config(self, config: Mapping[str, Any]) -> dict[str, Any]:
        """Validates and normalizes tenant plugin configuration before persistence."""
        if not isinstance(config, Mapping):
            raise TypeError("Plugin config must be a JSON object.")
        return dict(config)

    async def on_transaction_pre_score(self, payload: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        return {}

    async def on_alert_created(self, payload: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        return {}

    async def on_case_closed(self, payload: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        return {}

    async def on_sar_drafted(self, payload: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        return {}

    def metadata(self) -> dict[str, Any]:
        return {
            "plugin_key": self.key,
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "supported_hooks": list(self.supported_hooks),
            "default_config": copy.deepcopy(self.default_config),
        }


class CustomJurisdictionEnricherPlugin(AMLPlugin):
    """
    Built-in Reference Plugin 1:
    Applies institution-specific high-risk jurisdiction surcharges and compliance
    tags during `on_transaction_pre_score`.
    """

    key = "custom_jurisdiction_enricher"
    name = "Custom Jurisdiction Risk Enricher"
    version = "1.0.0"
    description = (
        "Enriches inbound transactions with tenant-configured high-risk corridor "
        "risk surcharges and regulatory compliance tags prior to scoring."
    )
    supported_hooks = ("on_transaction_pre_score",)
    default_config: ClassVar[dict[str, Any]] = {
        "high_risk_countries": ["KP", "IR", "MM"],
        "risk_surcharge": 0.25,
        "tag": "CUSTOM_CORRIDOR_SURCHARGE",
    }

    def validate_config(self, config: Mapping[str, Any]) -> dict[str, Any]:
        merged = {**self.default_config, **dict(config or {})}
        countries = merged.get("high_risk_countries", [])
        if not isinstance(countries, list) or len(countries) > 100:
            raise ValueError("high_risk_countries must be a list of up to 100 ISO-2 country codes.")
        norm_countries = [str(c).strip().upper()[:2] for c in countries if str(c).strip()]
        surcharge = float(merged.get("risk_surcharge", 0.25))
        if not (0.0 <= surcharge <= 1.0):
            raise ValueError("risk_surcharge must be between 0.0 and 1.0.")
        tag = str(merged.get("tag") or "CUSTOM_CORRIDOR_SURCHARGE").strip()[:64]
        return {
            "high_risk_countries": norm_countries,
            "risk_surcharge": round(surcharge, 4),
            "tag": tag,
        }

    async def on_transaction_pre_score(self, payload: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        cfg = self.validate_config(config)
        origin = str(payload.get("origin_country") or payload.get("sender_country") or "").strip().upper()
        dest = str(payload.get("destination_country") or payload.get("receiver_country") or "").strip().upper()
        matched = [c for c in (origin, dest) if c and c in cfg["high_risk_countries"]]
        if matched:
            return {
                "matched": True,
                "matched_countries": matched,
                "risk_surcharge": cfg["risk_surcharge"],
                "tags": [cfg["tag"]],
            }
        return {"matched": False, "matched_countries": [], "risk_surcharge": 0.0, "tags": []}


class ExecutiveAlertWebhookPlugin(AMLPlugin):
    """
    Built-in Reference Plugin 2:
    Evaluates alert severity against tenant-configured MLRO escalation thresholds
    during `on_alert_created` and `on_sar_drafted` to produce structured advisories.
    """

    key = "executive_alert_notifier"
    name = "Executive Escalation Advisory Plugin"
    version = "1.0.0"
    description = (
        "Evaluates newly created alerts and SAR drafts against custom MLRO risk "
        "thresholds and generates structured executive escalation advisories."
    )
    supported_hooks = ("on_alert_created", "on_sar_drafted", "on_case_closed")
    default_config: ClassVar[dict[str, Any]] = {
        "min_risk_score": 0.85,
        "escalation_channel": "mlro-executive-desk",
        "require_four_eyes_notice": True,
    }

    def validate_config(self, config: Mapping[str, Any]) -> dict[str, Any]:
        merged = {**self.default_config, **dict(config or {})}
        score = float(merged.get("min_risk_score", 0.85))
        if not (0.0 <= score <= 1.0):
            raise ValueError("min_risk_score must be between 0.0 and 1.0.")
        channel = str(merged.get("escalation_channel") or "mlro-executive-desk").strip()[:64]
        return {
            "min_risk_score": round(score, 4),
            "escalation_channel": channel,
            "require_four_eyes_notice": bool(merged.get("require_four_eyes_notice", True)),
        }

    async def on_alert_created(self, payload: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        cfg = self.validate_config(config)
        score = float(payload.get("risk_score") or 0.0)
        escalate = score >= cfg["min_risk_score"]
        return {
            "escalate": escalate,
            "channel": cfg["escalation_channel"] if escalate else None,
            "reason": (
                f"Alert risk_score {score:.2f} >= threshold {cfg['min_risk_score']:.2f}"
                if escalate
                else "below_threshold"
            ),
        }

    async def on_sar_drafted(self, payload: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        cfg = self.validate_config(config)
        return {
            "escalate": True,
            "channel": cfg["escalation_channel"],
            "four_eyes_notice_required": cfg["require_four_eyes_notice"],
            "sar_id": str(payload.get("sar_id") or ""),
        }

    async def on_case_closed(self, payload: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
        cfg = self.validate_config(config)
        return {
            "archived_to_channel": cfg["escalation_channel"],
            "disposition": str(payload.get("disposition") or "UNKNOWN"),
        }


class AMLPluginRegistry:
    """
    Allowlisted in-process plugin registry with strict timeout & fault isolation.
    Never loads untrusted code strings or arbitrary filesystem paths.
    """

    def __init__(self) -> None:
        self._plugins: dict[str, AMLPlugin] = {}

    def register(self, plugin: AMLPlugin) -> None:
        key = (plugin.key or "").strip().lower()
        if not key:
            raise ValueError("Plugin must define a non-empty `key`.")
        invalid_hooks = [h for h in plugin.supported_hooks if h not in SUPPORTED_PLUGIN_HOOKS]
        if invalid_hooks:
            raise ValueError(f"Plugin '{key}' declared unsupported hooks: {invalid_hooks}")
        self._plugins[key] = plugin

    def unregister(self, plugin_key: str) -> None:
        self._plugins.pop(plugin_key.strip().lower(), None)

    def get(self, plugin_key: str) -> AMLPlugin | None:
        return self._plugins.get(plugin_key.strip().lower())

    def list_catalog(self) -> list[dict[str, Any]]:
        return [p.metadata() for _, p in sorted(self._plugins.items())]

    async def execute_plugin(
        self,
        plugin_key: str,
        hook: str,
        payload: Mapping[str, Any],
        config: Mapping[str, Any] | None = None,
        *,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        """
        Executes a single allowlisted plugin hook on an immutable deep copy of
        `payload` with strict timeout and exception isolation.
        """
        if hook not in SUPPORTED_PLUGIN_HOOKS:
            raise ValueError(f"Unsupported plugin hook '{hook}'. Allowed: {sorted(SUPPORTED_PLUGIN_HOOKS)}")

        plugin = self.get(plugin_key)
        if not plugin:
            return {
                "plugin_key": plugin_key,
                "hook": hook,
                "status": "NOT_FOUND",
                "output": {},
                "error": f"Plugin '{plugin_key}' is not registered in the allowlist.",
                "duration_ms": 0.0,
            }
        if hook not in plugin.supported_hooks:
            return {
                "plugin_key": plugin.key,
                "hook": hook,
                "status": "SKIPPED",
                "output": {},
                "error": f"Plugin '{plugin.key}' does not subscribe to hook '{hook}'.",
                "duration_ms": 0.0,
            }

        eff_timeout_s = max(
            0.01,
            (
                int(timeout_ms)
                if timeout_ms is not None
                else int(getattr(settings, "plugin_execution_timeout_ms", 500))
            )
            / 1000.0,
        )
        handler = getattr(plugin, hook)
        safe_payload = copy.deepcopy(dict(payload or {}))
        safe_config = copy.deepcopy(dict(config or plugin.default_config))

        t0 = time.monotonic()
        try:
            result = await asyncio.wait_for(handler(safe_payload, safe_config), timeout=eff_timeout_s)
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            record_plugin_execution(plugin.key, hook, "success")
            return {
                "plugin_key": plugin.key,
                "hook": hook,
                "status": "OK",
                "output": result if isinstance(result, dict) else {"value": result},
                "error": None,
                "duration_ms": elapsed_ms,
            }
        except TimeoutError:
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            record_plugin_execution(plugin.key, hook, "timeout")
            logger.warning("Sandboxed plugin '%s' timed out on hook '%s' after %.1fms", plugin.key, hook, elapsed_ms)
            return {
                "plugin_key": plugin.key,
                "hook": hook,
                "status": "TIMEOUT",
                "output": {},
                "error": f"Plugin execution exceeded {int(eff_timeout_s * 1000)}ms sandbox timeout.",
                "duration_ms": elapsed_ms,
            }
        except Exception as exc:  # noqa: BLE001
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            record_plugin_execution(plugin.key, hook, "error")
            logger.warning("Sandboxed plugin '%s' failed on hook '%s' (isolated): %s", plugin.key, hook, exc)
            return {
                "plugin_key": plugin.key,
                "hook": hook,
                "status": "ERROR",
                "output": {},
                "error": str(exc)[:300],
                "duration_ms": elapsed_ms,
            }

    async def run_hook_for_tenant(
        self,
        hook: str,
        payload: Mapping[str, Any],
        enabled_tenant_configs: Mapping[str, Mapping[str, Any]],
        *,
        timeout_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        """Runs every tenant-enabled plugin registered for `hook` with full fault isolation."""
        outcomes: list[dict[str, Any]] = []
        for plugin_key, cfg in enabled_tenant_configs.items():
            plugin = self.get(plugin_key)
            if not plugin or hook not in plugin.supported_hooks:
                continue
            outcome = await self.execute_plugin(
                plugin_key,
                hook,
                payload,
                cfg,
                timeout_ms=timeout_ms,
            )
            outcomes.append(outcome)
        return outcomes


plugin_registry = AMLPluginRegistry()
plugin_registry.register(CustomJurisdictionEnricherPlugin())
plugin_registry.register(ExecutiveAlertWebhookPlugin())
