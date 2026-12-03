"""
Strict Request Base Model
=========================
All inbound API request schemas inherit `StrictBaseModel` (`extra="forbid"`) so
unexpected/injected JSON fields fail closed with HTTP 422 instead of being silently
dropped (OWASP API3:2023 Mass Assignment / Parameter Pollution defense).
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class StrictBaseModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
