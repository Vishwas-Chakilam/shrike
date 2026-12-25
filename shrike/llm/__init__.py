"""LLM access: an OpenAI-compatible client with budget, rate limit and prompt fencing."""

from __future__ import annotations

from shrike.config import Config
from shrike.context import LLM
from shrike.gateway import Gateway
from shrike.llm.budget import price_warnings
from shrike.llm.client import OpenAICompatible
from shrike.llm.connection import ConnectionReport, check_connection
from shrike.skills import advisor
from shrike.store import Store

__all__ = ["ConnectionReport", "OpenAICompatible", "build_llm", "check_connection", "price_warnings"]


def build_llm(config: Config, gateway: Gateway, store: Store, scan_id: str) -> LLM:
    """Never fails: with no provider configured, `complete` raises LLMUnavailable and steps fall back."""
    return OpenAICompatible(config.llm, gateway, store, scan_id, advisor(store, scan_id), config.scan.offline)
