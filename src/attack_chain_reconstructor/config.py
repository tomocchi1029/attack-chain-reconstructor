"""Configuration loader for Attack Chain Reconstructor."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

from .llm_client import LLMConfig
from .models import Severity

logger = logging.getLogger(__name__)

DEFAULT_CONFIG: dict[str, Any] = {
    "llm": {
        "provider": "openai",
        "model": "gpt-4o",
        "temperature": 0.3,
        "max_tokens": 4096,
    },
    "analysis": {
        "max_chain_length": 6,
        "min_confidence": 0.6,
        "include_low_severity": True,
    },
    "output": {
        "format": "markdown",
        "include_graph": True,
        "include_fixes": True,
    },
}


class Config:
    """Configuration for Attack Chain Reconstructor."""

    def __init__(self, data: dict[str, Any] | None = None) -> None:
        self._data = data or dict(DEFAULT_CONFIG)

    @property
    def llm_config(self) -> LLMConfig:
        llm_data = self._data.get("llm", {})
        return LLMConfig(
            provider=llm_data.get("provider", "openai"),
            model=llm_data.get("model", "gpt-4o"),
            api_key=llm_data.get("api_key", ""),
            base_url=llm_data.get("base_url", ""),
            temperature=llm_data.get("temperature", 0.3),
            max_tokens=llm_data.get("max_tokens", 4096),
        )

    @property
    def max_chain_length(self) -> int:
        return self._data.get("analysis", {}).get("max_chain_length", 6)

    @property
    def min_confidence(self) -> float:
        return self._data.get("analysis", {}).get("min_confidence", 0.6)

    @property
    def include_low_severity(self) -> bool:
        return self._data.get("analysis", {}).get("include_low_severity", True)

    @property
    def output_format(self) -> str:
        return self._data.get("output", {}).get("format", "markdown")

    @property
    def include_graph(self) -> bool:
        return self._data.get("output", {}).get("include_graph", True)

    @property
    def include_fixes(self) -> bool:
        return self._data.get("output", {}).get("include_fixes", True)

    @classmethod
    def from_file(cls, path: str) -> Config:
        """Load configuration from a YAML file."""
        p = Path(path)
        if not p.exists():
            logger.warning("Config file not found: %s, using defaults", path)
            return cls()
        with open(p, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        # Merge with defaults
        merged = _deep_merge(dict(DEFAULT_CONFIG), data)
        logger.info("Loaded config from %s", path)
        return cls(merged)

    @classmethod
    def from_env(cls) -> Config:
        """Load configuration from environment variables."""
        import os

        data = dict(DEFAULT_CONFIG)
        llm_data = data.get("llm", {})
        if provider := os.environ.get("ACR_LLM_PROVIDER"):
            llm_data["provider"] = provider
        if model := os.environ.get("ACR_LLM_MODEL"):
            llm_data["model"] = model
        if api_key := os.environ.get("ACR_LLM_API_KEY"):
            llm_data["api_key"] = api_key
        if base_url := os.environ.get("ACR_LLM_BASE_URL"):
            llm_data["base_url"] = base_url
        data["llm"] = llm_data
        return cls(data)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Deep merge two dictionaries."""
    result = dict(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result
