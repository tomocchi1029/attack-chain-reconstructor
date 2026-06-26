"""Tests for config module."""

import os
from unittest.mock import patch

from attack_chain_reconstructor.config import Config, _deep_merge


def test_default_config():
    cfg = Config()
    assert cfg.max_chain_length == 6
    assert cfg.min_confidence == 0.6
    assert cfg.include_low_severity is True
    assert cfg.output_format == "markdown"
    assert cfg.include_graph is True


def test_config_from_file(tmp_path):
    import yaml

    config_data = {
        "llm": {"provider": "anthropic", "model": "claude-3"},
        "analysis": {"max_chain_length": 10, "min_confidence": 0.8},
    }
    p = tmp_path / ".acr.yml"
    p.write_text(yaml.dump(config_data))

    cfg = Config.from_file(str(p))
    assert cfg.max_chain_length == 10
    assert cfg.min_confidence == 0.8
    assert cfg.llm_config.provider == "anthropic"
    assert cfg.llm_config.model == "claude-3"


def test_config_file_not_found():
    cfg = Config.from_file("nonexistent.yml")
    assert cfg.max_chain_length == 6  # defaults


def test_config_from_env():
    with patch.dict(os.environ, {"ACR_LLM_PROVIDER": "glm", "ACR_LLM_MODEL": "glm-4.6"}):
        cfg = Config.from_env()
        assert cfg.llm_config.provider == "glm"
        assert cfg.llm_config.model == "glm-4.6"


def test_deep_merge():
    base = {"a": 1, "b": {"c": 2, "d": 3}}
    override = {"b": {"c": 10}, "e": 5}
    result = _deep_merge(base, override)
    assert result == {"a": 1, "b": {"c": 10, "d": 3}, "e": 5}
