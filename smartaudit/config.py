import os
from pathlib import Path
from typing import Any

import yaml

CONFIG_PATH = Path.home() / ".smartaudit" / "config.yaml"

DEFAULT_CONFIG = {
    "llm": {
        "provider": "anthropic",
        "model": "claude-sonnet-4-20250514",
        "max_tokens": 4096,
    },
    "echidna": {
        "default_test_limit": 10000,
        "default_timeout": 120,
        "high_risk_test_limit": 50000,
        "high_risk_timeout": 180,
    },
    "slither": {
        "exclude_informational": False,
        "exclude_optimization": True,
    },
    "output": {
        "default_format": "both",
        "include_suppressed": True,
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    result = dict(base)
    for k, v in override.items():
        if k in result and isinstance(result[k], dict) and isinstance(v, dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = v
    return result


def load_config() -> dict:
    """Load config from ~/.smartaudit/config.yaml, creating it with defaults on first run."""
    if not CONFIG_PATH.exists():
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(CONFIG_PATH, "w") as f:
            yaml.dump(DEFAULT_CONFIG, f, default_flow_style=False)
        return dict(DEFAULT_CONFIG)

    with open(CONFIG_PATH) as f:
        user_config = yaml.safe_load(f) or {}

    return _deep_merge(DEFAULT_CONFIG, user_config)


def get_api_key(config: dict) -> str:
    """Get Anthropic API key from env or config."""
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not key:
        key = config.get("llm", {}).get("api_key", "")
    return key
