import json
import os
import subprocess
import tempfile
from typing import Optional

import yaml


def run_echidna(
    contract_path: str,
    property_file_path: str,
    config: dict,
    timeout_seconds: int = 120
) -> dict:
    """
    Run Echidna and return parsed output.
    config dict maps to echidna YAML fields.
    """
    config_yaml = {
        "testMode": "property",
        "testLimit": config.get("test_limit", 10000),
        "timeout": timeout_seconds,
        "coverage": True,
        "format": "json",
    }
    if config.get("corpus_dir"):
        config_yaml["corpusDir"] = config["corpus_dir"]

    with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
        yaml.dump(config_yaml, f)
        config_path = f.name

    try:
        cmd = [
            "echidna",
            property_file_path,
            "--contract", config.get("test_contract_name", "EchidnaTest"),
            "--config", config_path,
            "--format", "json"
        ]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds + 30
        )

        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            return {"error": result.stderr, "raw": result.stdout}
    except FileNotFoundError:
        return {"error": "echidna binary not found", "raw": ""}
    except subprocess.TimeoutExpired:
        return {"error": "echidna timed out", "raw": ""}
    finally:
        try:
            os.unlink(config_path)
        except Exception:
            pass


def get_echidna_config_for_risk(risk_score: float, base_config: dict) -> dict:
    """Return Echidna config tuned to the risk score of a function."""
    config = dict(base_config)
    if risk_score > 0.8:
        config["test_limit"] = 50000
        config["timeout"] = 180
    elif risk_score >= 0.5:
        config["test_limit"] = 20000
        config["timeout"] = 120
    else:
        config["test_limit"] = 5000
        config["timeout"] = 60
    return config


def get_echidna_version() -> Optional[str]:
    try:
        result = subprocess.run(
            ["echidna", "--version"],
            capture_output=True, text=True, timeout=10
        )
        return result.stdout.strip()
    except Exception:
        return None
