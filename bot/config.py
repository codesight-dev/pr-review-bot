"""Configuration for the PR Review Bot."""

import os
import json
from pathlib import Path

# Base paths
PROJECT_DIR = Path(__file__).parent.parent
DATA_DIR = PROJECT_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

# GitHub App config (loaded from environment or config file)
CONFIG_FILE = PROJECT_DIR / "config.json"


def load_config() -> dict:
    """Load config from file, with env var overrides."""
    config = {}

    if CONFIG_FILE.exists():
        with open(CONFIG_FILE) as f:
            config = json.load(f)

    # Environment overrides
    env_map = {
        "GITHUB_APP_ID": "app_id",
        "GITHUB_PRIVATE_KEY_PATH": "private_key_path",
        "GITHUB_WEBHOOK_SECRET": "webhook_secret",
        "GITHUB_TOKEN": "token",  # PAT fallback for development
        "BOT_PORT": "port",
        "BOT_HOST": "host",
    }

    for env_key, config_key in env_map.items():
        val = os.environ.get(env_key)
        if val is not None:
            config[config_key] = val

    # Defaults
    config.setdefault("host", "0.0.0.0")
    config.setdefault("port", 8091)
    config.setdefault("webhook_secret", "")
    config.setdefault("token", "")
    config.setdefault("max_files_per_review", 20)
    config.setdefault("max_comments_per_review", 15)
    config.setdefault("ignored_patterns", [
        "*.lock", "*.min.js", "*.min.css", "package-lock.json",
        "yarn.lock", "pnpm-lock.yaml", "*.svg", "*.png", "*.jpg",
    ])

    return config


CONFIG = load_config()
