"""GitHub App authentication — JWT + installation token management.

Supports two auth modes:
1. GitHub App (production): App ID + private key → JWT → installation token
2. Personal Access Token (development): Direct token auth

When configured as a GitHub App, tokens are automatically refreshed
before expiry (1-hour lifetime, refreshed at 50 minutes).
"""

import time
import logging
from pathlib import Path
from typing import Optional

import jwt
import httpx

log = logging.getLogger("pr-review-bot")

GITHUB_API = "https://api.github.com"

# Token cache
_installation_token: Optional[str] = None
_token_expires_at: float = 0


def _load_private_key(key_path: str) -> str:
    """Load RSA private key from file."""
    path = Path(key_path).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"Private key not found: {path}")
    return path.read_text()


def generate_jwt(app_id: str, private_key: str) -> str:
    """Generate a JWT for GitHub App authentication.

    JWTs are valid for up to 10 minutes. We use 9 minutes
    to avoid clock skew issues.
    """
    now = int(time.time())
    payload = {
        "iat": now - 60,       # Issued at (60s in past for clock skew)
        "exp": now + (9 * 60), # Expires in 9 minutes
        "iss": app_id,         # GitHub App ID
    }
    return jwt.encode(payload, private_key, algorithm="RS256")


async def get_installation_token(app_id: str, private_key: str,
                                  installation_id: int) -> str:
    """Exchange a JWT for an installation access token.

    Installation tokens last 1 hour. We cache and refresh at 50 minutes.
    """
    global _installation_token, _token_expires_at

    # Return cached token if still valid (with 10-min buffer)
    if _installation_token and time.time() < _token_expires_at - 600:
        return _installation_token

    token = generate_jwt(app_id, private_key)

    async with httpx.AsyncClient() as client:
        resp = await client.post(
            f"{GITHUB_API}/app/installations/{installation_id}/access_tokens",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        resp.raise_for_status()
        data = resp.json()

    _installation_token = data["token"]
    # Parse expiry — GitHub returns ISO 8601 format
    # Token lasts 1 hour, but we track actual expiry
    from datetime import datetime
    expires_str = data.get("expires_at", "")
    if expires_str:
        dt = datetime.fromisoformat(expires_str.replace("Z", "+00:00"))
        _token_expires_at = dt.timestamp()
    else:
        _token_expires_at = time.time() + 3600  # Default 1 hour

    log.info("GitHub App installation token refreshed (expires in %.0f min)",
             (_token_expires_at - time.time()) / 60)
    return _installation_token


async def get_token(config: dict, installation_id: Optional[int] = None) -> str:
    """Get the best available auth token.

    Priority:
    1. GitHub App (if app_id + private_key_path configured)
    2. Personal Access Token (fallback)
    3. Empty string (unauthenticated)
    """
    app_id = config.get("app_id")
    key_path = config.get("private_key_path")

    if app_id and key_path:
        try:
            private_key = _load_private_key(key_path)
            if installation_id:
                return await get_installation_token(app_id, private_key, installation_id)
            else:
                # Return JWT directly (for app-level API calls)
                return generate_jwt(app_id, private_key)
        except Exception as e:
            log.error("GitHub App auth failed: %s — falling back to PAT", e)

    # Fallback to PAT
    return config.get("token", "")


def is_app_configured(config: dict) -> bool:
    """Check if GitHub App credentials are configured."""
    return bool(config.get("app_id") and config.get("private_key_path"))
