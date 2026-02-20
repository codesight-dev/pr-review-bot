"""GitHub REST API client for the PR Review Bot."""

import hmac
import hashlib
import httpx
from typing import Optional

from .config import CONFIG
from .models import ChangedFile, ReviewComment
from .github_auth import get_token, is_app_configured


GITHUB_API = "https://api.github.com"


def verify_webhook_signature(payload: bytes, signature: str, secret: str) -> bool:
    """Verify GitHub webhook HMAC-SHA256 signature."""
    if not secret:
        return True  # No secret configured — skip verification (dev mode)
    if not signature:
        return False

    expected = "sha256=" + hmac.new(
        secret.encode(), payload, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


async def _headers(token: Optional[str] = None, installation_id: Optional[int] = None) -> dict:
    """Build request headers with auth."""
    if token:
        tok = token
    else:
        tok = await get_token(CONFIG, installation_id)
    h = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


async def get_pr_files(owner: str, repo: str, pr_number: int,
                       installation_id: Optional[int] = None) -> list[ChangedFile]:
    """Fetch the list of changed files in a PR."""
    url = f"{GITHUB_API}/repos/{owner}/{repo}/pulls/{pr_number}/files"
    files = []
    headers = await _headers(installation_id=installation_id)

    async with httpx.AsyncClient() as client:
        page = 1
        while True:
            resp = await client.get(
                url, headers=headers,
                params={"per_page": 100, "page": page}
            )
            resp.raise_for_status()
            data = resp.json()
            if not data:
                break
            for f in data:
                files.append(ChangedFile(
                    filename=f["filename"],
                    status=f["status"],
                    patch=f.get("patch"),
                    additions=f.get("additions", 0),
                    deletions=f.get("deletions", 0),
                    changes=f.get("changes", 0),
                ))
            if len(data) < 100:
                break
            page += 1

    return files


async def submit_review(
    owner: str,
    repo: str,
    pr_number: int,
    body: str,
    comments: list[ReviewComment],
    event: str = "COMMENT",
    installation_id: Optional[int] = None,
) -> dict:
    """Submit a PR review with inline comments."""
    url = f"{GITHUB_API}/repos/{owner}/{repo}/pulls/{pr_number}/reviews"
    headers = await _headers(installation_id=installation_id)

    payload = {
        "body": body,
        "event": event,
        "comments": [
            {"path": c.path, "position": c.position, "body": c.body}
            for c in comments
        ],
    }

    async with httpx.AsyncClient() as client:
        resp = await client.post(url, headers=headers, json=payload)
        resp.raise_for_status()
        return resp.json()


async def post_comment(owner: str, repo: str, pr_number: int, body: str,
                       installation_id: Optional[int] = None) -> dict:
    """Post a general comment on a PR (not a review)."""
    url = f"{GITHUB_API}/repos/{owner}/{repo}/issues/{pr_number}/comments"
    headers = await _headers(installation_id=installation_id)

    async with httpx.AsyncClient() as client:
        resp = await client.post(url, headers=headers, json={"body": body})
        resp.raise_for_status()
        return resp.json()


def filter_files(files: list[ChangedFile]) -> list[ChangedFile]:
    """Filter out ignored file patterns (lock files, images, etc.)."""
    import fnmatch
    ignored = CONFIG.get("ignored_patterns", [])

    def should_review(f: ChangedFile) -> bool:
        for pattern in ignored:
            if fnmatch.fnmatch(f.filename, pattern):
                return False
        return True

    return [f for f in files if should_review(f)]
