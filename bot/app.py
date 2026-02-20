"""PR Review Bot — FastAPI webhook receiver.

Listens for GitHub pull_request events and posts automated code reviews.
"""

import json
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles

from .config import CONFIG, DATA_DIR, PROJECT_DIR
from .models import PullRequestEvent, ChangedFile
from .github_api import verify_webhook_signature, get_pr_files, submit_review, filter_files
from .analyzer import analyze_pr

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("pr-review-bot")

app = FastAPI(title="PR Review Bot", version="0.1.0")

LANDING_DIR = PROJECT_DIR / "landing"

# ── Database ──────────────────────────────────────────────────────

DB_PATH = DATA_DIR / "reviews.db"


def init_db():
    """Initialize SQLite database for tracking reviews."""
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repo TEXT NOT NULL,
            pr_number INTEGER NOT NULL,
            head_sha TEXT NOT NULL,
            action TEXT NOT NULL,
            files_reviewed INTEGER DEFAULT 0,
            comments_posted INTEGER DEFAULT 0,
            summary TEXT,
            created_at TEXT NOT NULL,
            status TEXT DEFAULT 'completed'
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS repos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT UNIQUE NOT NULL,
            enabled BOOLEAN DEFAULT 1,
            review_count INTEGER DEFAULT 0,
            added_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def record_review(repo: str, pr_number: int, head_sha: str, action: str,
                   files: int, comments: int, summary: str, status: str = "completed"):
    """Record a completed review in the database."""
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO reviews (repo, pr_number, head_sha, action, files_reviewed, "
        "comments_posted, summary, created_at, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (repo, pr_number, head_sha, action, files, comments, summary,
         datetime.now(timezone.utc).isoformat(), status)
    )
    conn.execute(
        "INSERT INTO repos (full_name, review_count, added_at) VALUES (?, 1, ?) "
        "ON CONFLICT(full_name) DO UPDATE SET review_count = review_count + 1",
        (repo, datetime.now(timezone.utc).isoformat())
    )
    conn.commit()
    conn.close()


def was_already_reviewed(repo: str, pr_number: int, head_sha: str) -> bool:
    """Check if we already reviewed this exact commit."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute(
        "SELECT 1 FROM reviews WHERE repo=? AND pr_number=? AND head_sha=?",
        (repo, pr_number, head_sha)
    )
    result = cur.fetchone() is not None
    conn.close()
    return result


# ── Startup ───────────────────────────────────────────────────────

@app.on_event("startup")
async def startup():
    init_db()
    log.info("PR Review Bot started on %s:%s", CONFIG["host"], CONFIG["port"])
    if not CONFIG.get("token"):
        log.warning("No GITHUB_TOKEN configured — reviews will be read-only (no posting)")


# ── Endpoints ─────────────────────────────────────────────────────

@app.get("/health")
async def health():
    """Health check endpoint."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute("SELECT COUNT(*) FROM reviews")
    total = cur.fetchone()[0]
    cur2 = conn.execute("SELECT COUNT(*) FROM repos")
    repos = cur2.fetchone()[0]
    conn.close()
    return {
        "status": "healthy",
        "version": "0.1.0",
        "reviews_completed": total,
        "repos_tracked": repos,
        "token_configured": bool(CONFIG.get("token")),
    }


@app.get("/stats")
async def stats():
    """Return usage statistics."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute(
        "SELECT repo, COUNT(*), SUM(comments_posted), MAX(created_at) "
        "FROM reviews GROUP BY repo ORDER BY COUNT(*) DESC"
    )
    rows = cur.fetchall()
    conn.close()
    return {
        "repos": [
            {"name": r[0], "reviews": r[1], "comments": r[2], "last_review": r[3]}
            for r in rows
        ]
    }


@app.post("/webhook")
async def webhook(request: Request):
    """Handle GitHub webhook events."""
    # Verify signature
    body = await request.body()
    signature = request.headers.get("X-Hub-Signature-256", "")
    if not verify_webhook_signature(body, signature, CONFIG.get("webhook_secret", "")):
        raise HTTPException(status_code=401, detail="Invalid signature")

    # Check event type
    event_type = request.headers.get("X-GitHub-Event", "")
    if event_type == "ping":
        return {"status": "pong"}

    if event_type != "pull_request":
        return {"status": "ignored", "reason": f"event type '{event_type}' not handled"}

    # Parse payload
    try:
        payload = json.loads(body)
        event = PullRequestEvent(**payload)
    except Exception as e:
        log.error("Failed to parse webhook payload: %s", e)
        raise HTTPException(status_code=400, detail=f"Invalid payload: {e}")

    # Only handle opened and synchronize (new commits pushed)
    if event.action not in ("opened", "synchronize"):
        return {"status": "ignored", "reason": f"action '{event.action}' not handled"}

    repo = event.repository.full_name
    pr_num = event.pull_request.number
    head_sha = event.pull_request.head.sha
    installation_id = event.installation.id if event.installation else None
    log.info("Processing PR #%d on %s (action=%s, sha=%s, install=%s)",
             pr_num, repo, event.action, head_sha[:8], installation_id)

    # Skip if already reviewed this commit
    if was_already_reviewed(repo, pr_num, head_sha):
        log.info("Already reviewed %s PR #%d at %s — skipping", repo, pr_num, head_sha[:8])
        return {"status": "skipped", "reason": "already reviewed this commit"}

    # Fetch and analyze
    try:
        all_files = await get_pr_files(*repo.split("/"), pr_num,
                                       installation_id=installation_id)
        files = filter_files(all_files)
        log.info("Fetched %d files (%d after filtering) for %s PR #%d",
                 len(all_files), len(files), repo, pr_num)

        # Limit files to review
        max_files = CONFIG.get("max_files_per_review", 20)
        if len(files) > max_files:
            files = files[:max_files]
            log.info("Truncated to %d files", max_files)

        max_comments = CONFIG.get("max_comments_per_review", 15)
        comments, summary = analyze_pr(files, max_comments)

        # Post the review
        if CONFIG.get("token") or installation_id:
            owner, repo_name = repo.split("/")
            result = await submit_review(owner, repo_name, pr_num, summary, comments,
                                         installation_id=installation_id)
            log.info("Posted review on %s PR #%d: %d comments", repo, pr_num, len(comments))
        else:
            result = {"note": "dry-run — no token configured"}
            log.info("Dry run (no token): would post %d comments on %s PR #%d",
                     len(comments), repo, pr_num)

        # Record in database
        record_review(repo, pr_num, head_sha, event.action, len(files), len(comments), summary)

        return {
            "status": "reviewed",
            "repo": repo,
            "pr": pr_num,
            "files_reviewed": len(files),
            "comments_posted": len(comments),
            "summary": summary,
        }

    except Exception as e:
        log.error("Error reviewing %s PR #%d: %s", repo, pr_num, e)
        record_review(repo, pr_num, head_sha, event.action, 0, 0, str(e), status="error")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "detail": str(e)}
        )


@app.post("/review")
async def manual_review(request: Request):
    """Manually trigger a review (for testing without webhooks).

    POST /review {"owner": "...", "repo": "...", "pr": 123}
    """
    data = await request.json()
    owner = data.get("owner")
    repo_name = data.get("repo")
    pr_num = data.get("pr")

    if not all([owner, repo_name, pr_num]):
        raise HTTPException(status_code=400, detail="Missing owner, repo, or pr")

    repo = f"{owner}/{repo_name}"
    log.info("Manual review triggered for %s PR #%d", repo, pr_num)

    try:
        all_files = await get_pr_files(owner, repo_name, pr_num)
        files = filter_files(all_files)

        max_comments = CONFIG.get("max_comments_per_review", 15)
        comments, summary = analyze_pr(files, max_comments)

        return {
            "status": "analyzed",
            "repo": repo,
            "pr": pr_num,
            "files_reviewed": len(files),
            "issues_found": len(comments),
            "summary": summary,
            "comments": [
                {"path": c.path, "position": c.position, "body": c.body}
                for c in comments
            ],
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/health")
async def api_health():
    """Alias for /health — used by the landing page."""
    return await health()


@app.get("/")
async def landing():
    """Serve the landing page."""
    index = LANDING_DIR / "index.html"
    if index.exists():
        return FileResponse(index)
    return {"message": "PR Review Bot API", "docs": "/docs"}
