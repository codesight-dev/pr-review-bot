#!/usr/bin/env python3
"""CodeSight PR Review — GitHub Action entrypoint.

Runs as a standalone script inside GitHub Actions. Reads the PR event,
fetches the diff via the GitHub API, analyzes it with pattern-based rules,
and posts a review with inline comments.

Environment variables (set by action.yml):
  GITHUB_TOKEN       — GitHub token for API access
  GITHUB_EVENT_PATH  — Path to the webhook event JSON (set by Actions runner)
  GITHUB_REPOSITORY  — owner/repo (set by Actions runner)
  SEVERITY_FILTER    — Minimum severity: security, bug, quality (default: quality)
  MAX_COMMENTS       — Max inline comments (default: 15)
  CUSTOM_RULES       — Path to custom rules YAML (optional)
"""

import json
import os
import re
import sys
from pathlib import Path
from typing import Optional

import httpx

# ── Configuration ────────────────────────────────────────────────

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GITHUB_API = "https://api.github.com"
SEVERITY_FILTER = os.environ.get("SEVERITY_FILTER", "quality")
MAX_COMMENTS = int(os.environ.get("MAX_COMMENTS", "15"))
CUSTOM_RULES = os.environ.get("CUSTOM_RULES", "")

SEVERITY_PRIORITY = {"security": 0, "bug": 1, "quality": 2, "style": 3}

# ── Pattern definition ───────────────────────────────────────────

class Pattern:
    __slots__ = ("name", "regex", "message", "severity", "file_glob")

    def __init__(self, name, regex, message, severity, file_glob=None):
        self.name = name
        self.regex = regex
        self.message = message
        self.severity = severity
        self.file_glob = file_glob


# Language extension mapping for YAML rules
LANG_EXTENSIONS = {
    "python": "*.py",
    "javascript": "*.{js,jsx}",
    "typescript": "*.{ts,tsx}",
    "go": "*.go",
    "rust": "*.rs",
    "java": "*.java",
    "php": "*.php",
    "html": "*.html",
    "all": None,
}

CATEGORY_SEVERITY_MAP = {
    "secrets": "security",
    "injection": "security",
    "crypto": "security",
    "config": "security",
    "code_quality": "quality",
}

# ── Built-in patterns ────────────────────────────────────────────

SECURITY_PATTERNS = [
    Pattern("hardcoded_secret",
            r"""(?:password|secret|api[_-]?key|token|auth)\s*[=:]\s*['"][^'"]{8,}['"]""",
            "Possible hardcoded secret or credential. Consider using environment variables.",
            "security"),
    Pattern("sql_injection",
            r"""(?:execute|cursor\.execute|query)\s*\(\s*(?:f['"]|['"].*%s|['"].*\+\s*\w+|['"].*\.format)""",
            "Potential SQL injection — use parameterized queries instead of string formatting.",
            "security"),
    Pattern("eval_usage", r"""\beval\s*\(""",
            "Use of `eval()` is a security risk. Consider safer alternatives.",
            "security"),
    Pattern("shell_injection",
            r"""(?:os\.system|subprocess\.call|subprocess\.run)\s*\(\s*(?:f['"]|['"].*%|.*\+\s*\w+|.*\.format)""",
            "Potential command injection — avoid constructing shell commands from user input.",
            "security"),
    Pattern("insecure_http",
            r"""['"]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)""",
            "Insecure HTTP URL detected. Use HTTPS unless connecting to localhost.",
            "security"),
    Pattern("jwt_none_alg", r"""algorithm\s*=\s*['"]none['"]""",
            "JWT with 'none' algorithm — this disables signature verification.",
            "security"),
    Pattern("cors_wildcard",
            r"""(?:Access-Control-Allow-Origin|allow_origins)\s*[=:]\s*['"]\*['"]""",
            "Wildcard CORS origin allows any website to make requests. Restrict to specific domains.",
            "security"),
    Pattern("debug_mode", r"""(?:DEBUG|debug)\s*=\s*True""",
            "Debug mode enabled — ensure this is not deployed to production.",
            "security"),
    Pattern("innerhtml", r"""\.innerHTML\s*=""",
            "Direct innerHTML assignment — risk of XSS. Use textContent or a sanitizer.",
            "security", "*.{js,ts,jsx,tsx}"),
]

BUG_PATTERNS = [
    Pattern("empty_except", r"""except\s*:\s*(?:pass|\.\.\.)\s*$""",
            "Empty bare except clause — this silently swallows all exceptions.",
            "bug"),
    Pattern("mutable_default",
            r"""def\s+\w+\s*\([^)]*:\s*(?:list|dict|set)\s*=\s*(?:\[\]|\{\}|set\(\))""",
            "Mutable default argument — shared between calls. Use `None` instead.",
            "bug"),
    Pattern("go_ignored_error", r"""[,]\s*_\s*(?::?=)\s*\w+\.\w+\(""",
            "Ignored error return value — handle or document why it's safe to ignore.",
            "bug", "*.go"),
    Pattern("go_http_no_timeout", r"""&http\.Client\s*\{\s*\}""",
            "HTTP client without timeout — set `Timeout` to prevent hanging requests.",
            "bug", "*.go"),
    Pattern("rust_todo_macro", r"""\btodo!\s*\(""",
            "`todo!()` macro will panic at runtime — implement before merge.",
            "bug", "*.rs"),
    Pattern("java_empty_catch", r"""catch\s*\([^)]*\)\s*\{\s*\}""",
            "Empty catch block — at minimum log the exception.",
            "bug", "*.java"),
]

QUALITY_PATTERNS = [
    Pattern("todo_fixme", r"""(?:#|//|/\*)\s*(?:TODO|FIXME|HACK|XXX|BUG)\b""",
            "TODO/FIXME marker found — consider addressing before merge.",
            "quality"),
    Pattern("print_statement", r"""^\+\s*print\s*\(""",
            "Debug `print()` statement — consider using logging or removing.",
            "quality"),
    Pattern("commented_code",
            r"""^\+\s*#\s*(?:def |class |import |from |if |for |while |return |raise )""",
            "Commented-out code — remove dead code rather than commenting it out.",
            "quality"),
    Pattern("magic_number", r"""(?:if|while|for|return|==|!=|<=|>=|<|>)\s+\d{3,}""",
            "Magic number in condition — extract to a named constant.",
            "quality"),
    Pattern("console_log", r"""^\+\s*console\.log\s*\(""",
            "Debug `console.log()` — remove or replace with a proper logger.",
            "quality", "*.{js,ts,jsx,tsx}"),
    Pattern("var_usage", r"""\bvar\s+\w+""",
            "Use `const` or `let` instead of `var`.",
            "quality", "*.{js,ts,jsx,tsx}"),
    Pattern("any_type", r""":\s*any\b""",
            "Using `any` type defeats TypeScript's type safety.",
            "quality", "*.ts"),
    Pattern("go_fmt_errorf", r"""fmt\.Errorf\s*\(.*%[svdx]""",
            "Consider `fmt.Errorf` with `%w` for proper error wrapping.",
            "quality", "*.go"),
    Pattern("rust_unwrap", r"""\.unwrap\(\)""",
            "`.unwrap()` can panic. Consider `.expect()`, `?`, or pattern matching.",
            "quality", "*.rs"),
    Pattern("java_system_out", r"""System\.(out|err)\.print""",
            "Use a logging framework instead of System.out/err.",
            "quality", "*.java"),
    Pattern("java_catch_exception", r"""catch\s*\(\s*Exception\s+""",
            "Catching broad `Exception` — catch specific exception types.",
            "quality", "*.java"),
    Pattern("php_superglobal", r"""\$_(?:GET|POST|REQUEST|COOKIE)\s*\[""",
            "Direct use of superglobals — sanitize and validate input.",
            "security", "*.php"),
    Pattern("php_md5_password", r"""md5\s*\(.*(?:pass|password)""",
            "MD5 is not suitable for password hashing. Use `password_hash()`.",
            "security", "*.php"),
]

# All built-in patterns (used when no YAML rules available)
BUILTIN_PATTERNS = SECURITY_PATTERNS + BUG_PATTERNS + QUALITY_PATTERNS

# Patterns to keep even when YAML rules are loaded (language-specific bugs
# and patterns that YAML doesn't cover)
YAML_EXTRAS = BUG_PATTERNS  # YAML covers security + quality, so only add bug patterns

# ── YAML rules loader ────────────────────────────────────────────

def load_yaml_rules(path: str) -> list[Pattern]:
    """Load rules from a YAML file."""
    if not path or not Path(path).exists():
        return []
    try:
        import yaml
        with open(path) as f:
            data = yaml.safe_load(f)
        patterns = []
        for rule in data.get("rules", []):
            severity = CATEGORY_SEVERITY_MAP.get(rule.get("category", ""), "quality")
            desc = rule.get("description", "")
            rec = rule.get("recommendation", "")
            message = f"{desc} {rec}".strip()
            langs = rule.get("languages", ["all"])
            if "all" in langs:
                file_glob = None
            elif len(langs) == 1:
                file_glob = LANG_EXTENSIONS.get(langs[0])
            else:
                exts = []
                for lang in langs:
                    ext = LANG_EXTENSIONS.get(lang, "")
                    if ext:
                        ext = ext.replace("*.", "").replace("{", "").replace("}", "")
                        exts.extend(ext.split(","))
                file_glob = "*.{" + ",".join(exts) + "}" if len(exts) > 1 else f"*.{exts[0]}" if exts else None
            patterns.append(Pattern(
                name=rule.get("id", "UNKNOWN"),
                regex=rule.get("pattern", ""),
                message=message,
                severity=severity,
                file_glob=file_glob,
            ))
        print(f"::notice::Loaded {len(patterns)} rules from {path}")
        return patterns
    except Exception as e:
        print(f"::warning::Failed to load rules YAML: {e}")
        return []


def get_all_patterns() -> list[Pattern]:
    """Get combined patterns from YAML + non-overlapping built-in rules.

    When YAML rules are loaded, we skip built-in patterns that cover the
    same category (generic security, generic quality) since YAML supersedes them.
    Language-specific built-in patterns (Go, Rust, Java, PHP) and bug patterns
    are always included since YAML doesn't cover those.
    """
    yaml_path = CUSTOM_RULES or str(Path(__file__).parent.parent / "rules.yaml")
    yaml_rules = load_yaml_rules(yaml_path)
    if yaml_rules:
        # YAML rules supersede all built-in security + quality patterns.
        # Only add bug-category patterns (empty except, mutable defaults, etc.)
        # since those aren't in the YAML.
        return yaml_rules + YAML_EXTRAS
    return BUILTIN_PATTERNS

# ── File matching ─────────────────────────────────────────────────

def file_matches_glob(filename: str, glob: Optional[str]) -> bool:
    """Check if a filename matches a simple glob pattern."""
    if glob is None:
        return True
    import fnmatch
    if "{" in glob:
        prefix = glob[:glob.index("{")]
        suffix = glob[glob.index("}") + 1:]
        options = glob[glob.index("{") + 1:glob.index("}")].split(",")
        return any(fnmatch.fnmatch(filename, f"{prefix}{opt}{suffix}") for opt in options)
    return fnmatch.fnmatch(filename, glob)


def is_test_file(filename: str) -> bool:
    """Detect test files to suppress quality-only findings."""
    return any(t in filename.lower() for t in (
        '/test', '/tests', '/spec', '/specs', '_test.', '.test.', '.spec.',
        'test_', 'conftest', 'fixtures',
    ))


def should_skip_file(filename: str) -> bool:
    """Skip binary, lock, and generated files."""
    skip_patterns = [
        "*.lock", "*.min.js", "*.min.css", "package-lock.json",
        "yarn.lock", "pnpm-lock.yaml", "*.svg", "*.png", "*.jpg",
        "*.gif", "*.ico", "*.woff", "*.woff2", "*.ttf", "*.eot",
        "*.map", "*.pb.go", "*_generated.*",
    ]
    import fnmatch
    return any(fnmatch.fnmatch(filename, p) for p in skip_patterns)

# ── Analysis ──────────────────────────────────────────────────────

def parse_diff_positions(patch: str) -> dict[int, str]:
    """Parse unified diff patch -> {position: line_content}."""
    positions = {}
    pos = 0
    for line in patch.split("\n"):
        if line.startswith("@@"):
            pos = 0
            continue
        pos += 1
        if line.startswith("+") or line.startswith(" ") or line.startswith("-"):
            positions[pos] = line
    return positions


def analyze_file(filename: str, patch: str, patterns: list[Pattern],
                 min_severity: int) -> list[dict]:
    """Analyze a single file's diff and return comment dicts."""
    if should_skip_file(filename):
        return []

    comments = []
    positions = parse_diff_positions(patch)
    seen = set()
    test_file = is_test_file(filename)

    for pos, line in positions.items():
        if not line.startswith("+"):
            continue
        for p in patterns:
            if not file_matches_glob(filename, p.file_glob):
                continue
            if test_file and p.severity == "quality":
                continue
            sev_pri = SEVERITY_PRIORITY.get(p.severity, 9)
            if sev_pri > min_severity:
                continue
            if p.name in seen:
                continue
            if re.search(p.regex, line, re.IGNORECASE):
                icon = {"security": "\U0001f512", "bug": "\U0001f41b",
                        "quality": "\U0001f4dd", "style": "\U0001f485"}.get(p.severity, "\U0001f4a1")
                comments.append({
                    "path": filename,
                    "position": pos,
                    "body": f"{icon} **{p.severity.title()}**: {p.message}",
                    "severity_pri": sev_pri,
                })
                seen.add(p.name)
    return comments

# ── GitHub API ────────────────────────────────────────────────────

def github_request(method: str, path: str, **kwargs) -> httpx.Response:
    """Make an authenticated GitHub API request."""
    headers = {
        "Authorization": f"token {GITHUB_TOKEN}",
        "Accept": "application/vnd.github.v3+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    url = f"{GITHUB_API}{path}"
    resp = httpx.request(method, url, headers=headers, timeout=30, **kwargs)
    resp.raise_for_status()
    return resp


def get_pr_files(repo: str, pr_number: int) -> list[dict]:
    """Fetch changed files for a PR."""
    files = []
    page = 1
    while True:
        resp = github_request("GET", f"/repos/{repo}/pulls/{pr_number}/files",
                              params={"per_page": 100, "page": page})
        batch = resp.json()
        if not batch:
            break
        files.extend(batch)
        page += 1
        if len(batch) < 100:
            break
    return files


def submit_review(repo: str, pr_number: int, comments: list[dict], summary: str):
    """Post a PR review with inline comments."""
    review_comments = [{"path": c["path"], "position": c["position"], "body": c["body"]}
                       for c in comments]
    body = {
        "body": summary,
        "event": "COMMENT",
        "comments": review_comments,
    }
    github_request("POST", f"/repos/{repo}/pulls/{pr_number}/reviews", json=body)

# ── Main ──────────────────────────────────────────────────────────

def main():
    # Read event
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if not event_path or not Path(event_path).exists():
        print("::error::GITHUB_EVENT_PATH not set or file missing")
        sys.exit(1)

    with open(event_path) as f:
        event = json.load(f)

    # Only process pull_request events
    pr = event.get("pull_request")
    if not pr:
        print("::notice::Not a pull_request event, skipping")
        return

    action = event.get("action", "")
    if action not in ("opened", "synchronize", "reopened"):
        print(f"::notice::Ignoring PR action '{action}'")
        return

    repo = os.environ.get("GITHUB_REPOSITORY", "")
    pr_number = pr["number"]
    print(f"Reviewing PR #{pr_number} in {repo}")

    # Determine severity filter
    min_severity = SEVERITY_PRIORITY.get(SEVERITY_FILTER, 2)

    # Load patterns
    patterns = get_all_patterns()
    print(f"Loaded {len(patterns)} detection rules")

    # Fetch changed files
    files = get_pr_files(repo, pr_number)
    print(f"Fetched {len(files)} changed files")

    # Analyze
    all_comments = []
    for f_data in files:
        patch = f_data.get("patch")
        if not patch or f_data.get("status") == "removed":
            continue
        comments = analyze_file(f_data["filename"], patch, patterns, min_severity)
        all_comments.extend(comments)

    # Sort by severity priority and trim
    all_comments.sort(key=lambda c: c["severity_pri"])
    all_comments = all_comments[:MAX_COMMENTS]

    # Build summary
    stats = {"security": 0, "bug": 0, "quality": 0, "style": 0}
    for c in all_comments:
        for sev in stats:
            if sev.title() in c["body"]:
                stats[sev] += 1
                break

    total = sum(stats.values())
    if total == 0:
        summary = "\u2705 **CodeSight** found no issues — this PR looks clean!"
        print(summary)
        # Set output for other steps
        print("::set-output name=findings::0")
        return

    parts = []
    if stats["security"]:
        parts.append(f"\U0001f512 {stats['security']} security")
    if stats["bug"]:
        parts.append(f"\U0001f41b {stats['bug']} potential bug(s)")
    if stats["quality"]:
        parts.append(f"\U0001f4dd {stats['quality']} code quality")
    summary = f"**CodeSight** found {total} issue(s): {', '.join(parts)}\n\nSee inline comments for details."

    # Submit review
    try:
        submit_review(repo, pr_number, all_comments, summary)
        print(f"Posted review with {len(all_comments)} comments")
    except httpx.HTTPStatusError as e:
        print(f"::error::Failed to submit review: {e.response.status_code} {e.response.text}")
        sys.exit(1)

    print(f"::set-output name=findings::{total}")

    # Fail the check if security issues found (optional)
    if stats["security"] > 0:
        print(f"::warning::{stats['security']} security issue(s) detected")


if __name__ == "__main__":
    main()
