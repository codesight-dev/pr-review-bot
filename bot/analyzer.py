"""Code analysis engine — pattern-based review of PR diffs.

Detects security issues, code quality problems, and common bugs
by analyzing the patch content of changed files.

Loads rules from shared YAML (rules.yaml) when available, falls back
to hardcoded patterns.
"""

import re
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .models import ChangedFile, ReviewComment

log = logging.getLogger("pr-review-bot")

RULES_YAML = Path(__file__).parent.parent / "rules.yaml"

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
    "all": None,  # matches everything
}

# Map YAML categories to display severities
CATEGORY_SEVERITY_MAP = {
    "secrets": "security",
    "injection": "security",
    "crypto": "security",
    "config": "security",
    "code_quality": "quality",
}


@dataclass
class Pattern:
    name: str
    regex: str
    message: str
    severity: str  # "security", "bug", "quality", "style"
    file_glob: Optional[str] = None  # restrict to file patterns


def load_yaml_rules() -> list[Pattern]:
    """Load rules from shared YAML file."""
    if not RULES_YAML.exists():
        log.info("No rules.yaml found, using hardcoded patterns only")
        return []

    try:
        import yaml
        with open(RULES_YAML) as f:
            data = yaml.safe_load(f)

        patterns = []
        for rule in data.get("rules", []):
            rule_id = rule.get("id", "UNKNOWN")
            severity = CATEGORY_SEVERITY_MAP.get(rule.get("category", ""), "quality")
            title = rule.get("title", "")
            desc = rule.get("description", "")
            rec = rule.get("recommendation", "")
            message = f"{desc} {rec}".strip()

            # Determine file glob from languages
            langs = rule.get("languages", ["all"])
            if "all" in langs:
                file_glob = None
            elif len(langs) == 1:
                file_glob = LANG_EXTENSIONS.get(langs[0])
            else:
                # Multiple languages — create a combined glob
                exts = []
                for lang in langs:
                    ext = LANG_EXTENSIONS.get(lang, "")
                    if ext:
                        # Extract extensions from glob patterns
                        ext = ext.replace("*.", "").replace("{", "").replace("}", "")
                        exts.extend(ext.split(","))
                if exts:
                    file_glob = "*.{" + ",".join(exts) + "}" if len(exts) > 1 else f"*.{exts[0]}"
                else:
                    file_glob = None

            patterns.append(Pattern(
                name=rule_id,
                regex=rule.get("pattern", ""),
                message=message,
                severity=severity,
                file_glob=file_glob,
            ))

        log.info("Loaded %d rules from rules.yaml", len(patterns))
        return patterns

    except Exception as e:
        log.error("Failed to load rules.yaml: %s", e)
        return []


# ── Security patterns ─────────────────────────────────────────────

SECURITY_PATTERNS = [
    Pattern(
        "hardcoded_secret",
        r"""(?:password|secret|api[_-]?key|token|auth)\s*[=:]\s*['"][^'"]{8,}['"]""",
        "Possible hardcoded secret or credential. Consider using environment variables.",
        "security",
    ),
    Pattern(
        "sql_injection",
        r"""(?:execute|cursor\.execute|query)\s*\(\s*(?:f['"]|['"].*%s|['"].*\+\s*\w+|['"].*\.format)""",
        "Potential SQL injection — use parameterized queries instead of string formatting.",
        "security",
    ),
    Pattern(
        "eval_usage",
        r"""\beval\s*\(""",
        "Use of `eval()` is a security risk. Consider safer alternatives.",
        "security",
    ),
    Pattern(
        "shell_injection",
        r"""(?:os\.system|subprocess\.call|subprocess\.run)\s*\(\s*(?:f['"]|['"].*%|.*\+\s*\w+|.*\.format)""",
        "Potential command injection — avoid constructing shell commands from user input.",
        "security",
    ),
    Pattern(
        "insecure_http",
        r"""['"]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)""",
        "Insecure HTTP URL detected. Use HTTPS unless connecting to localhost.",
        "security",
    ),
    Pattern(
        "jwt_none_alg",
        r"""algorithm\s*=\s*['"]none['"]""",
        "JWT with 'none' algorithm — this disables signature verification.",
        "security",
    ),
    Pattern(
        "cors_wildcard",
        r"""(?:Access-Control-Allow-Origin|allow_origins)\s*[=:]\s*['"]\*['"]""",
        "Wildcard CORS origin allows any website to make requests. Restrict to specific domains.",
        "security",
    ),
    Pattern(
        "debug_mode",
        r"""(?:DEBUG|debug)\s*=\s*True""",
        "Debug mode enabled — ensure this is not deployed to production.",
        "security",
    ),
]

# ── Bug patterns ──────────────────────────────────────────────────

BUG_PATTERNS = [
    Pattern(
        "todo_fixme",
        r"""(?:#|//|/\*)\s*(?:TODO|FIXME|HACK|XXX|BUG)\b""",
        "TODO/FIXME marker found — consider addressing before merge.",
        "quality",
    ),
    Pattern(
        "empty_except",
        r"""except\s*:\s*(?:pass|\.\.\.)\s*$""",
        "Empty bare except clause — this silently swallows all exceptions including KeyboardInterrupt.",
        "bug",
    ),
    Pattern(
        "mutable_default",
        r"""def\s+\w+\s*\([^)]*:\s*(?:list|dict|set)\s*=\s*(?:\[\]|\{\}|set\(\))""",
        "Mutable default argument — this is shared between calls. Use `None` and create inside the function.",
        "bug",
    ),
    Pattern(
        "print_statement",
        r"""^\+\s*print\s*\(""",
        "Debug `print()` statement — consider using logging or removing before merge.",
        "quality",
    ),
    Pattern(
        "commented_code",
        r"""^\+\s*#\s*(?:def |class |import |from |if |for |while |return |raise )""",
        "Commented-out code — remove dead code rather than commenting it out.",
        "quality",
    ),
    Pattern(
        "magic_number",
        r"""(?:if|while|for|return|==|!=|<=|>=|<|>)\s+\d{3,}""",
        "Magic number in condition — consider extracting to a named constant.",
        "quality",
    ),
]

# ── JavaScript/TypeScript specific ────────────────────────────────

JS_PATTERNS = [
    Pattern(
        "console_log",
        r"""^\+\s*console\.log\s*\(""",
        "Debug `console.log()` — remove or replace with a proper logger.",
        "quality",
        "*.{js,ts,jsx,tsx}",
    ),
    Pattern(
        "var_usage",
        r"""\bvar\s+\w+""",
        "Use `const` or `let` instead of `var` — `var` has function scope which causes subtle bugs.",
        "quality",
        "*.{js,ts,jsx,tsx}",
    ),
    Pattern(
        "any_type",
        r""":\s*any\b""",
        "Using `any` type defeats TypeScript's type safety. Consider a more specific type.",
        "quality",
        "*.ts",
    ),
    Pattern(
        "innerhtml",
        r"""\.innerHTML\s*=""",
        "Direct innerHTML assignment — risk of XSS. Use textContent or a sanitizer.",
        "security",
        "*.{js,ts,jsx,tsx}",
    ),
]

# ── Go specific ───────────────────────────────────────────────────

GO_PATTERNS = [
    Pattern(
        "go_fmt_errorf",
        r"""fmt\.Errorf\s*\(.*%[svdx]""",
        "Consider using `fmt.Errorf` with `%w` to wrap errors for proper error chain support.",
        "quality",
        "*.go",
    ),
    Pattern(
        "go_ignored_error",
        r"""[,]\s*_\s*(?::?=)\s*\w+\.\w+\(""",
        "Ignored error return value — handle or explicitly document why it's safe to ignore.",
        "bug",
        "*.go",
    ),
    Pattern(
        "go_sql_injection",
        r"""(?:Query|Exec)\s*\(\s*(?:fmt\.Sprintf|.*\+\s*\w+)""",
        "Potential SQL injection — use parameterized queries with `?` placeholders.",
        "security",
        "*.go",
    ),
    Pattern(
        "go_http_no_timeout",
        r"""&http\.Client\s*\{\s*\}""",
        "HTTP client without timeout — set `Timeout` to prevent hanging requests.",
        "bug",
        "*.go",
    ),
]

# ── Rust specific ─────────────────────────────────────────────────

RUST_PATTERNS = [
    Pattern(
        "rust_unwrap",
        r"""\.unwrap\(\)""",
        "Use of `.unwrap()` can panic at runtime. Consider `.expect()`, `?`, or pattern matching.",
        "quality",
        "*.rs",
    ),
    Pattern(
        "rust_unsafe",
        r"""\bunsafe\s*\{""",
        "Unsafe block — ensure memory safety invariants are documented and correct.",
        "security",
        "*.rs",
    ),
    Pattern(
        "rust_todo_macro",
        r"""\btodo!\s*\(""",
        "`todo!()` macro will panic at runtime — implement before merge.",
        "bug",
        "*.rs",
    ),
    Pattern(
        "rust_format_injection",
        r"""format!\s*\(\s*\w+""",
        "Dynamic format string — if from user input, this could cause panics.",
        "security",
        "*.rs",
    ),
]

# ── Java specific ─────────────────────────────────────────────────

JAVA_PATTERNS = [
    Pattern(
        "java_system_out",
        r"""System\.(out|err)\.print""",
        "Use a logging framework (SLF4J, Log4j) instead of System.out/err.",
        "quality",
        "*.java",
    ),
    Pattern(
        "java_catch_exception",
        r"""catch\s*\(\s*Exception\s+""",
        "Catching broad `Exception` — catch specific exception types.",
        "quality",
        "*.java",
    ),
    Pattern(
        "java_sql_concat",
        r"""(?:Statement|prepareStatement)\s*\(.*\+""",
        "SQL string concatenation — use PreparedStatement with `?` parameters.",
        "security",
        "*.java",
    ),
    Pattern(
        "java_empty_catch",
        r"""catch\s*\([^)]*\)\s*\{\s*\}""",
        "Empty catch block — at minimum log the exception.",
        "bug",
        "*.java",
    ),
]

# ── PHP specific ──────────────────────────────────────────────────

PHP_PATTERNS = [
    Pattern(
        "php_superglobal_direct",
        r"""\$_(?:GET|POST|REQUEST|COOKIE)\s*\[""",
        "Direct use of superglobals — sanitize and validate input before use.",
        "security",
        "*.php",
    ),
    Pattern(
        "php_eval",
        r"""\beval\s*\(""",
        "Use of `eval()` is a code injection risk. Find a safer alternative.",
        "security",
        "*.php",
    ),
    Pattern(
        "php_md5_password",
        r"""md5\s*\(.*(?:pass|password)""",
        "MD5 is not suitable for password hashing. Use `password_hash()` with bcrypt.",
        "security",
        "*.php",
    ),
]

# Bot-specific patterns not in the shared YAML (language-specific quality rules)
BOT_ONLY_PATTERNS = (
    BUG_PATTERNS + GO_PATTERNS + RUST_PATTERNS + JAVA_PATTERNS + PHP_PATTERNS
)

# Load shared YAML rules + bot-specific extras
_yaml_rules = load_yaml_rules()
if _yaml_rules:
    # YAML rules replace SECURITY_PATTERNS and JS_PATTERNS (which overlap)
    ALL_PATTERNS = _yaml_rules + BOT_ONLY_PATTERNS
else:
    # Fallback to all hardcoded patterns
    ALL_PATTERNS = (
        SECURITY_PATTERNS + BUG_PATTERNS + JS_PATTERNS +
        GO_PATTERNS + RUST_PATTERNS + JAVA_PATTERNS + PHP_PATTERNS
    )


def _file_matches_glob(filename: str, glob: Optional[str]) -> bool:
    """Check if a filename matches a simple glob pattern."""
    if glob is None:
        return True

    import fnmatch
    # Handle {a,b,c} glob syntax
    if "{" in glob:
        prefix = glob[:glob.index("{")]
        suffix = glob[glob.index("}") + 1:]
        options = glob[glob.index("{") + 1:glob.index("}")].split(",")
        return any(fnmatch.fnmatch(filename, f"{prefix}{opt}{suffix}") for opt in options)

    return fnmatch.fnmatch(filename, glob)


def _parse_diff_positions(patch: str) -> dict[int, str]:
    """Parse a unified diff patch and return {position: line_content}.

    Position is 1-indexed from the start of the diff hunk,
    counting only added lines for comment placement.
    """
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


def analyze_file(file: ChangedFile) -> list[ReviewComment]:
    """Analyze a single changed file and return review comments."""
    if file.patch is None or file.status == "deleted":
        return []

    comments = []
    positions = _parse_diff_positions(file.patch)
    seen_patterns = set()  # avoid duplicate pattern matches per file

    # Detect test files — suppress quality-only findings there
    is_test = any(t in file.filename.lower() for t in (
        '/test', '/tests', '/spec', '/specs', '_test.', '.test.', '.spec.',
        'test_', 'conftest', 'fixtures',
    ))

    for pos, line_content in positions.items():
        # Only check added/modified lines (start with +)
        if not line_content.startswith("+"):
            continue

        for pattern in ALL_PATTERNS:
            # Skip if pattern is file-type restricted and doesn't match
            if not _file_matches_glob(file.filename, pattern.file_glob):
                continue

            # Skip quality findings in test files (too noisy)
            if is_test and pattern.severity == "quality":
                continue

            # Skip if we already reported this pattern in this file
            if pattern.name in seen_patterns:
                continue

            if re.search(pattern.regex, line_content, re.IGNORECASE):
                severity_icon = {
                    "security": "🔒",
                    "bug": "🐛",
                    "quality": "📝",
                    "style": "💅",
                }.get(pattern.severity, "💡")

                comments.append(ReviewComment(
                    path=file.filename,
                    position=pos,
                    body=f"{severity_icon} **{pattern.severity.title()}**: {pattern.message}",
                ))
                seen_patterns.add(pattern.name)

    return comments


def analyze_pr(files: list[ChangedFile], max_comments: int = 15) -> tuple[list[ReviewComment], str]:
    """Analyze all files in a PR and return comments + summary.

    Returns:
        (comments, summary_body) — inline comments and an overall review summary
    """
    all_comments = []
    stats = {"security": 0, "bug": 0, "quality": 0, "style": 0}

    for file in files:
        file_comments = analyze_file(file)
        all_comments.extend(file_comments)
        for c in file_comments:
            # Extract severity from the comment body
            for sev in stats:
                if sev.title() in c.body:
                    stats[sev] += 1
                    break

    # Trim to max comments (prioritize security > bug > quality > style)
    priority = {"security": 0, "bug": 1, "quality": 2, "style": 3}
    all_comments.sort(key=lambda c: next(
        (priority.get(s, 9) for s in priority if s.title() in c.body), 9
    ))
    all_comments = all_comments[:max_comments]

    # Build summary
    total = sum(stats.values())
    if total == 0:
        summary = "✅ **No issues detected** — this PR looks clean. Nice work!"
    else:
        parts = []
        if stats["security"]:
            parts.append(f"🔒 {stats['security']} security")
        if stats["bug"]:
            parts.append(f"🐛 {stats['bug']} potential bug(s)")
        if stats["quality"]:
            parts.append(f"📝 {stats['quality']} code quality")
        if stats["style"]:
            parts.append(f"💅 {stats['style']} style")
        summary = f"**PR Review Bot** found {total} issue(s): {', '.join(parts)}\n\nSee inline comments for details."

    return all_comments, summary
