#!/usr/bin/env python3
"""CodeSight CLI — local code scanner.

Scans files and directories for security issues, bugs, and code quality
problems using the same pattern engine as the CodeSight PR Review Action.

Usage:
    codesight scan [paths...]           # Scan files/dirs (default: current dir)
    codesight scan -s security          # Only security issues
    codesight scan -f json              # JSON output
    codesight scan --rules rules.yaml   # Custom rules

Exit codes: 0 = clean, 1 = issues found, 2 = error
"""

import argparse
import fnmatch
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


# ── Pattern definition ───────────────────────────────────────────

@dataclass
class Pattern:
    name: str
    regex: str
    message: str
    severity: str
    file_glob: Optional[str] = None


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    message: str
    source: str  # the offending line content


# ── Built-in patterns ────────────────────────────────────────────

SECURITY_PATTERNS = [
    Pattern("hardcoded_secret",
            r"""(?:password|secret|api[_-]?key|token|auth)\s*[=:]\s*['"][^'"]{8,}['"]""",
            "Possible hardcoded secret or credential. Use environment variables.",
            "security"),
    Pattern("sql_injection",
            r"""(?:execute|cursor\.execute|query)\s*\(\s*(?:f['"]|['"].*%s|['"].*\+\s*\w+|['"].*\.format)""",
            "Potential SQL injection — use parameterized queries.",
            "security"),
    Pattern("eval_usage", r"""\beval\s*\(""",
            "Use of `eval()` is a security risk. Consider safer alternatives.",
            "security"),
    Pattern("shell_injection",
            r"""(?:os\.system|subprocess\.call|subprocess\.run)\s*\(\s*(?:f['"]|['"].*%|.*\+\s*\w+|.*\.format)""",
            "Potential command injection — avoid shell commands from user input.",
            "security"),
    Pattern("insecure_http",
            r"""['"]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)""",
            "Insecure HTTP URL. Use HTTPS unless connecting to localhost.",
            "security"),
    Pattern("jwt_none_alg", r"""algorithm\s*=\s*['"]none['"]""",
            "JWT with 'none' algorithm disables signature verification.",
            "security"),
    Pattern("cors_wildcard",
            r"""(?:Access-Control-Allow-Origin|allow_origins)\s*[=:]\s*['"]\*['"]""",
            "Wildcard CORS allows any website to make requests.",
            "security"),
    Pattern("debug_mode", r"""(?:DEBUG|debug)\s*=\s*True""",
            "Debug mode enabled — ensure this is disabled in production.",
            "security"),
    Pattern("innerhtml", r"""\.innerHTML\s*=""",
            "Direct innerHTML assignment — XSS risk. Use textContent or sanitizer.",
            "security", "*.{js,ts,jsx,tsx}"),
]

BUG_PATTERNS = [
    Pattern("empty_except", r"""except\s*:\s*(?:pass|\.\.\.)\s*$""",
            "Empty bare except silently swallows all exceptions.",
            "bug"),
    Pattern("mutable_default",
            r"""def\s+\w+\s*\([^)]*:\s*(?:list|dict|set)\s*=\s*(?:\[\]|\{\}|set\(\))""",
            "Mutable default argument — shared between calls. Use None.",
            "bug"),
    Pattern("go_ignored_error", r"""[,]\s*_\s*(?::?=)\s*\w+\.\w+\(""",
            "Ignored error return — handle or document why it's safe.",
            "bug", "*.go"),
    Pattern("go_http_no_timeout", r"""&http\.Client\s*\{\s*\}""",
            "HTTP client without timeout — set Timeout to prevent hangs.",
            "bug", "*.go"),
    Pattern("rust_todo_macro", r"""\btodo!\s*\(""",
            "todo!() macro will panic at runtime — implement before shipping.",
            "bug", "*.rs"),
    Pattern("java_empty_catch", r"""catch\s*\([^)]*\)\s*\{\s*\}""",
            "Empty catch block — at minimum log the exception.",
            "bug", "*.java"),
]

QUALITY_PATTERNS = [
    Pattern("todo_fixme", r"""(?:#|//|/\*)\s*(?:TODO|FIXME|HACK|XXX|BUG)\b""",
            "TODO/FIXME marker — consider addressing before shipping.",
            "quality"),
    Pattern("print_statement", r"""^\s*print\s*\(""",
            "Debug print() statement — use logging or remove.",
            "quality"),
    Pattern("commented_code",
            r"""^\s*#\s*(?:def |class |import |from |if |for |while |return |raise )""",
            "Commented-out code — remove dead code.",
            "quality"),
    Pattern("magic_number", r"""(?:if|while|for|return|==|!=|<=|>=|<|>)\s+\d{3,}""",
            "Magic number — extract to a named constant.",
            "quality"),
    Pattern("console_log", r"""^\s*console\.log\s*\(""",
            "Debug console.log() — remove or use a proper logger.",
            "quality", "*.{js,ts,jsx,tsx}"),
    Pattern("var_usage", r"""\bvar\s+\w+""",
            "Use const or let instead of var.",
            "quality", "*.{js,ts,jsx,tsx}"),
    Pattern("any_type", r""":\s*any\b""",
            "Using `any` type defeats TypeScript's type safety.",
            "quality", "*.ts"),
    Pattern("go_fmt_errorf", r"""fmt\.Errorf\s*\(.*%[svdx]""",
            "Use %w in fmt.Errorf for proper error wrapping.",
            "quality", "*.go"),
    Pattern("rust_unwrap", r"""\.unwrap\(\)""",
            ".unwrap() can panic. Use .expect(), ?, or pattern matching.",
            "quality", "*.rs"),
    Pattern("java_system_out", r"""System\.(out|err)\.print""",
            "Use a logging framework instead of System.out/err.",
            "quality", "*.java"),
    Pattern("java_catch_exception", r"""catch\s*\(\s*Exception\s+""",
            "Catching broad Exception — catch specific types.",
            "quality", "*.java"),
    Pattern("php_superglobal", r"""\$_(?:GET|POST|REQUEST|COOKIE)\s*\[""",
            "Direct superglobal use — sanitize and validate input.",
            "security", "*.php"),
    Pattern("php_md5_password", r"""md5\s*\(.*(?:pass|password)""",
            "MD5 not suitable for passwords. Use password_hash().",
            "security", "*.php"),
]

BUILTIN_PATTERNS = SECURITY_PATTERNS + BUG_PATTERNS + QUALITY_PATTERNS

# ── YAML rules loader ────────────────────────────────────────────

LANG_EXTENSIONS = {
    "python": "*.py", "javascript": "*.{js,jsx}", "typescript": "*.{ts,tsx}",
    "go": "*.go", "rust": "*.rs", "java": "*.java", "php": "*.php",
    "html": "*.html", "all": None,
}

CATEGORY_SEVERITY_MAP = {
    "secrets": "security", "injection": "security",
    "crypto": "security", "config": "security", "code_quality": "quality",
}


def load_yaml_rules(path: str) -> list[Pattern]:
    if not path or not Path(path).exists():
        return []
    try:
        import yaml
        with open(path) as f:
            data = yaml.safe_load(f)
        patterns = []
        for rule in data.get("rules", []):
            severity = CATEGORY_SEVERITY_MAP.get(rule.get("category", ""), "quality")
            message = f"{rule.get('description', '')} {rule.get('recommendation', '')}".strip()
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
                name=rule.get("id", "UNKNOWN"), regex=rule.get("pattern", ""),
                message=message, severity=severity, file_glob=file_glob,
            ))
        return patterns
    except Exception:
        return []


def get_patterns(rules_file: Optional[str]) -> list[Pattern]:
    yaml_path = rules_file or ""
    yaml_rules = load_yaml_rules(yaml_path)
    if yaml_rules:
        return yaml_rules + BUG_PATTERNS
    return BUILTIN_PATTERNS


# ── File matching ─────────────────────────────────────────────────

SEVERITY_PRIORITY = {"security": 0, "bug": 1, "quality": 2, "style": 3}

SKIP_PATTERNS = [
    "*.lock", "*.min.js", "*.min.css", "package-lock.json", "yarn.lock",
    "pnpm-lock.yaml", "*.svg", "*.png", "*.jpg", "*.gif", "*.ico",
    "*.woff", "*.woff2", "*.ttf", "*.eot", "*.map", "*.pb.go",
    "*_generated.*", "*.pyc", "*.class", "*.o", "*.so", "*.dylib",
    "*.exe", "*.dll", "*.bin", "*.dat", "*.db", "*.sqlite",
]

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env",
    ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
    ".next", ".nuxt", "target", "vendor", ".idea", ".vscode",
}

CODE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".java",
    ".php", ".rb", ".c", ".cpp", ".h", ".hpp", ".cs", ".swift",
    ".kt", ".scala", ".html", ".css", ".scss", ".sh", ".bash",
    ".yaml", ".yml", ".toml", ".cfg", ".ini", ".conf",
}


def should_skip_file(filepath: str) -> bool:
    return any(fnmatch.fnmatch(os.path.basename(filepath), p) for p in SKIP_PATTERNS)


def is_code_file(filepath: str) -> bool:
    return Path(filepath).suffix.lower() in CODE_EXTENSIONS


def is_test_file(filepath: str) -> bool:
    parts = Path(filepath).parts
    basename = os.path.basename(filepath).lower()
    # Check directory components for test directories
    dir_markers = {'test', 'tests', 'spec', 'specs', '__tests__', 'fixtures'}
    if any(p.lower() in dir_markers for p in parts):
        return True
    # Check filename patterns
    return any(t in basename for t in ('_test.', '.test.', '.spec.', 'test_', 'conftest'))


def file_matches_glob(filename: str, glob: Optional[str]) -> bool:
    if glob is None:
        return True
    if "{" in glob:
        prefix = glob[:glob.index("{")]
        suffix = glob[glob.index("}") + 1:]
        options = glob[glob.index("{") + 1:glob.index("}")].split(",")
        return any(fnmatch.fnmatch(filename, f"{prefix}{opt}{suffix}") for opt in options)
    return fnmatch.fnmatch(filename, glob)


# ── Scanner ───────────────────────────────────────────────────────

def collect_files(paths: list[str]) -> list[str]:
    """Recursively collect code files from paths."""
    files = []
    for p in paths:
        path = Path(p)
        if path.is_file():
            if is_code_file(str(path)) and not should_skip_file(str(path)):
                files.append(str(path))
        elif path.is_dir():
            for root, dirs, filenames in os.walk(path):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for fname in filenames:
                    fpath = os.path.join(root, fname)
                    if is_code_file(fpath) and not should_skip_file(fpath):
                        files.append(fpath)
    return sorted(files)


def scan_file(filepath: str, patterns: list[Pattern], min_severity: int) -> list[Finding]:
    """Scan a single file for pattern matches."""
    findings = []
    test_file = is_test_file(filepath)

    try:
        with open(filepath, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except (OSError, UnicodeDecodeError):
        return []

    seen = set()
    for lineno, line in enumerate(lines, 1):
        for p in patterns:
            if not file_matches_glob(filepath, p.file_glob):
                continue
            if test_file and p.severity == "quality":
                continue
            sev_pri = SEVERITY_PRIORITY.get(p.severity, 9)
            if sev_pri > min_severity:
                continue
            if p.name in seen:
                continue
            if re.search(p.regex, line, re.IGNORECASE):
                findings.append(Finding(
                    file=filepath,
                    line=lineno,
                    rule=p.name,
                    severity=p.severity,
                    message=p.message,
                    source=line.rstrip(),
                ))
                seen.add(p.name)

    return findings


def scan_paths(paths: list[str], patterns: list[Pattern], min_severity: int) -> list[Finding]:
    """Scan all files in the given paths."""
    files = collect_files(paths)
    all_findings = []
    for f in files:
        all_findings.extend(scan_file(f, patterns, min_severity))
    all_findings.sort(key=lambda f: (f.file, SEVERITY_PRIORITY.get(f.severity, 9), f.line))
    return all_findings


# ── Output formatters ─────────────────────────────────────────────

SEVERITY_COLORS = {
    "security": "\033[91m",  # red
    "bug": "\033[93m",       # yellow
    "quality": "\033[96m",   # cyan
    "style": "\033[90m",     # gray
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

SEVERITY_ICONS = {
    "security": "\u2716",  # ✖
    "bug": "\u25cf",       # ●
    "quality": "\u25cb",   # ○
    "style": "\u00b7",     # ·
}


def format_text(findings: list[Finding], use_color: bool = True) -> str:
    """Human-readable text output."""
    if not findings:
        return "\u2705 No issues found — code looks clean!"

    lines = []
    current_file = None
    stats = {"security": 0, "bug": 0, "quality": 0, "style": 0}

    for f in findings:
        stats[f.severity] = stats.get(f.severity, 0) + 1

        if f.file != current_file:
            current_file = f.file
            if lines:
                lines.append("")
            if use_color:
                lines.append(f"{BOLD}{f.file}{RESET}")
            else:
                lines.append(f.file)

        icon = SEVERITY_ICONS.get(f.severity, "?")
        if use_color:
            color = SEVERITY_COLORS.get(f.severity, "")
            lines.append(f"  {color}{icon}{RESET} {DIM}L{f.line}{RESET} [{f.severity}] {f.message}")
            lines.append(f"    {DIM}{f.source.strip()}{RESET}")
        else:
            lines.append(f"  {icon} L{f.line} [{f.severity}] {f.message}")
            lines.append(f"    {f.source.strip()}")

    # Summary
    lines.append("")
    total = sum(stats.values())
    parts = []
    for sev in ("security", "bug", "quality", "style"):
        if stats.get(sev, 0):
            parts.append(f"{stats[sev]} {sev}")
    summary = f"Found {total} issue(s): {', '.join(parts)}"

    if use_color:
        has_security = stats.get("security", 0) > 0
        color = "\033[91m" if has_security else "\033[93m"
        lines.append(f"{color}{summary}{RESET}")
    else:
        lines.append(summary)

    return "\n".join(lines)


def format_json(findings: list[Finding]) -> str:
    """JSON output."""
    return json.dumps({
        "findings": [
            {
                "file": f.file,
                "line": f.line,
                "rule": f.rule,
                "severity": f.severity,
                "message": f.message,
                "source": f.source.strip(),
            }
            for f in findings
        ],
        "summary": {
            "total": len(findings),
            "security": sum(1 for f in findings if f.severity == "security"),
            "bug": sum(1 for f in findings if f.severity == "bug"),
            "quality": sum(1 for f in findings if f.severity == "quality"),
        },
    }, indent=2)


def format_sarif(findings: list[Finding]) -> str:
    """SARIF 2.1.0 output for IDE/CI integration."""
    rules = {}
    results = []

    for f in findings:
        if f.rule not in rules:
            rules[f.rule] = {
                "id": f.rule,
                "shortDescription": {"text": f.message},
                "defaultConfiguration": {
                    "level": {"security": "error", "bug": "warning",
                              "quality": "note", "style": "note"}.get(f.severity, "note"),
                },
                "properties": {"severity": f.severity},
            }
        results.append({
            "ruleId": f.rule,
            "message": {"text": f.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {"startLine": f.line},
                },
            }],
        })

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CodeSight",
                    "version": "0.2.0",
                    "informationUri": "https://github.com/codesight-dev/pr-review-bot",
                    "rules": list(rules.values()),
                },
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


# ── CLI ───────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codesight",
        description="CodeSight — scan code for security issues, bugs, and quality problems",
    )
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan files and directories")
    scan.add_argument("paths", nargs="*", default=["."],
                      help="Files or directories to scan (default: current dir)")
    scan.add_argument("-s", "--severity", default="quality",
                      choices=["security", "bug", "quality"],
                      help="Minimum severity to report (default: quality)")
    scan.add_argument("-f", "--format", dest="output_format", default="text",
                      choices=["text", "json", "sarif"],
                      help="Output format (default: text)")
    scan.add_argument("--rules", help="Path to custom rules YAML file")
    scan.add_argument("--no-color", action="store_true",
                      help="Disable colored output")

    sub.add_parser("version", help="Show version")
    sub.add_parser("rules", help="List all detection rules")

    return parser


def cmd_rules(rules_file: Optional[str]):
    """List all detection rules."""
    patterns = get_patterns(rules_file)
    print(f"CodeSight — {len(patterns)} detection rules\n")
    for p in patterns:
        glob = p.file_glob or "all files"
        print(f"  [{p.severity:8s}] {p.name:25s} {glob}")
        print(f"             {p.message}")
        print()


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "version":
        print("codesight 0.2.0")
        return 0

    if args.command == "rules":
        cmd_rules(None)
        return 0

    if args.command != "scan":
        parser.print_help()
        return 2

    # Resolve paths
    paths = [os.path.abspath(p) for p in args.paths]
    for p in paths:
        if not os.path.exists(p):
            print(f"Error: path not found: {p}", file=sys.stderr)
            return 2

    # Load patterns
    patterns = get_patterns(args.rules)
    min_severity = SEVERITY_PRIORITY.get(args.severity, 2)

    # Scan
    findings = scan_paths(paths, patterns, min_severity)

    # Output
    use_color = not args.no_color and sys.stdout.isatty()
    if args.output_format == "json":
        print(format_json(findings))
    elif args.output_format == "sarif":
        print(format_sarif(findings))
    else:
        print(format_text(findings, use_color=use_color))

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
