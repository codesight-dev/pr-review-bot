# PR Review Bot v0.1 — Benchmark Report

**Date**: 2026-02-20
**Rules**: 52 patterns (31 shared YAML + 21 bot-specific)
**Languages**: Python, JS/TS, Go, Rust, Java, PHP
**Mode**: Unauthenticated (public API, no token)

## Real-World PRs (Popular Repos) — Round 2

| Repo | Language | PRs | Code Files | Issues | Notes |
|------|----------|-----|------------|--------|-------|
| django/django | Python | 2 | 2 | 0 | Clean |
| pallets/flask | Python | 2 | 3 | 0 | Clean |
| expressjs/express | JS | 2 | 6 | 2 | `var` usage (quality, valid) |
| gin-gonic/gin | Go | 2 | 4 | 0 | Clean |
| kubernetes/kubernetes | Go | 2 | 4 | 1 | TODO in test (quality, valid) |
| gohugoio/hugo | Go | 2 | 5 | 0 | Clean |
| tokio-rs/tokio | Rust | 2 | 3 | 1 | unwrap() in test (quality, valid) |
| spring-projects/spring-boot | Java | 2 | 28 | 0 | Clean |
| **TOTAL** | | **16** | **55** | **4** | |

**Analysis**:
- **0 false security positives** across 16 PRs and 55 code files from 8 top-tier repos
- 4 quality-level findings — all technically valid but could be noisy for test files
- Spring Boot PR #47288 had 23 code files — excellent stress test, 0 issues

### Earlier Round 1 (33 rules)

| Repo | PR | Files | Issues | Result |
|------|----|-------|--------|--------|
| pallets/flask | #5918 | 4 | 0 | Clean |
| django/django | #19048 | 1 | 0 | Clean |
| expressjs/express | #6231 | 1 | 0 | Clean |
| tokio-rs/tokio | #7157 | 1 | 0 | Clean |

## Synthetic Test (Planted Issues)

Simulated PR with deliberately insecure/poor code across 2 files:

| Category | Planted | Detected | Rate |
|----------|---------|----------|------|
| Security | 6 | 6 | 100% |
| Quality | 4 | 4 | 100% |
| **Total** | **10** | **10** | **100%** |

### YAML Shared Rules Test (31 rules)

| Category | Input Lines | Detected | Rules Fired |
|----------|------------|----------|-------------|
| Secrets | 2 | 3 | SEC001, SEC002, SEC005 |
| Injection | 2 | 2 | INJ001, INJ003 |
| Config | 2 | 2 | CFG001, CFG002 |
| Crypto | 2 | 2 | CRY001, CRY003 |
| **Total** | **8** | **9** | **100%** |

## Language Coverage

| Language | Rules | Source |
|----------|-------|--------|
| Universal (secrets, injection, crypto, config) | 31 | Shared YAML |
| Code quality (TODO, debug, var, any) | 5 | Shared YAML |
| Go (errors, SQL, HTTP, fmt) | 4 | Bot-specific |
| Rust (unwrap, unsafe, todo!, format) | 4 | Bot-specific |
| Java (System.out, catch, SQL, empty) | 4 | Bot-specific |
| PHP (superglobals, eval, md5) | 3 | Bot-specific |
| Python/JS (mutable defaults, empty except) | 6 | Bot-specific |

## Conclusions

- **False positive rate (security)**: 0% across 20 PRs, 62 code files, 8 repos, 5 languages
- **False positive rate (quality)**: ~7% (4/55 files flagged, all valid but potentially noisy in test files)
- **True positive rate**: 100% on synthetic tests (10/10 + 9/9)
- **Performance**: Millisecond-level analysis per file (regex matching only)
- **Limitation**: Pattern-based — cannot catch logic errors, race conditions, or architectural issues

## Potential Improvements

1. Add `--skip-tests` option to suppress quality findings in test files
2. Add inline suppression comments (`// codesight:ignore`)
3. Severity threshold configuration (e.g., only report security, skip quality)
4. LLM-based analysis for deeper code understanding (v0.2)
5. Track false positive reports for rule tuning
