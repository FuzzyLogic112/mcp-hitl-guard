# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `SafeXlsxView` — read-only (`read_only=True, data_only=True`) bounded XLSX sheet and row search that refuses macros, embedded objects, and external links and sanitizes every cell (#27). Install with `pip install mcp-hitl-guard[xlsx]`.

## [0.2.0] - 2026-12-10

### Added
- `SQLiteReplayStore` — persistent single-use `jti` tracking with SQLite WAL (#6, @Alberto7131).
- `RedisReplayStore` — atomic `SET NX PX` replay store and a `ttl_margin_ms` option (#7, @itsjobangrewal). Install with `pip install mcp-hitl-guard[redis]`.
- `SafeTabularView.format_json` and `SafeTabularView.format_markdown` for sanitized projected search results (#14, @felix-windsor).
- GitHub Actions workflow for PyPI Trusted Publishing on release.

## [0.1.0] - 2026-12-09

### Added
- `SignedConfirmationManager` HMAC-signed, payload-bound, single-use confirmation tokens.
- `guard_mcp_write` decorator, `ScopeContext`, `AccessPolicy` and `StaticRolePolicy`.
- `SafeTabularView` bounded, sanitized CSV search.
