# Changelog

All notable changes to `ZenMap` (`zmap`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-29

### Added

- **Sub-10 ms structural repository map and symbol graph (`zmap`):**
  - `zmap outline [path] [--budget <tokens>] [--exported] [--depth N]` (plus shorthand `zmap .` / `zmap <path>`) for PageRank-ranked repository maps and token-lean file skeletons (imports, types, functions, methods, line spans, 1-line doc summaries, zero body bloat).
  - `zmap def <symbol>`, `zmap refs <symbol> [--callers] [--impls] [--no-tests]`, `zmap impact [<symbol_or_file>] [--git-diff] [--depth N]`, and `zmap slice <file:symbol_or_line>` (complete symbol body plus referenced same-file helper/type signatures).
- **Zero-per-file-allocation SIMD language scanners across 10 language families:** Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C, C++, Java, Solidity, and SQL, accelerated with runtime-dispatched `AVX-512BW` / `AVX2` (`x86_64`) and `NEON` (`aarch64`) plus scalar SWAR fallback.
- **Zero-copy `ZMAPIDX1 v3` mmap cache + `ZMAPDIR8` freshness + `ZMAPWTP8` multi-worktree pool:**
  - Keyed 4 KiB per-page `SipHash-2-4` integrity verification (`zmap --verify`), nanosecond/inode/size/root-gitignore racy-clean freshness checks, and automatic corrupt-cache self-healing.
  - Two-level immutable base + bounded delta worktree pool (`~/.cache/zmap/v1/pools/`) eliminating redundant cold scans across 32+ linked git worktrees and 100+ concurrent agent processes.
- **Universal OS and older-Linux portability:**
  - Zero-`glibc` static `musl` binaries (`x86_64` and `aarch64`) alongside `gnu`, 32-bit `i686`, macOS (`arm64` / `x86_64`), Windows (`x86_64` / `aarch64`), and FreeBSD builds.
  - Automatic syscall fallback for older Linux kernels (`< 5.6` without `openat2` and `< 4.11` without `statx`, including container seccomp profiles returning `ENOSYS`/`EPERM`).
- **Companion ecosystem & legacy shims:**
  - `--audit-agents [--fix]` and `--unwire-agents` idempotent marker-block wiring for Claude Code, Codex CLI, Cursor, Grok Build, Antigravity, OpenCode, and Aider.
  - `--doctor`, `--verify`, `--bench`, `--stats`, `--cache status|prune|clear`, `--rebuild`, and Universal Ctags (`ctags` / `etags`) + `readtags` `argv[0]` drop-in compatibility.
