# Changelog

All notable changes to `ZenMap` (`zmap`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

### Added

- **Sub-6 ms structural repository map and symbol graph (`zmap`):**
  - `zmap outline [path] [--budget <tokens>] [--exported] [--depth N]` (plus shorthand `zmap .` / `zmap <path>`) for PageRank-ranked repository maps and token-lean file skeletons (imports, types, functions, methods, line spans, 1-line doc summaries, zero body bloat).
  - `zmap def <symbol>`, `zmap refs <symbol> [--callers] [--impls] [--no-tests]`, `zmap impact [<symbol_or_file>] [--git-diff] [--depth N]`, and `zmap slice <file:symbol_or_line>` (complete symbol body plus referenced same-file helper/type signatures).
- **Zero-per-file-allocation 5-tier SIMD language scanners across 10 language families:** Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C, C++, Java, Solidity, and SQL, accelerated with runtime-dispatched `AVX-512BW`, `AVX2`, `SSE2` (`x86_64` and 32-bit `i686`, covering older pre-`AVX2` Xeon/VM hardware), `NEON` (`aarch64`), and carry-free 64-bit SWAR.
- **Zero-copy `ZMAPIDX1 v3` mmap cache + `ZMAPDIR11` L1-deduplicated leaf freshness + `ZMAPWTP8` 64-worktree pool:**
  - Keyed 4 KiB per-page `SipHash-2-4` integrity verification (`zmap --verify`), parent-ID deduplicated leaf `.dirs` records (`-43%` smaller on disk, `5.6 ms` warm 50,000-file lookup), streamed `DiskRef` writer (`-19+ MiB` peak RAM on call-heavy repos), and automatic corrupt-cache self-healing.
  - Two-level immutable base + bounded delta worktree pool (`~/.cache/zmap/v1`) plus zero-inode-churn in-place `pwrite` telemetry ledger, scaling across 64+ linked git worktrees and 500+ concurrent agent processes with zero lock stalls or `.tmp` leaks.
- **Universal 16-target OS, CPU, and legacy-Linux portability:**
  - Zero-`glibc` static `musl` binaries (`x86_64`, `aarch64`, 32-bit `i686`, `armv7hf`, `riscv64gc`, `ppc64le`) alongside `gnu`, macOS (`arm64` / `x86_64`), Windows (`x86_64` / `aarch64` with native 64-bit `GetFileInformationByHandle` file IDs and `GetFinalPathNameByHandleW` reparse-escape protection), FreeBSD, NetBSD, OpenBSD, DragonFlyBSD, Illumos/Solaris (`fcntl` fallback), and Android Bionic.
  - Verified live on Debian 9 Stretch (`glibc 2.24`), Alpine Linux (`musl`), 32-bit `i686`, ARM64 `NEON`, ARMv7, 64-bit RISC-V, legacy `SSE2`-only `x86_64`, and Windows `x86_64`, with automatic syscall fallback for Linux kernels `< 5.6` (`openat2`) and `< 4.11` (`statx`).
- **Companion ecosystem, verified GitHub Releases auto-update & legacy shims:**
  - `--update [--check] [--force]` and 24h non-blocking `--auto-update [on|off|status]` backed by pure-Rust FIPS 180-4 SHA-256 archive verification (`SHA256SUMS`), pre-unpack symlink/traversal sanitization, and package-manager safety detection.
  - `--audit-agents [--fix]` and `--unwire-agents` idempotent marker-block wiring for Claude Code, Codex CLI, Cursor, Grok Build, Antigravity, OpenCode, and Aider.
  - `--doctor`, `--verify`, `--bench`, `--stats`, `--cache status|prune|clear`, `--rebuild`, and Universal Ctags (`ctags` / `etags`) + `readtags` `argv[0]` drop-in compatibility.
