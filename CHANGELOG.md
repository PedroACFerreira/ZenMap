# Changelog

All notable changes to `ZenMap` (`zmap`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

### Added

- **Millisecond structural code map and symbol queries (`zmap`):**
  - `zmap outline [path] [--budget <tokens>] [--exported] [--depth N]` for ranked repository maps and compact file skeletons (imports, types, functions, methods, line spans, and one-line doc summaries without function bodies).
  - `zmap def <symbol>`, `zmap refs <symbol> [--callers] [--impls] [--no-tests]`, `zmap impact [<symbol_or_file>] [--git-diff] [--depth N]`, and `zmap slice <file:symbol_or_line>` (single function or type body plus referenced same-file helper signatures), all with `--json` support.
- **Fast structural scanning across 10 languages:** Rust, TypeScript/TSX, JavaScript/JSX, Python, Go, C, C++, Java, Solidity, and SQL, skipping comments, strings, raw/template literals, and binary files across all CPU cores with low memory usage.
- **Private out-of-repo cache and shared Git worktree pool:**
  - Stores indexes in `~/.cache/zmap` (or `%LOCALAPPDATA%\zmap` on Windows) so repositories stay completely clean, checks file and ignore-rule changes in milliseconds, verifies cached pages before reading, and rebuilds automatically if a cache file is truncated or corrupted.
  - Shares parsed files across dozens of linked `git worktree` checkouts and hundreds of concurrent agent processes without lock stalls.
- **Cross-platform builds and automatic updates:**
  - Prebuilt binaries for Linux (`x86_64` and `ARM64`, both static `musl` and `gnu`), macOS (`Apple Silicon` and `Intel`), and Windows (`x64` and `ARM64`), plus clean source builds on BSDs, Illumos/Solaris, and older Linux distributions.
  - `zmap --update` and daily non-blocking `zmap --auto-update [on|off|status]` backed by SHA-256 checksum verification from GitHub Releases (automatically disabled for package-manager installs).
- **Coding-agent integration and transparent tool wrappers:**
  - Automatic skill wiring (`zmap --audit-agents --fix --shims` / `zmap --unwire-agents`) for Claude Code, Codex, Cursor, Grok Build, Antigravity, OpenCode, Aider, and Raptor.
  - Loop-safe wrappers for `ast-grep` (index-narrowed read-only searches, full passthrough for rewrites and rules), `ctags`, `universal-ctags`, `etags`, `readtags`, and `zenmap`, with local usage counting across both direct and wrapper calls (`zmap --telemetry on`, `zmap --stats`).
