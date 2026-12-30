# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Threat Model & Hardening Invariants

`zmap` scans untrusted source trees and caches binary structural indexes on machines shared by parallel coding agents. The implementation enforces the following security invariants:

1. **Private cache ownership and permissions:** Cache directories (`~/.cache/zmap/v1`, or `%LOCALAPPDATA%\zmap\cache\v1` on Windows) are created with mode `0700` on Unix and verified against the running `euid`. Symlinked cache roots, world-writable directories without sticky bits, non-normalized `..` path escapes, and shared `/tmp` or `/var/tmp` paths fail closed.
2. **Symlink-escape containment:** Directory walks refuse symlink traversal by default (`O_NOFOLLOW` / `AT_SYMLINK_NOFOLLOW`), verify repository containment before reading files, and validate reciprocal `commondir` + `<common_git_dir>/worktrees/<id>/gitdir` links before sharing a multi-worktree pool.
3. **Per-page authenticated mmap:** Every 4 KiB page of `.zmap` and `.pool` cache files carries an independent keyed `SipHash-2-4` tag mixed with `(header_salt, page_idx)` so torn writes, bit-rot, or tampered bytes are rejected before structural offsets are trusted.
4. **Terminal and JSON sanitization:** Symbol names, signatures, doc summaries, and file paths strip ANSI/C0/C1/DEL control sequences on interactive terminals and never emit invalid UTF-8 in `--json` output.
5. **Bounded untrusted input:** File size (`16 MiB` default), line length, nesting depth (`MAX_NESTING = 512`), local identifier tracking (`65,536` cap), `.gitignore` recursion (`64` levels), and binary/minified buffers are strictly bounded so pathological repositories cannot trigger stack overflow or unbounded allocation.
6. **Verified GitHub Releases updates:** Self-updates and 24-hour background updates fetch over HTTPS (TLS 1.2+), stage inside the private `0700` cache directory (never `/tmp`), verify the full 256-bit SHA-256 archive digest against `SHA256SUMS` in pure Rust before unpacking, reject archives containing links, device nodes, or path-traversal entries prior to extraction, and execute a version probe before atomic rename.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories:

- <https://github.com/PedroACFerreira/ZenMap/security/advisories/new>

Include a minimal reproduction (or synthetic repository shape), operating system, kernel/architecture, and `zmap --version` output. Please allow reasonable time for a fix and release before public disclosure.
