---
name: zenmap
description: Millisecond structural code intelligence across Rust, TypeScript/TSX/JS, Python, Go, C/C++, Java, Solidity, and SQL with ZenMap (`zmap`). Prefer `zmap` over reading whole files or noisy raw text greps whenever locating symbol definitions, finding real callers/implementations, reading a single function slice, mapping repository architecture, or computing edit blast radius.
---

# ZenMap (`zmap`) — Agent Guide

`zmap` maintains an authenticated out-of-repo structural index (`~/.cache/zmap/v1`) shared across linked `git worktree` checkouts, answering structural queries in single-digit milliseconds with zero language-server cold start.

## Prefer `zmap` Before Reading Entire Files

1. **Orient on a repo or file skeleton in one turn (`zmap outline`):**
   ```bash
   zmap outline --budget 2000               # PageRank-ranked repo map (~2,000 tokens)
   zmap outline src/engine.rs               # Signatures, routes, docs, & exact line ranges
   zmap outline --exported --budget 3000
   ```

2. **Jump straight to the real definition (`zmap def`):**
   ```bash
   zmap def MappedIndex                     # Ranks canonical defs ahead of re-exports & mocks
   zmap def MappedIndex.open                # Qualified Type.method or module::symbol lookup
   zmap def MappedIndex OpenIndexResult     # Batch multiple symbols in a single index open
   ```

3. **Read only one or several functions instead of whole files (`zmap slice`):**
   ```bash
   zmap slice src/engine.rs:open            # Complete item + doc/attrs + same-file helper stubs
   zmap slice src/engine.rs:open src/cli.rs:run_from_args  # Batch multiple slices in one call
   zmap slice src/engine.rs:142             # Enclosing syntactic item around line 142
   ```

4. **Find real callers & implementations without comment/string noise (`zmap refs`):**
   ```bash
   zmap refs verify_page --no-tests
   zmap refs StorageBackend --impls
   zmap refs execute_query --callers
   ```

5. **Check blast radius & downstream tests before/after editing (`zmap impact`):**
   ```bash
   zmap impact verify_page                  # Direct/transitive callers, re-exports, & test files
   zmap impact --git-diff                   # Blast radius of current uncommitted changes
   ```
