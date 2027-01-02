# Changelog

All notable changes to `ZenMap` (`zmap`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.16] - 2027-01-02

### Fixed & Improved

- **`ast-grep` wrapper shim coverage, selectivity, and large-monorepo speed (`+326` live `ast-grep` shim queries in 15m):**
  - **`ast-grep scan` multi-rule, YAML block-scalar, `any:` / `not:`, and JSON rule narrowing (`src/shim_ast.rs`):** Upgraded `extract_scan_rules` to accelerate multi-document `---` rule packs (`1..=16` rules), `rule.any` branches (unioning literal anchors when every branch yields a positive literal anchor), `not:` / `stopBy` / `constraints` predicates (skipping negated subtrees without polluting anchors), multiline `message: |` / `note: |` prose scalars, single-line JSON/flow `--inline-rules '{"id":...}'`, `<= 2` explicit file short-circuiting before rule fallback, and `ast-grep 0.51.4` `scan` CLI flags (`--files-with-matches`, `-A`/`-B`/`-C`, `--max-results`, `--min-severity`, `--error`/`--warning`/`--info`/`--hint`/`--off`), while accurately separating `ag_fb_rewrite_cfg` vs `ag_fb_no_anchor` vs `ag_fb_subcmd` telemetry.
  - **Eliminated 3-char keyword anchor shadowing:** Expanded `AST_KEYWORDS` across all 10 languages (`let`, `def`, `pub`, `var`, `for`, `try`, `new`, `mod`, `use`, `and`, `not`, `set`, `end`, `int`, `map`, `nil`, etc., compile-time sortedness/ASCII verified + `O(log N)` binary search) so patterns like `let $X = cal($Y)` or `def get($X):` narrow on the selective identifier (`cal` / `get`) rather than matching every file in the repo.
  - **`--json` path-collision & `ast-grep 0.51.4` normalization + giant `.zmi` bypass:** Guarded `--json <style>` against real paths named `stream`/`compact`/`pretty`, normalized legacy space-separated `--json style` to `--json=style` for `ast-grep 0.51.4`, skipped opening `> 8 MiB` `.zmi` monorepo indexes when `zrg`/`rg` is available (`5 ms` trigram narrowing vs `6,000`-directory freshness `stat`s), and split `src/shim.rs` (`47 KB`) + `src/shim_ast.rs` (`73 KB`) cleanly under the modularity ceiling.

## [0.1.15] - 2027-01-02

### Fixed & Improved

- **Full 6-lane Grok 5 audit + 3,924-query live telemetry overhaul:**
  - **Eliminated 4 input/CLI panic paths (`panic = "abort"` in release):** Fixed C/C++ `#if 0 /*/` EOF slice panic in `src/scan/lex.rs`, Go unclosed `import (` slice panic in `src/scan/lang_brace.rs`, multibyte UTF-8 scope char-boundary panic in `outline_sym_matches_filter` (`src/query/mod.rs`), and empty comma selector `zmap slice file:,` slice-index panic in `src/cli.rs`.
  - **Cold-build latency & incremental pool reuse (`79.2%` of wall-clock time):** Enabled `ZMAPWTPB` content-fingerprint parse-unit pooling for non-Git workspaces (`0` -> full unchanged-file reuse on incremental edits), eliminated duplicate full-tree `is_index_fresh` `fstatat` scans inside `verify_or_retry_locked` when the cached index tag was already proved stale, right-sized `build_hash_postings` initial slot capacity, ordered `.dirs` publication before `.zmi`, propagated worker panics cleanly, and prevented double-nested `zmap/zmap/v1` cache paths when `XDG_CACHE_HOME` already ends with `zmap`.
  - **10-language scanner precision:** Stripped leading UTF-8 BOMs across all tokenizers, handled `\r\n` backslash string continuations, enabled `::` (`Colon2`) qualified `TypeRef` emission (`foo::Bar`), preserved documented/attributed enum variants, deferred LHS local shadowing (`let x = x()`, `session = session()`) until statement end, indexed dotted member calls named like keywords (`re.match()`, `p.catch()`, `f.open()`), fixed plain C++ `~Foo()` destructors, TypeScript `const enum`, Go `interface{}`/`struct{}` return types and `const (...)` trailing `//` comments, and Rust `#[cfg(any(test, feature = "std"))]` compound predicate evaluation.
  - **Wrapper shims (`ast-grep` & `ctags`):** Promoted zero-fork in-process SIMD literal anchor narrowing ahead of external process spawning on warm `<= 512`-file workspaces, added YAML block-scalar (`pattern: |`, `|-`, `>`) and `rule.all:` support to `ast-grep scan` while safely passing `--selector` and ancestor `sgconfig.yml` rules through to stock `ast-grep`, served `ctags --languages=...` / `--fields=...` / `--extras=...` natively when supported, and added `readtags -n` line-number emission.
  - **Query engine, security hardening, & telemetry clarity:** Fixed `--kind trait|union|contract|macro|type|field`, `src/foo` directory prefix lookup alongside `src/foo.rs` / `src/foo-bar/`, `file:line:col` (`Single(line)`) vs `<citing_code>` `start:end:file` (`Range`), gitignored on-disk file priority over fuzzy basename matching, exact member/declaration priority over substring matches in `slice`, imported value-passed callback discovery in `refs`, consistent `zmap refs -i` (`--ignore-case`), strict `-l` language validation, `self_update` `--quiet-auto` env-override lockout + `curl -q --proto-redir =https`, foreign symlink preservation in `install.sh --uninstall` / `--shims`, and `cmd_files` + `miss_slice_bare` + cold-rebuild cause/recency counters in `--stats`.

## [0.1.14] - 2026-12-31

### Changed

- **Eliminated `refs-bare` misses on struct/class fields, module variables, value-passed callbacks, test-only symbols, and `,`/`|` multi-symbol alternations (`+94` live queries across 4 hourly ticks):** Added a zero-hot-path-cost, SIMD-pre-filtered, language-tokenized reference fallback (`src/query/refs_fallback.rs`) that resolves unindexed struct/class/interface fields, enum variants, top-level module dicts/variables, and functions/callbacks passed without `()` while skipping 100% of comment and string-literal noise; brought `DiskRef` lookup to full parity with `def` (all canonical `defs` names, `_`/casing normalization, and multi-word token-subsequence matching); added a clear 1-line diagnostic when `--no-tests` filters out a test-only symbol; and expanded `,` and `|` multi-symbol alternations across `def`, `refs`, and `slice`.

## [0.1.13] - 2026-12-31

### Changed

- **Cross-directory relative `:selector` pivoting, leading-`_` filename recovery, and multi-word `def` subsequence fallback (`+231` live queries):** Extended `dir_from_abs_file_spec` and `strip_redundant_repo_prefix` so relative `<repo>/<file>:<selector>` and `../<repo>/<file>:<selector>` targets across `slice`, `def`, `refs`, and `impact` pivot cleanly to the target repository (even when the filename itself omits a leading `_`); added `_`-trimmed filename stem matching in `resolve_query_file_ids` (`scientific.py` -> `src/_scientific.py`); and added zero-I/O multi-word whole-token-subsequence `def` fallback (`def KgWriter` -> `class KgWriterAgent`, `def eval_claim` -> `def _eval_scientific_claim`).

## [0.1.12] - 2026-12-31

### Changed

- **Eliminated `def-bare` misses on `_`/casing, bare enum variants, bare fields, and module globals, plus `slice` `git diff` / wrong-dir path recovery (`+270` live queries):** Added zero-I/O `_` and `snake_case`/`camelCase` normalized `DiskSym` lookup in `find_ranked_defs_ext` (`def build_prompt` -> `def _build_prompt`), added bare enum-variant, bare struct/class-field, and top-level (`indent == 0`) module-variable definition resolution in `try_find_enclosing_field_def` (`def MissingSymInFile`, `def miss_slice_sym`, `def phase_prompts`) while keeping indented locals excluded, and recovered `git diff` `a/`/`b/` prefixes and wrong-directory prefixes on unique workspace filenames in `resolve_query_file_ids` (`slice b/src/ledger.rs:StatsRow`, `slice wrong_dir/ledger.rs:StatsRow`).

## [0.1.11] - 2026-12-31

### Changed

- **Hourly telemetry tick #1 (`slice` partial-symbol, Markdown-heading, multi-file scope, and symbol-list miss diagnostic):** Added zero-I/O word-subsequence and substring `DiskSym` resolution when a target file is explicitly named (`src/pipeline.py:stage` -> `def run_stage`), widened directory/multi-file unindexed member and assignment fallback to up to `32` scoped files, added Markdown `#` heading section slicing (`README.md:Quick Setup`) and schema/SQL declaration keywords (`model`, `message`, `service`, `rpc`, `table`, `view`, `procedure`), and emitted a compact 1-line `symbols in file:` diagnostic with `[start-end]` line spans on genuine `MissingSymInFile` misses (preserving `EXIT 1` and exact `--json` output) so coding agents never blind-guess a second time.

## [0.1.10] - 2026-12-31

### Changed

- **Eliminated live `--warm` flag errors and `slice-missing-sym` misses (`+363` live agent queries):** Accepted `--warm`, `--index`, `--build`, `--status`, and `--<subcommand>` flag invocations cleanly alongside `--warm` as a harmless query-subcommand option; and added a zero-hot-path-overhead 5-tier in-file `slice <file>:<selector>` resolver covering `rg -n` `<file>:<line>:<sym>` and `<file>:<sym>:<range>` selectors, comma-separated `<file>:<symA>,<symB>` multi-selectors, `_`/camelCase/snake_case normalized symbol names (`_build_prompt` via `build_prompt`), bare struct/class/enum fields without a type prefix (`ledger.rs:miss_slice_sym`), unindexed module-level dicts/prompts/assignments/nested functions (`pipeline.py:phase_prompts`, `pipeline.py:inner_validator`), non-indexed config sections (`Cargo.toml:dependencies`), and single-file identifier context while keeping genuinely missing symbols as `EXIT 1`.

## [0.1.9] - 2026-12-31

### Fixed

- **Strict in-workspace symlink containment & complete Java/Solidity/C/C++ field & return `TypeRef` indexing (`INDEX_VERSION = 7`, `ZMAPWTPB`):** Confined relative in-workspace symlink arguments inside `resolve_target_and_subpath` so a symlink pointing outside a repository never pivots indexing to an external directory; indexed return types before `(` across Java, C, and C++ callables (`public Receipt capture(...)`, `QueryPlan build_plan()`); and indexed field, record-component, state-variable, `struct`, `typedef`, and `using` type references across Java, Solidity, and C/C++.

## [0.1.8] - 2026-12-31

### Changed

- **Eliminated `empty-scope` friction across `outline`, `files`, and path selectors:** Added on-the-fly AST outlining for gitignored/untracked workspace source files (`zmap outline scratch.py`) and clean empty outlines for non-code workspace files (`Cargo.toml`, `README.md`); added `O(P * T)` glob matching (`**`, `*`, `?`, `[...]`, `{a,b}`) in `outline` and `files`; supported symbol/enum/method and line-range `outline` targets (`zmap outline MyType`, `zmap outline MyEnum`, `zmap outline file.rs:MyType`, `zmap outline file.rs:10-50`); stripped redundant `<repo_basename>/` prefixes when already inside that repository (`zmap -C repo outline repo/src`); supported multi-workspace `zmap outline repoA/src repoB/src` across separate repositories; and routed implicit `zmap file:lines` and `zmap <glob>` invocations automatically.

## [0.1.7] - 2026-12-31

### Changed

- **Eliminated concurrent linked-worktree cache thrashing, swept obsolete-version cache artifacts, and expanded directory drift healing:** Raised the active scratch worktree pool (`MAX_SCRATCH_CACHE_BYTES` to `256 MiB` with a 5-minute active worktree grace window) so parallel coding agents in large linked worktrees (`/.cursor/worktrees/...`, `50+ MiB` `.zmi` each) never ping-pong evict one another; added zero-mmap header/trailer version probes in `prune_cache_dir` to sweep obsolete `.zmi` and `.zmp` files immediately after schema upgrades; and raised `is_index_fresh` directory-drift healing capacity (`32 -> 256` directories) for large monorepos.
- **Polyglot signature, field, and type-annotation `TypeRef` indexing (`INDEX_VERSION = 6`, `ZMAPWTPA`):** Extracted deduplicated domain `PascalCase` type references across callable parameter/return headers, struct/interface/class fields, enum variant payloads, and type aliases across Rust, TypeScript/TSX, Python (including FastAPI route annotations and Pydantic/`@dataclass` fields), Go, C/C++, Java, and Solidity.
- **Authoritative leaf diagnostic for `refs --callers`/`--impls`, expanded `slice` selectors, and zero-PII miss-shape telemetry:** Printed a clear 1-line leaf diagnostic (preserving standard Unix `EXIT 1` while excluding proven leaf definitions from `miss_refs`) when `--callers` or `--impls` queries a defined symbol with zero matching sites (including noting test callers hidden by `--no-tests`); added LSP `line:0`, `startLine:startCol-endLine:endCol`, `file(line,col)`, space-separated `slice <file> Type::method`, direct/barrel-import cross-file `slice`, on-the-fly AST symbol slicing for gitignored workspace files, and directory `slice` support; split `src/query/` into focused `<60 KB` modules; and added zero-PII redacted `last_miss_hint` + `miss_slice_{file,sym,line}` counters to `stats.json`.

## [0.1.6] - 2026-12-31

### Changed

- **Universal `--budget <tokens>` & pre-subcommand flag promotion:** Added `--budget` / `-b` token capping across `def`, `refs`, `impact`, `slice`, and `files` (alongside `outline`) in both human and `--json` output, and promoted subcommand tokens after leading flags (`zmap --budget 1500 outline src/`, `zmap --no-tests refs sym`).
- **Polyglot enum variants, constant/member/struct-literal references, and false-positive elimination:** Indexed enum variants (`SYM_FLAG_ENUM_VARIANT`, Universal Ctags `enumerator` `'e'`) across Rust, TypeScript, Python (`Enum`/`IntEnum`/`StrEnum`/`Flag`/`IntFlag`), C/C++, Java, and Solidity while keeping default `outline` compact; indexed non-call `Type::Variant`, `UpperClass.MEMBER`, struct-literal `Type { ... }`, and `SCREAMING_SNAKE_CASE` constant references; and eliminated false-positive case-insensitive `.method()` fallbacks on qualified `Enum::Variant` queries.
- **Copy-paste query normalization, enclosing-type field lookup, and cross-file `slice` resolution:** Normalized `crate::`, `self.`, `Self::`, `this.`, `cls.`, `super::`, `ptr->`, macro `!`, call `(...)`, generic `::<T>`, `@decorator`, and `<citing_code>` `start:end:filepath` selectors; resolved `Type.field` / `Type::field` in `def` and `slice` by verifying whole-identifier presence inside the enclosing type's body; and resolved `slice existing_file:imported_sym` when `existing_file` references `imported_sym`.
- **Warm-index Tier-1 & `ast-grep scan` rule acceleration + agent-scratch TTL:** Enabled sub-millisecond in-process `.zmi` declaration lookup in the `ast-grep` wrapper whenever a warm workspace index exists (even alongside `zrg`), accelerated read-only `ast-grep scan --inline-rules <YAML>` and `ast-grep scan -r <rule.yml>` single-rule invocations (preserving `ast-grep scan` exit code `0` on zero matches), and classified `/.cursor/`, `/.claude/`, `/.codex/`, and `/agent-tools/` scratch workspaces under the 2-hour `ws_tmp_` TTL.

## [0.1.5] - 2026-12-31

### Fixed

- **Unified workspace & subpath scoping across Git and non-Git workspaces:** Fixed multi-path `zmap outline src/a.rs tests/b.rs` and subpath `outline`/`files`/`def`/`refs`/`slice` on non-Git folders so subdirectories reuse the warm parent workspace index (`0` false cold rebuilds) instead of splitting into per-subdirectory caches; fixed `-f <subdir>` / `--path <subdir>` and trailing `<subdir_or_file>` positional filters across `def`, `refs` (site-scoped caller/impl filtering), `impact`, and `slice`; added directory-prefix blast-radius seeding (`zmap impact src/scan`) and directory-scoped symbol slicing (`zmap slice src/scan:sym`); and updated standalone Tier 1/Tier 3 `ast-grep` wrapper resolution to honor external `target_paths` even when `cwd` is outside the target repository or in `$HOME`.

## [0.1.4] - 2026-12-31

### Changed

- **Eliminated false cold rebuilds on non-source directory edits (`ZMAPDIR9`) and temp-file/journal stalls in `stats.json`:** Filtered directory listing digests to watched source/ignore/subdirectory entries so editing `README.md`, `Cargo.toml`, `Cargo.lock`, or editor swap files no longer invalidates the index, self-healed aged directory stamps under lock, and switched `stats.json` updates on the sub-millisecond query path to fixed-width in-place `pwrite` with redacted CLI-error category counters.
- **Frictionless CLI flags, multi-path `outline`, `files` subcommand, space-separated `slice`, and case-insensitive miss fallback:** Added implicit `outline` dispatch for short/long flags (`zmap -d 2`, `zmap -b 1500`, `zmap cli.rs`), multi-path & basename `outline`, `zmap files` / `ls`, `zmap callers` (`callers_only = true`) and `zmap impls`, `-k`/`--kind`/`--type` & `-t` language/kind filtering, `--repo`/`--root`/`--format`/`--tokens` aliases, space-separated `zmap slice <file> <sym_or_lines>`, `,`/`+` line selectors, and zero-cost-on-hit case-insensitive fallback across `def`, `refs`, `impact`, and `slice`.
- **10-language scanner, import-resolver, and standalone `ast-grep` wrapper precision:** Fixed C++11 `{...}` member-initializer constructor body slicing, C `typedef struct` / function-pointer / array `typedef` extraction, C++17 `inline namespace` & C++20 `concept`, Rust `const`/`static` initializer call edges, Go `Fuzz*`/`Example*` test flags, Python `@pytest.fixture` test flags and class `Enum`/constant & field-call extraction, CommonJS `require(...)` import graph edges and ES2022 `#private` class members, Next.js/monorepo `@/`/`~/` and C/C++ `include/` path resolution, and standalone `ast-grep` C++/JavaScript support.

## [0.1.3] - 2026-12-31

### Changed

- **Complete CLI flag parity (`--scope`, `--file`, `--lines`, `-C<dir>`), absolute-path queries, and agent subcommand aliases:** Implemented `--scope <Type>` / `-s <Type>` across `def`, `refs`, `impact`, and `slice`, added `-f` / `--file` / `--path` (including `Type::method --file <path>` and cross-directory absolute `/path/to/file:symbol` resolution across `def`, `refs`, `impact`, and `slice`), `-L` / `--lines` on `slice`, glued `-C<dir>` directory switching, uniform `-l`/`-n`/`--no-tests`/`-C` handling across all five query commands, and natural subcommand aliases (`search`, `lookup`, `symbol`, `tree`, `overview`, `deps`, `blast`, `read`, `body`).
- **Standalone zero-companion wrapper parity (`ast-grep`, `ctags`, `etags`, `readtags`) and macOS/BSD legacy `ctags` guard:** Added in-process index-backed file narrowing and zero-match JSON/stream fast exits when neither `zrg` nor `rg` is installed on the host, clean standalone `--version` / `--help` responses across all four shims when upstream companion binaries are absent, and automatic skipping of legacy 4.4BSD `/usr/bin/ctags` on macOS and `*BSD` unless `ZMAP_BYPASS=1`.

## [0.1.2] - 2026-12-31

### Changed

- **Post-build cache pruning, stem-grouped TTL, and calmer CPU defaults:** Enforced the 512 MiB global ceiling and 64 MiB temporary-worktree ceiling immediately after index builds (including macOS `/var/folders`, Windows `%TEMP%`, and `.worktrees` paths), grouped sibling `.zmi`/`.dirs`/`.lock` and `.zmp`/`.d.zmp` artifacts by stem during expiry/LRU eviction, eliminated the redundant full-file page scan before `outline`, and capped default background worker threads to half of logical cores (up to 8, overridable via `ZMAP_THREADS`).
- **Richer `slice`, `def`, `refs`, `impact`, and CLI flag ergonomics:** Added `-C`/`-A`/`-B` context padding on `slice` without colliding with global `-C <dir>`, GitHub `#L10-L20` / `:10..20` / `:line:col` selectors, safe line-slicing on non-indexed workspace config/doc files, basename-collision resolution across matching files, `Scope::method` caller labels in `refs`, `-n`/`--limit`, `-l`/`--lang`, `--no-tests` on `def`/`outline`, multi-symbol `refs`, and subcommand aliases (`map`, `defs`, `callers`, `show`).
- **Deeper 10-language lexer & scanner accuracy:** Added Python 3.12 PEP 695 `type` aliases, PEP 701 multiline & raw `rf"..."` f-strings, and full multiline constant spans; TSX JSX apostrophes, class arrow methods, destructured `export const`, and `<Component />` references; Rust `pub static mut`, `const` generics in `impl`, inline `mod` scopes, `Self::method()` callers, and `r#ident` queries; C/C++ `#if`/`#else` brace-stack snapshots, `#if 0` apostrophe/digit-separator safety, `using` aliases, and `Foo::~Foo()`; Go multiline `const`/`var` spans; Java `@interface` & `static final`; Solidity `type X is Y` & `immutable`; and compound SQL `CREATE` bodies.
- **Cross-platform, security, wrapper, and installer hardening:** Hardened `.git/config` untrusted-hook detection against `\` line continuations and `[filter]`/`[includeIf]` sections, preserved Windows OneDrive/ProjFS/NTFS-Dedup reparse files and CRLF racy-clean Git checks, fixed UTF-8 prefix slicing in `readtags -i -p`, matched `ast-grep --json stream` and SQL `-i` semantics, added Solaris/SVR4 `gzip + tar` fallback in `--update` and `install.sh`, and preserved `%USERPROFILE%` `REG_EXPAND_SZ` `Path` entries in `install.ps1`.

## [0.1.1] - 2026-12-30

### Changed

- **Wider `ast-grep` wrapper coverage:** Fixed Rust lifetime apostrophes (`'a`, `'static`) so they no longer mask later identifiers in patterns, lowered literal trigram anchors to 3 characters, added clean string-literal and keyword-only pattern anchors (`unsafe`, `async`, `match`, `catch`, `default`), and raised the Unix candidate-file ceiling to 512.
- **Zero-copy and tagless `readtags`:** `readtags` now memory-maps existing `tags` files instead of loading them into heap memory, and falls back directly to ZenMap's private index in sub-millisecond time when called in a repository that has no `tags` file on disk.
- **Multi-target batching for `def` and `slice`:** `zmap def <sym1> <sym2> ...` and `zmap slice <spec1> <spec2> ...` now resolve multiple symbols or function slices in a single index open.
- **Scratch-worktree cache hygiene:** Tightened ephemeral scratch-worktree cache expiry to 2 hours with a dedicated 64 MiB scratch ceiling and scratch-first eviction so temporary agent worktrees never bloat `~/.cache/zmap` or evict persistent repository indexes.
- **Richer redacted local telemetry and calibrated token savings:** Added per-command, miss, and wrapper-outcome integer counters in `~/.cache/zmap/v1/stats.json` and scoped token-savings baselines to realistic per-query file sizes.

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
