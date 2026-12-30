# ZenMap Showcase Design System (`site/DESIGN.md`)

`site/index.html` is a standalone, zero-dependency, single-file product showcase for `ZenMap` (`zmap`), engineered to pair directly with the `ZenGit`, `ZenFind`, and `ZenGrep` suite aesthetic.

## 1. Visual Direction & Palette

- **Dual Theme (`prefers-color-scheme` + instant toggle):**
  - **Paper Light (default):** Canvas `#F5F4EE`, elevated card `#FFFFFF`, inset code/terminal surface `#EEECE3`, hairline border `#D9D6CA`, primary ink `#141615`, secondary muted ink `#525854`, functional accent `#1E6B24` (forest green, `>= 6.1:1` contrast on `#F5F4EE` and `#FFFFFF`).
  - **Lab Dark:** Canvas `#111214`, elevated card `#17191C`, inset code/terminal surface `#0C0D0F`, hairline border `#282C32`, primary ink `#E6EDF3`, secondary muted ink `#949DA8`, functional accent `#B8F23A` (signal lime, `>= 11.4:1` contrast on `#111214` and `#17191C`).
- **Anti-Slop Guardrails:**
  - Zero purple/indigo/cyan neon glows, zero mesh gradients, zero glassmorphism blur cards, zero decorative icons or stock illustrations, zero em-dashes or en-dashes in copy.
  - Every card earns its border with real interactive data: captured `zmap` terminal outputs, measured `hyperfine` / `/usr/bin/time -v` numbers, and live state transitions.

## 2. Typography & Spacing

- **UI Sans:** `ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif`
- **Code / Data Mono:** `ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", monospace` (`font-variant-numeric: tabular-nums`)
- **Scale & Mobile Floors:**
  - Body copy `>= 15px` (`16px` desktop, `15px` mobile; strict `>= 14px` floor everywhere)
  - Monospace labels, badges, and table cells `>= 12px` (`12.5px`–`13.5px`)
  - Interactive tap targets (tabs, OS switcher, copy buttons, `?` explainers, theme toggle) `>= 44x44px` on every viewport from `320x568` through `1280x800`.

## 3. Interactive Sections

1. **Top Bar & Hero:** Brand lockup, navigation anchors, `44x44px` theme switcher, 1-sentence value proposition, OS-tabbed install bar (`Linux / macOS`, `Windows`, `Cargo`, `Debian / Alpine static musl`) with 1-click copy, and primary hero metric strip (`8.6 ms` warm lookup, `150 ms` cold 50k build, `21.8 MiB` peak RAM, `1.4 MiB` zero-`glibc` binary).
2. **Interactive Structural Output Explorer:** Five-tab live terminal comparison (`map`, `outline`, `def + refs`, `impact`, `slice`) showing real `zmap` output side-by-side against raw file reading / `rg` line dumps, including exact token counts (`~6.8x` fewer prompt tokens).
3. **Measured Benchmark & Resource Switcher:** Three-tab interactive chart (`Warm 50k Lookup`, `Cold 50k Build & RAM`, `100-Agent 32-Worktree Swarm`) plus an explicit **"When `zmap` won't help"** honesty panel.
4. **Cache & Multi-Worktree Swarm Explorer:** Interactive state inspector (`Cold Scan`, `Warm 4 KiB MAC Hit`, `Racy-Clean Edit`, `32-Worktree Shared Pool`) showing exactly what touches disk, RAM, and locks under `~/.cache/zmap/v1`.
5. **Accessible `?` Plain-English Explainers:** Click/Escape-dismissible popovers on technical terms (`PageRank budget`, `4 KiB SipHash-2-4 MAC`, `Static musl & older kernels`, `2-level worktree pool`) so non-compiler engineers can inspect every mechanism in plain English.
