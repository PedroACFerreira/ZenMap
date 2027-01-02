//! Suite 2: End-to-end verification of `outline`, `def`, `refs`, `impact`, and `slice`
//! (canonical ranking, re-exports, `--budget` ceiling, `--git-diff`, helper stubs, and `--json`).

use std::{fs, process::Command};

use zenmap::{
    index::open_or_build_index_in,
    query::{
        ImpactOpts, OutlineOpts, RefsOpts, run_def, run_impact, run_outline, run_refs, run_slice,
    },
    sys::TestScratchDir,
};

fn write_file(root: &std::path::Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, content).unwrap();
}

#[test]
fn canonical_def_ranking_refs_grouping_impact_and_surgical_slice() {
    let scratch = TestScratchDir::new("queries");
    let repo = scratch.path().join("workspace");
    let cache = scratch.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&cache).unwrap();

    // Initialize a real git repo so `--git-diff` and PageRank work together
    assert!(
        Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.email", "t@t.io"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.name", "t"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success()
    );

    write_file(
        &repo,
        "src/lib.rs",
        r#"pub mod auth;
pub mod service;
pub mod api;
pub use crate::auth::TokenVerifier;
"#,
    );
    write_file(
        &repo,
        "src/auth.rs",
        r#"/// Canonical production verifier for signed session tokens.
pub struct TokenVerifier {
    pub secret: [u8; 32],
}

pub trait VerifierBackend {
    fn check(&self, tok: &str) -> bool;
}

impl VerifierBackend for TokenVerifier {
    fn check(&self, tok: &str) -> bool {
        decode_hex(tok)
    }
}

fn decode_hex(s: &str) -> bool {
    !s.is_empty()
}

/// Validates a token and returns user ID.
#[inline]
pub fn verify_session(v: &TokenVerifier, token: &str) -> Option<u64> {
    if decode_hex(token) {
        Some(1)
    } else {
        None
    }
}
"#,
    );
    write_file(
        &repo,
        "src/service.rs",
        r#"use crate::auth::{TokenVerifier, verify_session};

pub fn authorize_order(v: &TokenVerifier, raw: &str) -> bool {
    // verify_session(fake_in_comment)
    let msg = "verify_session(fake_in_string)";
    let _ = msg;
    verify_session(v, raw).is_some()
}
"#,
    );
    write_file(
        &repo,
        "src/api.rs",
        r#"use crate::service::authorize_order;
use crate::TokenVerifier;

#[post("/orders")]
pub fn handle_post_order(v: &TokenVerifier, body: &str) -> u16 {
    if authorize_order(v, body) { 200 } else { 401 }
}
"#,
    );
    write_file(
        &repo,
        "tests/auth_test.rs",
        r#"use zen_demo::auth::{TokenVerifier, verify_session};

pub struct MockTokenVerifier;

#[test]
fn test_verify_session_rejects_empty() {
    let v = TokenVerifier { secret: [0; 32] };
    assert!(verify_session(&v, "").is_none());
}
"#,
    );

    assert!(Command::new("git").args(["add", "."]).current_dir(&repo).status().unwrap().success());
    assert!(
        Command::new("git")
            .args(["commit", "-q", "-m", "init"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success()
    );

    let opened = open_or_build_index_in(&repo, true, Some(&cache)).unwrap();

    // 1. `def TokenVerifier`: canonical struct in `src/auth.rs` MUST rank #1 ahead of `pub use` re-export in `src/lib.rs`!
    let (def_txt, found) = run_def(&opened.index, "TokenVerifier", false, false).unwrap();
    assert!(found);
    let lines: Vec<&str> = def_txt.lines().collect();
    assert!(
        lines[0].starts_with("src/auth.rs:"),
        "expected canonical struct first, got: {def_txt}"
    );
    assert!(def_txt.contains("[re-export]"), "expected re-export tagged: {def_txt}");

    // 2. Qualified `def TokenVerifier.check` vs nonexistent qualifier `NoSuchType.check`
    let (qdef, qfound) = run_def(&opened.index, "TokenVerifier.check", false, false).unwrap();
    assert!(qfound);
    assert!(qdef.contains("src/auth.rs:"));
    let (_, bad_qfound) = run_def(&opened.index, "NoSuchType.check", false, false).unwrap();
    assert!(!bad_qfound, "mismatched qualifier must not fall back to unrelated type");

    // 2b. `refs` with BOTH `--callers` and `--impls` unions both sections
    let (both_out, both_found) = run_refs(
        &opened.index,
        &RefsOpts {
            symbol: "VerifierBackend".into(),
            callers_only: true,
            impls_only: true,
            no_tests: false,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(both_found && both_out.contains("TokenVerifier"));

    // 2c. Clean `impact --git-diff` reports clean state (`found == true`), while unknown target fails (`found == false`)
    let (clean_diff, clean_ok) = run_impact(
        &opened.ws,
        &opened.index,
        &ImpactOpts { target: None, git_diff: true, max_depth: 2, json: false },
        false,
    )
    .unwrap();
    assert!(clean_ok && clean_diff.contains("No uncommitted git changes"));
    let (_, missing_imp) = run_impact(
        &opened.ws,
        &opened.index,
        &ImpactOpts {
            target: Some("totally_unknown_symbol_xyz".into()),
            git_diff: false,
            max_depth: 2,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(!missing_imp, "nonexistent impact target must return found == false");

    // 3. `refs verify_session`: separates prod caller (`authorize_order`) from test caller (`test_verify_session_rejects_empty`), ignoring comment/string
    let (refs_all, rfound) = run_refs(
        &opened.index,
        &RefsOpts {
            symbol: "verify_session".into(),
            callers_only: false,
            impls_only: false,
            no_tests: false,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(rfound);
    assert!(refs_all.contains("Callers (prod, 1):"), "got:\n{refs_all}");
    assert!(refs_all.contains("in authorize_order"));
    assert!(refs_all.contains("Callers (tests, 1):"));
    assert!(refs_all.contains("in test_verify_session_rejects_empty"));

    // `--no-tests` omits test callers
    let (refs_notest, _) = run_refs(
        &opened.index,
        &RefsOpts {
            symbol: "verify_session".into(),
            callers_only: true,
            impls_only: false,
            no_tests: true,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(refs_notest.contains("authorize_order"));
    assert!(!refs_notest.contains("test_verify_session_rejects_empty"));

    // `--impls` on `VerifierBackend` finds `TokenVerifier`
    let (impls_out, _) = run_refs(
        &opened.index,
        &RefsOpts {
            symbol: "VerifierBackend".into(),
            callers_only: false,
            impls_only: true,
            no_tests: false,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(impls_out.contains("TokenVerifier"), "got:\n{impls_out}");

    // 4. `impact verify_session`: finds hop-1 `authorize_order`, hop-2 `handle_post_order`, and downstream `tests/auth_test.rs`!
    let (imp_txt, imp_ok) = run_impact(
        &opened.ws,
        &opened.index,
        &ImpactOpts {
            target: Some("verify_session".into()),
            git_diff: false,
            max_depth: 4,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(imp_ok);
    assert!(imp_txt.contains("[hop 1] src/service.rs:"), "got:\n{imp_txt}");
    assert!(imp_txt.contains("[hop 2] src/api.rs:"), "got:\n{imp_txt}");
    assert!(imp_txt.contains("tests/auth_test.rs"), "got:\n{imp_txt}");

    // 5. Modify `src/auth.rs` without committing and verify `impact --git-diff` catches affected re-exports & callers!
    write_file(
        &repo,
        "src/auth.rs",
        &format!("{}\n// dirty edit\n", fs::read_to_string(repo.join("src/auth.rs")).unwrap()),
    );
    let reopened = open_or_build_index_in(&repo, false, Some(&cache)).unwrap();
    assert!(reopened.rebuilt, "dirty edit must automatically invalidate warm index");
    let (diff_imp, _) = run_impact(
        &reopened.ws,
        &reopened.index,
        &ImpactOpts { target: None, git_diff: true, max_depth: 4, json: true },
        false,
    )
    .unwrap();
    assert!(diff_imp.contains("handle_post_order"), "git-diff impact JSON: {diff_imp}");
    assert!(diff_imp.contains("TokenVerifier"), "git-diff reexport JSON: {diff_imp}");

    // 6. `slice` supports `file:sym`, `file::sym`, bare `sym`, and `Type::method`, including helper stubs!
    let (slice_txt, s_ok) =
        run_slice(&reopened.ws, &reopened.index, "src/auth.rs:verify_session", false, false)
            .unwrap();
    assert!(s_ok);
    assert!(slice_txt.contains("Validates a token and returns user ID."));
    assert!(slice_txt.contains("#[inline]"));
    assert!(slice_txt.contains("Same-file referenced helper signatures:"));
    assert!(slice_txt.contains("fn decode_hex(s: &str) -> bool"));

    let (bare_slice, bs_ok) =
        run_slice(&reopened.ws, &reopened.index, "verify_session", false, false).unwrap();
    assert!(bs_ok && bare_slice == slice_txt);
    let (dc_slice, dc_ok) =
        run_slice(&reopened.ws, &reopened.index, "src/auth.rs::verify_session", false, false)
            .unwrap();
    assert!(dc_ok && dc_slice == slice_txt);
    let (qual_slice, qs_ok) =
        run_slice(&reopened.ws, &reopened.index, "TokenVerifier::check", false, false).unwrap();
    assert!(qs_ok && qual_slice.contains("fn check(&self, tok: &str)"));
    let (file_qual_slice, fqs_ok) =
        run_slice(&reopened.ws, &reopened.index, "src/auth.rs:TokenVerifier::check", false, false)
            .unwrap();
    assert!(fqs_ok && file_qual_slice == qual_slice);
    let (_, bad_file_ok) =
        run_slice(&reopened.ws, &reopened.index, "src/nonexistent.rs:verify_session", true, false)
            .unwrap();
    assert!(!bad_file_ok, "nonexistent file in slice spec must not fall back to another file");
    let (_, oob_line_ok) =
        run_slice(&reopened.ws, &reopened.index, "src/auth.rs:99999", false, false).unwrap();
    assert!(!oob_line_ok, "out-of-bounds line slice must return found == false");

    // 7. `outline --budget 60` strictly respects token ceiling in both text and JSON modes
    let out_budget = run_outline(
        &reopened.ws,
        &reopened.index,
        &OutlineOpts {
            scope_rel: String::new(),
            max_depth: None,
            exported_only: true,
            token_budget: Some(60),
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(!out_budget.is_empty());
    assert!(out_budget.len() < 320, "budgeted outline exceeded token cap: {}", out_budget.len());
    let out_json_budget = run_outline(
        &reopened.ws,
        &reopened.index,
        &OutlineOpts {
            scope_rel: String::new(),
            max_depth: None,
            exported_only: true,
            token_budget: Some(80),
            json: true,
        },
        false,
    )
    .unwrap();
    assert!(out_json_budget.starts_with("{\"files\":[") && out_json_budget.len() < 600);

    // 8. `refs --json` includes `"reexports"`, multi-dot `pkg.TokenVerifier.check` resolves in `def`,
    // and `impact` accepts an absolute path inside the workspace!
    let (refs_json, rj_ok) = run_refs(
        &reopened.index,
        &RefsOpts {
            symbol: "TokenVerifier".into(),
            callers_only: false,
            impls_only: false,
            no_tests: false,
            json: true,
        },
        false,
    )
    .unwrap();
    assert!(rj_ok && refs_json.contains("\"reexports\":[{\"path\":\"src/lib.rs\""));

    let (mdot_out, mdot_ok) =
        run_def(&reopened.index, "pkg.auth.TokenVerifier.check", false, false).unwrap();
    assert!(mdot_ok && mdot_out.contains("src/auth.rs:"));

    let abs_auth = repo.join("src/auth.rs").to_string_lossy().into_owned();
    let (abs_imp, abs_imp_ok) = run_impact(
        &reopened.ws,
        &reopened.index,
        &ImpactOpts { target: Some(abs_auth), git_diff: false, max_depth: 3, json: false },
        false,
    )
    .unwrap();
    assert!(abs_imp_ok && abs_imp.contains("src/api.rs"), "got:\n{abs_imp}");

    // 9. Instance method call (`svc.settle_invoice(id)`) in `refs` & `impact`,
    // barrel re-export hop depth (`hop == 1`), and non-Git `-C <dir>` CLI resolution!
    let non_git = scratch.path().join("plain_dir_proj");
    fs::create_dir_all(non_git.join("sub")).unwrap();
    fs::write(
        non_git.join("sub/mod.rs"),
        "pub struct BillingService;\nimpl BillingService { pub fn settle_invoice(&self, id: u64) -> bool { id > 0 } }\npub struct OtherType;\nimpl OtherType { pub fn settle_invoice(id: u64) -> bool { id == 0 } }\npub fn local_fn() -> i32 { 7 }\n",
    )
    .unwrap();
    fs::write(non_git.join("barrel.rs"), "pub use crate::sub::BillingService;\n").unwrap();
    fs::write(
        non_git.join("main.rs"),
        "mod sub;\nmod barrel;\npub fn entry_caller(svc: &sub::BillingService) -> bool {\n    let _ = sub::OtherType::settle_invoice(0);\n    let _ = sub::local_fn();\n    svc.settle_invoice(42)\n}\n",
    )
    .unwrap();

    let opened_ng = open_or_build_index_in(&non_git, true, Some(&cache)).unwrap();
    let (inst_refs, inst_ok) = run_refs(
        &opened_ng.index,
        &RefsOpts {
            symbol: "BillingService::settle_invoice".into(),
            callers_only: true,
            impls_only: false,
            no_tests: true,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(
        inst_ok && inst_refs.contains("main.rs:6"),
        "qualified method refs must include instance call svc.settle_invoice(42) on line 6, got:\n{inst_refs}"
    );
    assert!(
        !inst_refs.contains("main.rs:4"),
        "OtherType::settle_invoice static call on line 4 must NOT match BillingService::settle_invoice! got:\n{inst_refs}"
    );

    let (reexp_imp, reexp_ok) = run_impact(
        &opened_ng.ws,
        &opened_ng.index,
        &ImpactOpts {
            target: Some("BillingService".into()),
            git_diff: false,
            max_depth: 1,
            json: true,
        },
        false,
    )
    .unwrap();
    assert!(
        reexp_ok && reexp_imp.contains("\"hop\":1,\"path\":\"barrel.rs\""),
        "re-export barrel file must appear in impacted_files at hop 1, got:\n{reexp_imp}"
    );

    let sl_out = std::process::Command::new(env!("CARGO_BIN_EXE_zmap"))
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-C", non_git.to_str().unwrap(), "slice", "sub/mod.rs:local_fn"])
        .output()
        .unwrap();
    assert!(
        sl_out.status.success(),
        "non-Git `zmap -C <dir> slice sub/mod.rs:local_fn` must succeed"
    );
    let im_out = std::process::Command::new(env!("CARGO_BIN_EXE_zmap"))
        .env("ZMAP_CACHE_DIR", &cache)
        .args(["-C", non_git.to_str().unwrap(), "impact", "sub/mod.rs"])
        .output()
        .unwrap();
    assert!(im_out.status.success(), "non-Git `zmap -C <dir> impact sub/mod.rs` must succeed");

    // Monorepo `-C crates/b slice src/lib.rs:only_in_b`, TS overload body-over-prototype
    // on `file:sym`, `.mts` ESM resolution, and Rust `mod.rs` priority over `index.rs`!
    let mono = scratch.path().join("mono_ws");
    fs::create_dir_all(mono.join(".git/info")).unwrap();
    fs::create_dir_all(mono.join("crates/a/src")).unwrap();
    fs::create_dir_all(mono.join("crates/b/src/foo")).unwrap();
    fs::write(mono.join("crates/a/src/lib.rs"), "pub fn only_in_a() -> i32 { 1 }\n").unwrap();
    fs::write(
        mono.join("crates/b/src/lib.rs"),
        "mod foo;\npub fn only_in_b() -> i32 { foo::from_mod_rs() }\n",
    )
    .unwrap();
    fs::write(mono.join("crates/b/src/foo/index.rs"), "pub fn wrong_index_rs() -> i32 { 0 }\n")
        .unwrap();
    fs::write(mono.join("crates/b/src/foo/mod.rs"), "pub fn from_mod_rs() -> i32 { 9 }\n").unwrap();
    fs::write(mono.join("crates/b/src/esm.mts"), "export function esmTarget() { return 1; }\n")
        .unwrap();
    fs::write(
        mono.join("crates/b/src/caller.ts"),
        "import { esmTarget } from './esm.mjs';\nexport function parseOverload(x: string): number;\nexport function parseOverload(x: string | number): number {\n  return esmTarget();\n}\n",
    )
    .unwrap();

    let opened_mono = open_or_build_index_in(&mono, true, Some(&cache)).unwrap();
    let (sl_b, sl_b_ok) = zenmap::query::run_slice_in_dir(
        &opened_mono.ws,
        &opened_mono.index,
        "src/lib.rs:only_in_b",
        Some(&mono.join("crates/b")),
        false,
        false,
    )
    .unwrap();
    assert!(
        sl_b_ok && sl_b.contains("only_in_b"),
        "monorepo -C crates/b slice src/lib.rs:only_in_b failed: {sl_b}"
    );
    let (sl_ov, sl_ov_ok) = run_slice(
        &opened_mono.ws,
        &opened_mono.index,
        "crates/b/src/caller.ts:parseOverload",
        false,
        false,
    )
    .unwrap();
    assert!(
        sl_ov_ok && sl_ov.contains("return esmTarget()"),
        "slice file:symbol picked 1-line overload prototype instead of body: {sl_ov}"
    );
    let (imp_mts, imp_mts_ok) = run_impact(
        &opened_mono.ws,
        &opened_mono.index,
        &ImpactOpts {
            target: Some("crates/b/src/esm.mts".into()),
            git_diff: false,
            max_depth: 1,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(
        imp_mts_ok && imp_mts.contains("crates/b/src/caller.ts"),
        ".mjs -> .mts module resolution failed: {imp_mts}"
    );
    let (imp_mod, imp_mod_ok) = run_impact(
        &opened_mono.ws,
        &opened_mono.index,
        &ImpactOpts {
            target: Some("crates/b/src/foo/mod.rs".into()),
            git_diff: false,
            max_depth: 1,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(
        imp_mod_ok && imp_mod.contains("crates/b/src/lib.rs"),
        "index.rs hijacked Rust mod.rs directory resolution: {imp_mod}"
    );
}

#[test]
fn v014_cpp_ctor_braces_typedefs_cjs_require_priv_hash_and_fixtures() {
    let scratch = TestScratchDir::new("v014_scanners");
    let ws = scratch.path().join("ws");
    let cache = scratch.path().join("cache");
    std::fs::create_dir_all(ws.join("include/core")).unwrap();
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::create_dir_all(ws.join("app/lib")).unwrap();

    // 1. C/C++: C++11 brace member initializers, typedef struct/fn-ptr/array, inline namespace, concept, include/
    std::fs::write(
        ws.join("include/core/widget.hpp"),
        "inline namespace v1 {\n\
         template<typename T>\n\
         concept Renderable = sizeof(T) > 0;\n\
         typedef struct RawRect {\n\
             int w;\n\
             int h;\n\
         } RectBox;\n\
         typedef int (*DrawCallback)(int, int);\n\
         typedef float Mat4x4[4][4];\n\
         class Widget {\n\
             int w_;\n\
             int h_;\n\
         public:\n\
             Widget(int w, int h) : w_{w}, h_{h} {\n\
                 init_gpu_surface();\n\
             }\n\
         };\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("src/widget.cpp"),
        "#include \"core/widget.hpp\"\nvoid init_gpu_surface() {}\n",
    )
    .unwrap();

    // 2. Rust: const/static initializer calls + Go: Fuzz*/Example* test flags
    std::fs::write(
        ws.join("src/init.rs"),
        "pub fn build_table() -> u32 { 42 }\n\
         pub static GLOBAL_TABLE: u32 = build_table();\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("src/fuzz_sample.go"),
        "package main\n\
         func ProdRun() {}\n\
         func FuzzParser(b []byte) { ProdRun() }\n\
         func ExampleProdRun() { ProdRun() }\n",
    )
    .unwrap();

    // 3. Python: @pytest.fixture + class Enum/constants + Pydantic Field(...) call
    std::fs::write(
        ws.join("src/models.py"),
        concat!(
            "import pytest\n",
            "def Field(default=None):\n",
            "    return default\n",
            "class OrderStatus(Enum):\n",
            "    PENDING = 1\n",
            "    PAID = 2\n",
            "class OrderModel:\n",
            "    amount: int = Field(default=0)\n",
            "@pytest.fixture\n",
            "def db_session():\n",
            "    return OrderStatus()\n",
        ),
    )
    .unwrap();

    // 4. JS/TS: CommonJS require(...) edges, Next.js root `@/app/lib/db` alias, ES2022 `#private`
    std::fs::write(
        ws.join("app/lib/db.ts"),
        "export class PoolConn {\n\
             #authenticate(token: string) { return token.length > 0; }\n\
             open(tok: string) { return this.#authenticate(tok); }\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("app/route.ts"),
        "import { PoolConn } from '@/app/lib/db';\n\
         export function handleReq() { return new PoolConn().open('ok'); }\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("src/legacy_ helper.cjs").with_file_name("legacy_helper.cjs"),
        "module.exports = { runLegacy: function() {} };\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("src/consumer.cjs"),
        "const { runLegacy } = require('./legacy_helper.cjs');\n\
         function entryCjs() { runLegacy(); }\n",
    )
    .unwrap();

    let opened = zenmap::index::open_or_build_index_in(&ws, false, Some(&cache)).unwrap();

    // Verify C++11 brace member-initializer constructor slices the FULL body (`init_gpu_surface`), not `{w}`!
    let (ctor_sl, ctor_ok) =
        run_slice(&opened.ws, &opened.index, "widget.hpp:Widget::Widget", false, false).unwrap();
    assert!(
        ctor_ok && ctor_sl.contains("init_gpu_surface()"),
        "C++11 brace initializer truncated constructor slice: {ctor_sl}"
    );
    for sym in ["RectBox", "RawRect", "DrawCallback", "Mat4x4", "Renderable"] {
        let (_, ok) = run_def(&opened.index, sym, false, false).unwrap();
        assert!(ok, "missing C/C++ symbol `{sym}`");
    }
    let (inc_imp, inc_ok) = run_impact(
        &opened.ws,
        &opened.index,
        &ImpactOpts {
            target: Some("include/core/widget.hpp".into()),
            git_diff: false,
            max_depth: 1,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(inc_ok && inc_imp.contains("src/widget.cpp"), "include/ resolution failed: {inc_imp}");

    // Verify Rust `static` initializer call edge
    let (rs_refs, rs_ok) = run_refs(
        &opened.index,
        &RefsOpts {
            symbol: "build_table".into(),
            callers_only: true,
            impls_only: false,
            no_tests: false,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(rs_ok && rs_refs.contains("GLOBAL_TABLE"), "missed static init call: {rs_refs}");

    // Verify Go Fuzz*/Example* & Python @pytest.fixture respect `no_tests`
    let (go_refs_notest, _) = run_refs(
        &opened.index,
        &RefsOpts {
            symbol: "ProdRun".into(),
            callers_only: true,
            impls_only: false,
            no_tests: true,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(
        !go_refs_notest.contains("FuzzParser") && !go_refs_notest.contains("ExampleProdRun"),
        "Go Fuzz/Example leaked past --no-tests: {go_refs_notest}"
    );
    let (_, fix_found_all) = run_def(&opened.index, "db_session", false, false).unwrap();
    assert!(fix_found_all);
    let (py_field_refs, py_f_ok) = run_refs(
        &opened.index,
        &RefsOpts {
            symbol: "Field".into(),
            callers_only: true,
            impls_only: false,
            no_tests: false,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(py_f_ok && py_field_refs.contains("models.py"), "missed class Field() call");
    assert!(run_def(&opened.index, "OrderStatus::PENDING", false, false).unwrap().1);

    // Verify ES2022 `#authenticate` def + `this.#authenticate()` ref + Next.js `@/` + CommonJS `require`
    let (priv_def, priv_ok) =
        run_def(&opened.index, "PoolConn::#authenticate", true, false).unwrap();
    assert!(
        priv_ok && !priv_def.contains("\"exported\":true"),
        "ES2022 #private method missing or wrongly exported: {priv_def}"
    );
    let (priv_refs, pr_ok) = run_refs(
        &opened.index,
        &RefsOpts {
            symbol: "#authenticate".into(),
            callers_only: true,
            impls_only: false,
            no_tests: false,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(pr_ok && priv_refs.contains("open"), "missed this.#authenticate() call: {priv_refs}");

    let (alias_imp, alias_ok) = run_impact(
        &opened.ws,
        &opened.index,
        &ImpactOpts {
            target: Some("app/lib/db.ts".into()),
            git_diff: false,
            max_depth: 1,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(alias_ok && alias_imp.contains("app/route.ts"), "root @/ alias failed: {alias_imp}");

    let (cjs_imp, cjs_ok) = run_impact(
        &opened.ws,
        &opened.index,
        &ImpactOpts {
            target: Some("src/legacy_helper.cjs".into()),
            git_diff: false,
            max_depth: 1,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(cjs_ok && cjs_imp.contains("src/consumer.cjs"), "CJS require edge failed: {cjs_imp}");

    // Verify `,` and `+` line selectors on `slice`
    let (comma_sl, comma_ok) =
        run_slice(&opened.ws, &opened.index, "src/init.rs:1,2", false, false).unwrap();
    assert!(comma_ok && comma_sl.contains("GLOBAL_TABLE"));
    let (plus_sl, plus_ok) =
        run_slice(&opened.ws, &opened.index, "src/init.rs:1+1", false, false).unwrap();
    assert!(plus_ok && plus_sl.contains("GLOBAL_TABLE"));
}

#[test]
fn v0115_grok5_scanner_and_query_regressions() {
    let scratch = TestScratchDir::new("v0115_grok5");
    let cache = scratch.path().join("cache");
    let ws = scratch.path().join("poly_ws");
    fs::create_dir_all(ws.join(".git/info")).unwrap();
    fs::create_dir_all(ws.join("src/foo")).unwrap();
    fs::create_dir_all(ws.join("src/foo-bar")).unwrap();
    fs::create_dir_all(ws.join("gen")).unwrap();
    fs::write(ws.join(".gitignore"), "gen/\n").unwrap();

    // 1. C/C++ `#if 0 /*/` panic repro + CRLF backslash continuation + plain `~Widget()` destructor
    fs::write(
        ws.join("src/edge.cpp"),
        "const char* MSG = \"hello \\\r\nworld\";\r\nclass Widget {\r\npublic:\r\n  Widget() {}\r\n  ~Widget() {}\r\n};\r\n#if 0\n/*/",
    )
    .unwrap();

    // 2. Go unclosed `import (` panic repro + `interface{}` return type + `const (...)` trailing comment
    fs::write(ws.join("src/broken_imp.go"), "package main\nimport (").unwrap();
    fs::write(
        ws.join("src/good.go"),
        "\u{FEFF}package main\nconst (\n\tAlpha = 1 // comment\n\tBeta = 2\n)\nfunc MakeAny() interface{} { return Alpha }\n",
    )
    .unwrap();

    // 3. Rust `Colon2` TypeRef, documented enum variants, `let x = x()`, `#[cfg(any(test, feature = "std"))]`, trait `--kind`
    fs::write(
        ws.join("src/foo.rs"),
        "pub trait StorageEngine {\n    fn load(&self);\n}\npub enum Mode {\n    /// Documented variant\n    Fast,\n    #[allow(dead_code)]\n    Safe,\n}\npub mod api {\n    pub struct Payload;\n}\npub fn config() -> i32 { 7 }\n#[cfg(any(test, feature = \"std\"))]\npub fn prod_bridge(_p: api::Payload) -> i32 {\n    let config = config();\n    config\n}\n",
    )
    .unwrap();
    fs::write(ws.join("src/foo/nested.rs"), "pub fn inside_foo_dir() -> i32 { 1 }\n").unwrap();
    fs::write(ws.join("src/foo-bar/other.rs"), "pub fn inside_foobar() -> i32 { 2 }\n").unwrap();

    // 4. Python UTF-8 BOM + `session = session()` + `re.match()` + imported callback passed by value
    fs::write(ws.join("src/handlers.py"), "\u{FEFF}def on_event(ev):\n    return ev\n").unwrap();
    fs::write(
        ws.join("src/app.py"),
        "from handlers import on_event\ndef session():\n    return 1\ndef boot(re, bus):\n    s = re.match('a', 'a')\n    session = session()\n    bus.register(on_event)\n    return (s, session)\n",
    )
    .unwrap();

    // 5. TS `const enum`, UTF-8 `Café` scope for outline filter, field `name` vs `username_valid`
    fs::write(
        ws.join("src/types.ts"),
        "export const enum TokenKind {\n  Ident = 1,\n}\nexport class Café {\n  brew(): number { return TokenKind.Ident; }\n}\nexport interface Account {\n  name: string;\n}\nexport function username_valid(u: string): boolean { return u.length > 0; }\n",
    )
    .unwrap();

    // 6. Gitignored `gen/config.py` vs indexed `src/config.py`
    fs::write(
        ws.join("src/config.py"),
        "REAL_SRC_CFG = 1\ndef load_cfg():\n    return REAL_SRC_CFG\n",
    )
    .unwrap();
    fs::write(ws.join("gen/config.py"), "GENERATED_CFG_SENTINEL = 999\n").unwrap();

    let opened = open_or_build_index_in(&ws, false, Some(&cache)).unwrap();

    // C++ `~Widget`, CRLF string not eating `class Widget`, Go `MakeAny` & `Beta`, TS `TokenKind`
    assert!(
        run_def(&opened.index, "~Widget", false, false).unwrap().1,
        "missing ~Widget destructor"
    );
    assert!(
        run_def(&opened.index, "MakeAny", false, false).unwrap().1,
        "UTF-8 BOM or interface{{}} broke Go MakeAny"
    );
    assert!(
        run_def(&opened.index, "Beta", false, false).unwrap().1,
        "Go const // comment ate Beta"
    );
    let (tk_def, tk_ok) = run_def(&opened.index, "TokenKind", true, false).unwrap();
    assert!(tk_ok && tk_def.contains("\"kind\":\"enum\""), "TS const enum misparsed: {tk_def}");

    // Rust `Colon2` TypeRef `api::Payload`, `let config = config()`, non-test `#[cfg(any(test, ...))]`, documented enum variant
    let (pl_refs, pl_ok) = run_refs(
        &opened.index,
        &RefsOpts {
            symbol: "api::Payload".into(),
            callers_only: true,
            impls_only: false,
            no_tests: true,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(
        pl_ok && pl_refs.contains("prod_bridge"),
        "Colon2 TypeRef or #[cfg(any(test,...))] failed: {pl_refs}"
    );

    let (cfg_refs, cfg_ok) = run_refs(
        &opened.index,
        &RefsOpts {
            symbol: "config".into(),
            callers_only: true,
            impls_only: false,
            no_tests: true,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(
        cfg_ok && cfg_refs.contains("prod_bridge"),
        "let config = config() shadowed RHS call: {cfg_refs}"
    );

    // Python `session = session()`, `re.match()`, and imported callback `on_event` passed by value!
    let (sess_refs, sess_ok) = run_refs(
        &opened.index,
        &RefsOpts {
            symbol: "session".into(),
            callers_only: true,
            impls_only: false,
            no_tests: false,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(
        sess_ok && sess_refs.contains("boot"),
        "session = session() shadowed RHS call: {sess_refs}"
    );
    let (m_refs, m_ok) = run_refs(
        &opened.index,
        &RefsOpts {
            symbol: "match".into(),
            callers_only: true,
            impls_only: false,
            no_tests: false,
            json: false,
        },
        false,
    )
    .unwrap();
    assert!(m_ok && m_refs.contains("boot"), "re.match() dropped as keyword: {m_refs}");

    let cb_out = std::process::Command::new(env!("CARGO_BIN_EXE_zmap"))
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["refs", "on_event"])
        .output()
        .unwrap();
    assert!(cb_out.status.success());
    let cb_s = String::from_utf8_lossy(&cb_out.stdout);
    assert!(
        cb_s.contains("app.py:7") && cb_s.contains("boot"),
        "imported callback value-ref missed: {cb_s}"
    );

    // `--kind trait` and UTF-8 `Café` outline selector (panic #3 repro!)
    let trait_out = std::process::Command::new(env!("CARGO_BIN_EXE_zmap"))
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["def", "StorageEngine", "--kind", "trait"])
        .output()
        .unwrap();
    assert!(trait_out.status.success(), "--kind trait missed SymKind::Trait");

    let utf8_outline = std::process::Command::new(env!("CARGO_BIN_EXE_zmap"))
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["outline", "src/types.ts:ab"])
        .output()
        .unwrap();
    assert_ne!(utf8_outline.status.code(), Some(101), "UTF-8 Café scope panicked!");

    // `src/foo` directory scope when `src/foo.rs` and `src/foo-bar/` also exist!
    let dir_outline = std::process::Command::new(env!("CARGO_BIN_EXE_zmap"))
        .env("ZMAP_CACHE_DIR", &cache)
        .current_dir(&ws)
        .args(["outline", "src/foo"])
        .output()
        .unwrap();
    assert!(dir_outline.status.success());
    assert!(
        String::from_utf8_lossy(&dir_outline.stdout).contains("inside_foo_dir"),
        "src/foo.rs shadowed src/foo/ directory scope: {}",
        String::from_utf8_lossy(&dir_outline.stdout)
    );

    // `file:12:40` (`Single(12)`) vs `<citing_code>` `1:4:src/foo.rs` (`Range(1, 4)`)
    let col_sl = run_slice(&opened.ws, &opened.index, "src/foo.rs:2:40", false, false).unwrap();
    assert!(
        col_sl.1 && col_sl.0.contains("fn load") && !col_sl.0.contains("prod_bridge"),
        "file:line:col treated col as end line: {}",
        col_sl.0
    );
    let cite_sl = run_slice(&opened.ws, &opened.index, "1:3:src/foo.rs", false, false).unwrap();
    assert!(cite_sl.1 && cite_sl.0.contains("StorageEngine"));

    // Exact field `name` in `src/types.ts:name` beats substring `username_valid`!
    let fld_sl = run_slice(&opened.ws, &opened.index, "src/types.ts:name", false, false).unwrap();
    assert!(
        fld_sl.1 && fld_sl.0.contains("interface Account"),
        "substring username_valid hijacked exact field name: {}",
        fld_sl.0
    );

    // Gitignored `gen/config.py:1-1` reads `gen/config.py`, NOT fuzzy `src/config.py`!
    let gen_sl = run_slice(&opened.ws, &opened.index, "gen/config.py:1-1", false, false).unwrap();
    assert!(
        gen_sl.1 && gen_sl.0.contains("GENERATED_CFG_SENTINEL"),
        "gen/config.py hijacked to src/config.py: {}",
        gen_sl.0
    );

    // Non-Git workspace content pool reuse (`pool_hits > 0` on incremental edit!)
    let non_git = scratch.path().join("plain_dir_pool");
    fs::create_dir_all(non_git.join("src")).unwrap();
    fs::write(non_git.join("src/a.rs"), "pub fn unchanged_fn() -> i32 { 1 }\n").unwrap();
    fs::write(non_git.join("src/b.rs"), "pub fn mutable_fn() -> i32 { 2 }\n").unwrap();
    let ng1 = open_or_build_index_in(&non_git, false, Some(&cache)).unwrap();
    assert!(ng1.rebuilt);
    fs::write(non_git.join("src/b.rs"), "pub fn mutable_fn() -> i32 { 3 }\n").unwrap();
    let ng2 = open_or_build_index_in(&non_git, false, Some(&cache)).unwrap();
    assert!(ng2.rebuilt);
    assert!(
        ng2.build_stats.as_ref().is_some_and(|b| b.pool_hits >= 1),
        "expected non-Git pool reuse on unchanged src/a.rs, got {:?}",
        ng2.build_stats
    );
}
