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

    // 9. Round 4 instance method call (`svc.settle_invoice(id)`) in `refs` & `impact`,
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

    let code_sl = zenmap::cli::run_from_args(vec![
        "zmap".into(),
        "-C".into(),
        non_git.to_string_lossy().into_owned(),
        "slice".into(),
        "sub/mod.rs:local_fn".into(),
    ]);
    assert_eq!(code_sl, 0, "non-Git `zmap -C <dir> slice sub/mod.rs:local_fn` must succeed");
    let code_im = zenmap::cli::run_from_args(vec![
        "zmap".into(),
        "-C".into(),
        non_git.to_string_lossy().into_owned(),
        "impact".into(),
        "sub/mod.rs".into(),
    ]);
    assert_eq!(code_im, 0, "non-Git `zmap -C <dir> impact sub/mod.rs` must succeed");

    // Round 6 regressions: monorepo `-C crates/b slice src/lib.rs:only_in_b`, TS overload body-over-prototype
    // on `file:sym`, `.mts` ESM resolution, and Rust `mod.rs` priority over `index.rs`!
    let mono = scratch.path().join("mono_r6");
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
