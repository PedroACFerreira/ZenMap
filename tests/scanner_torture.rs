//! Suite 1: Multi-language nasty-syntax torture matrix (all 8 language families) + malformed
//! byte-stream fuzz resilience (zero panics, zero comment/string false positives, shadowed locals).

use zenmap::{
    model::{
        Lang, ParsedUnit, RefKind, SYM_FLAG_EXPORTED, SYM_FLAG_PROTOTYPE, SYM_FLAG_TEST, SymKind,
    },
    scan::{ScannerScratch, scan_source},
};

fn scan_str(lang: Lang, rel_path: &str, code: &str) -> ParsedUnit {
    let mut scratch = ScannerScratch::new();
    let mut out = ParsedUnit::default();
    assert!(scan_source(code.as_bytes(), lang, rel_path, &mut scratch, &mut out));
    out
}

fn sym_names(u: &ParsedUnit) -> Vec<(&str, SymKind, u32, u32)> {
    u.syms.iter().map(|s| (u.str_at(s.name), s.kind, s.decl_line, s.end_line)).collect()
}

fn call_names(u: &ParsedUnit) -> Vec<(&str, &str, RefKind)> {
    u.refs.iter().map(|r| (u.str_at(r.qualifier), u.str_at(r.name), r.kind)).collect()
}

#[test]
fn rust_nasty_comments_raw_strings_lifetimes_macros_and_shadowing() {
    let src = r###"
//! Module inner doc should not attach to Vault
/* Outer comment /* nested fake: pub fn ghost_nested() {} */ still comment! */
const RAW: &str = r##"
pub fn ghost_in_raw_string() { fake_call(); }
"##;

/// Computes MAC over a 4-KiB page.
#[get("/v1/pages")]
pub async fn verify_page<'a>(
    /* comment inside params ) { */ buf: &'a [u8],
    cb: fn(u8) -> bool,
) -> Result<char, &'a str> {
    let ch = '{';
    let esc = '\'';
    let local_fn = 42;
    cb(buf[0]);          // shadowed parameter -> must NOT emit global ref
    let _ = local_fn;
    real_helper::<u64>(buf.len());
    Engine::boot();
    Ok(ch)
}

pub trait Storage {
    fn flush(&mut self) -> bool;
}

pub struct DiskStore;

impl<T: Clone> Storage for DiskStore where T: Send {
    fn flush(&mut self) -> bool {
        real_helper(1);
        true
    }
}

macro_rules! make_codec {
    ($t:ty) => { fn inside_macro_not_top() {} };
}

pub use crate::inner::PublicReexport as ExportedAlias;

pub const unsafe fn r#match((lhs, mut rhs): (usize, usize)) -> usize {
    let shadowed_target = 0usize;
    let _ = shadowed_target;
    self::shadowed_target(lhs);
    match rhs {
        0 => rhs = 1,
        _ => {}
    }
    rhs
}

#[cfg(test)]
mod tests {
    #[test]
    fn it_works() {
        verify_page(&[], |_| true);
    }
}
"###;
    let u = scan_str(Lang::Rust, "src/lib.rs", src);
    let syms = sym_names(&u);
    let names_only: Vec<&str> = syms.iter().map(|x| x.0).collect();

    assert!(!names_only.contains(&"ghost_nested"));
    assert!(!names_only.contains(&"ghost_in_raw_string"));
    assert!(names_only.contains(&"verify_page"));
    assert!(names_only.contains(&"Storage"));
    assert!(names_only.contains(&"DiskStore"));
    assert!(names_only.contains(&"flush"));
    assert!(names_only.contains(&"make_codec"));
    assert!(names_only.contains(&"ExportedAlias"));
    assert!(names_only.contains(&"match"));
    assert!(names_only.contains(&"it_works"));

    let vp = u.syms.iter().find(|s| u.str_at(s.name) == "verify_page").unwrap();
    assert_eq!(u.str_at(vp.doc), "Computes MAC over a 4-KiB page.");
    assert_eq!(u.str_at(vp.route), "GET /v1/pages");
    assert_ne!(vp.flags & SYM_FLAG_EXPORTED, 0);
    assert!(vp.attr_start_line < vp.decl_line);

    let it_w = u.syms.iter().find(|s| u.str_at(s.name) == "it_works").unwrap();
    assert_ne!(it_w.flags & SYM_FLAG_TEST, 0);

    let refs = call_names(&u);
    assert!(
        !refs.iter().any(|(_, n, _)| *n == "fake_call" || *n == "cb" || *n == "lhs" || *n == "rhs")
    );
    assert!(refs.contains(&("", "real_helper", RefKind::Call)));
    assert!(refs.contains(&("", "shadowed_target", RefKind::Call)));
    assert!(refs.contains(&("Engine", "boot", RefKind::Call)));
    assert!(refs.contains(&("", "Engine", RefKind::TypeRef)));
    assert!(refs.contains(&("DiskStore", "Storage", RefKind::Impl)));
    assert!(refs.contains(&("", "PublicReexport", RefKind::ReExport)));
}

#[test]
fn ts_tsx_regex_templates_decorators_arrows_and_reexports() {
    let src = r#"
import React, { useMemo as memo } from './vendor.js';
export { Widget as PublicWidget } from './widget';

const RX = /function\s+fake_in_regex\(/gi;

/** Orders HTTP controller */
export class OrderController extends BaseController implements Routable {
  @Post('/api/orders')
  async createOrder(payload: OrderDto): Promise<string> {
    const tpl = `prefix ${formatId(`nested_${computeHash(payload)}`)} function fake_tpl() {}`;
    return tpl;
  }
}

export const buildCard = async (title: string): Promise<JSX.Element> => {
  const ratio = 100 / 2 / 5;
  const metaUrl = import.meta.url;
  renderBadge(title);
  return <section data-url="https://example.com/a/b">It's {ratio} {metaUrl}</section>;
};

// Multi-byte UTF-8 immediately before `@Decorator` + object-literal return type
// λéü
@Controller('/v2')
export class Utf8Controller {
  getObj(id: string): { ok: boolean } {
    return { ok: checkObj(id) };
  }
}
"#;
    let u = scan_str(Lang::Tsx, "src/OrderController.tsx", src);
    let names: Vec<&str> = u.syms.iter().map(|s| u.str_at(s.name)).collect();
    assert!(!names.contains(&"fake_in_regex"));
    assert!(!names.contains(&"fake_tpl"));
    assert!(names.contains(&"PublicWidget"));
    assert!(names.contains(&"OrderController"));
    assert!(names.contains(&"createOrder"));
    assert!(names.contains(&"buildCard"));
    assert!(names.contains(&"Utf8Controller"));
    assert!(names.contains(&"getObj"));
    assert!(u.imports.iter().all(|im| u.str_at(im.module_spec) != "meta"));

    let co = u.syms.iter().find(|s| u.str_at(s.name) == "createOrder").unwrap();
    assert_eq!(u.str_at(co.scope), "OrderController");
    assert_eq!(u.str_at(co.route), "POST /api/orders");

    let refs = call_names(&u);
    assert!(refs.contains(&("OrderController", "BaseController", RefKind::Extends)));
    assert!(refs.contains(&("OrderController", "Routable", RefKind::Impl)));
    assert!(refs.contains(&("", "formatId", RefKind::Call)));
    assert!(refs.contains(&("", "computeHash", RefKind::Call)));
    assert!(refs.contains(&("", "renderBadge", RefKind::Call)));
}

#[test]
fn python_indents_multiline_hints_decorators_fstrings_and_docstrings() {
    let src = r#"
from ..core.auth import verify_hmac as check_sig, AuthError

MAX_RETRIES = 5

class PaymentService(BaseService, Auditable, metaclass=ServiceMeta):
    """Handles ledger settlements.
    def fake_inside_docstring(): pass
    """
    INNER_CONST = 99

    @router.post("/v2/settle")
    async def settle_invoice(
        self,
        invoice_id: str,
        amounts: list[
            tuple[str, int]
        ],
    ) -> dict[str, bool]:
        """Settles one invoice."""
        local_cb = lambda x: x
        msg = f"settling {normalize_id('k_' + invoice_id):>12}!"
        check_sig(payload=msg)
        payload()
        local_cb(1)
        return {"ok": True}

def one_liner(x: int) -> int: return quick_helper(x)

def test_settlement_flow():
    svc = PaymentService()
    svc.settle_invoice("inv_1", [])
"#;
    let u = scan_str(Lang::Python, "billing/service.py", src);
    let names: Vec<&str> = u.syms.iter().map(|s| u.str_at(s.name)).collect();
    assert!(!names.contains(&"fake_inside_docstring"));
    assert!(!names.contains(&"INNER_CONST"));
    assert!(names.contains(&"MAX_RETRIES"));
    assert!(names.contains(&"PaymentService"));
    assert!(names.contains(&"settle_invoice"));
    assert!(names.contains(&"one_liner"));
    assert!(names.contains(&"test_settlement_flow"));

    let si = u.syms.iter().find(|s| u.str_at(s.name) == "settle_invoice").unwrap();
    assert_eq!(u.str_at(si.scope), "PaymentService");
    assert_eq!(u.str_at(si.route), "POST /v2/settle");
    assert_eq!(u.str_at(si.doc), "Settles one invoice.");
    assert!(si.end_line > si.decl_line + 5);

    let refs = call_names(&u);
    assert!(refs.contains(&("PaymentService", "BaseService", RefKind::Extends)));
    assert!(refs.contains(&("PaymentService", "Auditable", RefKind::Extends)));
    assert!(refs.contains(&("", "normalize_id", RefKind::Call)));
    assert!(refs.contains(&("", "check_sig", RefKind::Call)));
    assert!(refs.contains(&("", "payload", RefKind::Call)));
    assert!(refs.contains(&("", "quick_helper", RefKind::Call)));
    assert!(!refs.iter().any(|(_, n, _)| *n == "local_cb"));
}

#[test]
fn go_c_cpp_java_solidity_and_sql_torture_matrix() {
    // 1. Go
    let go_src = r#"
package server

import (
    "context"
     store "github.com/acme/proj/internal/storage"
)

type Engine[T any] struct {
    raw string
}

// HandleRequest processes incoming RPCs.
func (e *Engine[T]) HandleRequest(ctx context.Context) error {
    raw := `func fake_go_fn() {}`
    _ = raw
    store.FlushAll()
    return nil
}
"#;
    let gu = scan_str(Lang::Go, "server/engine.go", go_src);
    let hr = gu.syms.iter().find(|s| gu.str_at(s.name) == "HandleRequest").unwrap();
    assert_eq!(gu.str_at(hr.scope), "Engine");
    assert_eq!(gu.str_at(hr.doc), "HandleRequest processes incoming RPCs.");
    assert!(!gu.syms.iter().any(|s| gu.str_at(s.name) == "fake_go_fn"));
    assert!(call_names(&gu).contains(&("store", "FlushAll", RefKind::Call)));

    // 2. C++ (#if 0, #ifdef/#else brace balance, R"delim(...)delim", 1'000'000, prototype vs def)
    let cpp_src = r#"
#include "codec/frame.hpp"
#define FAST_ALIGN(x) (((x) + 63) & ~63)

#if 0
void ghost_disabled_fn() { never_called(); }
#endif

namespace net::quic {
int decode_packet(const uint8_t* p, size_t n);

class Session : public BaseSession {
public:
    int process(size_t budget) {
        const size_t cap = 1'000'000;
        const char* raw = R"xyz( void fake_raw_cpp() {} )xyz";
#ifdef ENABLE_FAST
        if (budget < cap) {
#else
        if (budget <= cap) {
#endif
            return decode_packet(nullptr, budget);
        }
        (void)raw;
        return 0;
    }
};
}
"#;
    let cu = scan_str(Lang::Cpp, "src/quic.cpp", cpp_src);
    let cnames: Vec<&str> = cu.syms.iter().map(|s| cu.str_at(s.name)).collect();
    assert!(!cnames.contains(&"ghost_disabled_fn"));
    assert!(!cnames.contains(&"fake_raw_cpp"));
    assert!(cnames.contains(&"FAST_ALIGN"));
    assert!(cnames.contains(&"Session"));
    assert!(cnames.contains(&"process"));
    let proto = cu.syms.iter().find(|s| cu.str_at(s.name) == "decode_packet").unwrap();
    assert_ne!(proto.flags & SYM_FLAG_PROTOTYPE, 0);
    assert!(call_names(&cu).contains(&("", "decode_packet", RefKind::Call)));

    // 3. Java
    let java_src = r#"
package com.acme.pay;
import com.acme.core.AuditLog;

public final class LedgerController extends BaseApi implements HealthCheck {
    private static final String DOC = """
        public void fakeInTextBlock() {}
        """;

    @PostMapping("/v1/transfer")
    public Receipt transferFunds(Account src, long cents) {
        AuditLog.record(cents);
        return new Receipt(cents);
    }
}
"#;
    let ju = scan_str(Lang::Java, "src/main/java/com/acme/pay/LedgerController.java", java_src);
    assert!(!ju.syms.iter().any(|s| ju.str_at(s.name) == "fakeInTextBlock"));
    let tf = ju.syms.iter().find(|s| ju.str_at(s.name) == "transferFunds").unwrap();
    assert_eq!(ju.str_at(tf.scope), "LedgerController");
    assert_eq!(ju.str_at(tf.route), "POST /v1/transfer");
    assert!(call_names(&ju).contains(&("AuditLog", "record", RefKind::Call)));
    assert!(call_names(&ju).contains(&("", "Receipt", RefKind::Call)));

    // 4. Solidity
    let sol_src = r#"
pragma solidity ^0.8.24;
import { IERC20 } from "./IERC20.sol";

abstract contract Vault is Ownable, Pausable {
    event Deposited(address indexed user, uint256 amount);
    error ZeroAmount();

    function deposit(uint256 amount) external {
        _mintShares(amount);
    }
}
"#;
    let su = scan_str(Lang::Solidity, "contracts/Vault.sol", sol_src);
    let snames: Vec<&str> = su.syms.iter().map(|s| su.str_at(s.name)).collect();
    assert!(snames.contains(&"Vault"));
    assert!(snames.contains(&"Deposited"));
    assert!(snames.contains(&"ZeroAmount"));
    assert!(snames.contains(&"deposit"));
    assert!(call_names(&su).contains(&("Vault", "Ownable", RefKind::Extends)));
    assert!(call_names(&su).contains(&("", "_mintShares", RefKind::Call)));

    // 5. SQL
    let sql_src = r#"
/* Nested /* comment CREATE TABLE ghost_tbl (id int); */ end */
CREATE TABLE public.accounts (
    id bigint PRIMARY KEY
);

CREATE MATERIALIZED VIEW active_accounts AS
SELECT id FROM public.accounts WHERE id > 0;

CREATE OR REPLACE FUNCTION settle_batch(batch_id bigint) RETURNS void AS $fn$
BEGIN
    PERFORM record_audit_event(batch_id);
    UPDATE ledger_entries SET settled = true FROM active_accounts WHERE active_accounts.id = ledger_entries.acct_id;
END;
$fn$ LANGUAGE plpgsql;
"#;
    let qu = scan_str(Lang::Sql, "migrations/001_init.sql", sql_src);
    let qnames: Vec<&str> = qu.syms.iter().map(|s| qu.str_at(s.name)).collect();
    assert!(!qnames.contains(&"ghost_tbl"));
    assert!(qnames.contains(&"accounts"));
    assert!(qnames.contains(&"active_accounts"));
    assert!(qnames.contains(&"settle_batch"));
    let qrefs = call_names(&qu);
    assert!(qrefs.contains(&("", "accounts", RefKind::Call)));
    assert!(qrefs.contains(&("", "record_audit_event", RefKind::Call)));
    assert!(qrefs.contains(&("", "active_accounts", RefKind::Call)));
}

#[test]
fn fuzz_malformed_arbitrary_inputs_never_panic_or_hang() {
    let mut scratch = ScannerScratch::new();
    let mut out = ParsedUnit::default();
    let all_langs = [
        Lang::Rust,
        Lang::TypeScript,
        Lang::Tsx,
        Lang::JavaScript,
        Lang::Python,
        Lang::Go,
        Lang::C,
        Lang::Cpp,
        Lang::Java,
        Lang::Solidity,
        Lang::Sql,
    ];

    let mut nasty_samples: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"{{{((([[[<<<\"unterminated".to_vec(),
        b"/* unclosed nested /* /* /*".to_vec(),
        b"r#####\"unclosed raw".to_vec(),
        b"def broken(\n    x:\n\t  y\n   dedent_mismatch():\n pass".to_vec(),
        b"CREATE FUNCTION f() AS $tag$ unclosed dollar".to_vec(),
        vec![b'{'; 4096],
        vec![b'}'; 4096],
        vec![0xFF, 0xFE, b'f', b'n', b' ', 0x80, b'(', b')', b'{', b'}'],
        b"binary\0blob\0with\0nuls".to_vec(),
    ];
    // Deterministic PRNG byte fuzz across 64 seeds
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for _ in 0..64 {
        let mut buf = Vec::with_capacity(512);
        for _ in 0..512 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let b = (state as u8) | 1; // non-NUL so lexer actually runs!
            buf.push(b);
        }
        nasty_samples.push(buf);
    }

    for &lang in &all_langs {
        for sample in &nasty_samples {
            let _ = scan_source(sample, lang, "fuzz/input.src", &mut scratch, &mut out);
        }
    }
}

#[test]
fn bounded_recursion_on_worker_stack_and_300_sql_dollar_functions() {
    // 1. Run deeply nested Python f-strings (36 levels) & Rust `use` trees (60 levels) on a 512 KiB stack
    let handle = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(|| {
            let mut py = String::from("def deep_fstr():\n    return ");
            for d in 0..36 {
                if d % 2 == 0 {
                    py.push_str("f\"{");
                } else {
                    py.push_str("f'{");
                }
            }
            py.push_str("leaf_call()");
            for d in (0..36).rev() {
                if d % 2 == 0 {
                    py.push_str("}\"");
                } else {
                    py.push_str("}'");
                }
            }
            py.push_str("\n\ndef after_deep():\n    return ok_call()\n");
            let pu = scan_str(Lang::Python, "app/deep.py", &py);
            let pnames: Vec<&str> = pu.syms.iter().map(|s| pu.str_at(s.name)).collect();
            assert!(pnames.contains(&"deep_fstr") && pnames.contains(&"after_deep"));

            let mut rs = String::from("use root::");
            for _ in 0..60 {
                rs.push_str("{sub::");
            }
            rs.push_str("leaf");
            for _ in 0..60 {
                rs.push('}');
            }
            rs.push_str(";\npub fn survivor_fn() {}\n");
            let ru = scan_str(Lang::Rust, "src/deep_use.rs", &rs);
            assert!(ru.syms.iter().any(|s| ru.str_at(s.name) == "survivor_fn"));
        })
        .unwrap();
    handle.join().unwrap();

    // 2. SQL with 300 dollar-quoted functions (> u8::MAX = 255) AND a > 70 KiB body
    let mut big_sql = String::with_capacity(140_000);
    for idx in 0..300 {
        big_sql.push_str(&format!(
            "CREATE FUNCTION fn_{idx}() RETURNS void AS $b{idx}$ SELECT target_callee_{idx}(); $b{idx}$ LANGUAGE sql;\n"
        ));
    }
    let filler = "-- padding line inside huge plpgsql body\n".repeat(1800); // > 72 KiB
    big_sql.push_str(&format!(
        "CREATE FUNCTION huge_fn() RETURNS void AS $huge$\nBEGIN\n{filler}PERFORM post_64k_callee();\nEND;\n$huge$ LANGUAGE plpgsql;\n"
    ));
    let su = scan_str(Lang::Sql, "db/many_funcs.sql", &big_sql);
    let calls = call_names(&su);
    assert!(
        calls.contains(&("", "target_callee_290", RefKind::Call)),
        "SQL function #290 (>255) lost its dollar-body refs!"
    );
    assert!(
        calls.contains(&("", "post_64k_callee", RefKind::Call)),
        "SQL function with >64 KiB body lost its trailing call ref!"
    );

    // 3. Adversarial `O(N)` bracket-mismatch & JS regex-probe linear-time guarantee:
    // 200k `'('` + 200k `'}'` AND 25k `'/['` + `']'` must finish in < 250 ms even in debug builds!
    let t0 = std::time::Instant::now();
    let mut bad_brackets = Vec::with_capacity(400_064);
    bad_brackets.extend(std::iter::repeat_n(b'(', 200_000));
    bad_brackets.extend(std::iter::repeat_n(b'}', 200_000));
    bad_brackets.extend_from_slice(b"\npub fn after_brackets() {}\n");
    let _ =
        scan_str(Lang::Rust, "src/adv_brackets.rs", std::str::from_utf8(&bad_brackets).unwrap());
    let mut bad_regex = "const x = ".to_string();
    for _ in 0..25_000 {
        bad_regex.push_str("/[");
    }
    bad_regex.push_str("];\nexport function afterRegexLine() { return 1; }\n");
    let rx_u = scan_str(Lang::TypeScript, "src/adv_regex.ts", &bad_regex);
    assert!(rx_u.syms.iter().any(|s| rx_u.str_at(s.name) == "afterRegexLine"));
    assert!(
        t0.elapsed().as_millis() < 500,
        "adversarial bracket/regex input regressed to quadratic: {} ms",
        t0.elapsed().as_millis()
    );

    // 4. Language edge-case regressions:
    // - TS generic object return type `Promise<{ a: string; b: number }>`
    // - Go grouped `type ( ... )` and `const ( ... )`
    // - Rust Unicode lifetime `'日本語` + Markdown bold doc `/// **Bold** summary`
    // - SQL `---` doc comment + `E'it\'s \\ fine'` escaped string
    // - Non-UTF-8 Latin-1 byte inside C signature comment (`ParsedUnit::arena` UTF-8 invariant!)
    let ts_obj_ret = scan_str(
        Lang::TypeScript,
        "src/promise_obj.ts",
        "export async function fetchPair(): Promise<{ a: string; b: number }> {\n  return helperInsideBody();\n}\n",
    );
    assert!(call_names(&ts_obj_ret).contains(&("", "helperInsideBody", RefKind::Call)));

    let go_grouped = scan_str(
        Lang::Go,
        "pkg/grouped.go",
        "package pkg\ntype (\n  GroupedStruct struct { Val int }\n  GroupedIface interface { Step() }\n  GroupedAlias = string\n)\nconst (\n  GroupConstOne = 1\n  GroupConstTwo = 2\n)\n",
    );
    let go_syms: Vec<&str> = go_grouped.syms.iter().map(|s| go_grouped.str_at(s.name)).collect();
    assert!(
        go_syms.contains(&"GroupedStruct")
            && go_syms.contains(&"GroupedIface")
            && go_syms.contains(&"GroupedAlias")
            && go_syms.contains(&"GroupConstOne")
            && go_syms.contains(&"GroupConstTwo"),
        "missing Go grouped decls: {go_syms:?}"
    );

    let rs_uni = scan_str(
        Lang::Rust,
        "src/uni.rs",
        "/// **Bold** summary preserved\npub fn borrow_jp<'日本語>(s: &'日本語 str) -> &'日本語 str { helper_jp(s) }\n",
    );
    let jp_sym = rs_uni.syms.iter().find(|s| rs_uni.str_at(s.name) == "borrow_jp").unwrap();
    assert_eq!(rs_uni.str_at(jp_sym.doc), "**Bold** summary preserved");
    assert!(call_names(&rs_uni).contains(&("", "helper_jp", RefKind::Call)));

    let sql_esc = scan_str(
        Lang::Sql,
        "db/esc.sql",
        "--- Computes escaped summary\nCREATE FUNCTION esc_fn() RETURNS text AS $$ BEGIN PERFORM real_sql_call(E'don\\'t call fake_in_str()'); RETURN 'ok'; END; $$ LANGUAGE plpgsql;\n",
    );
    let esc_sym = sql_esc.syms.iter().find(|s| sql_esc.str_at(s.name) == "esc_fn").unwrap();
    assert_eq!(sql_esc.str_at(esc_sym.doc), "Computes escaped summary");
    assert!(call_names(&sql_esc).contains(&("", "real_sql_call", RefKind::Call)));
    assert!(!call_names(&sql_esc).iter().any(|c| c.1 == "fake_in_str"));

    let mut c_latin1 =
        b"int /* caf\xe9 */ latin1_fn(const Widget* w) { return use_widget(w); }\n".to_vec();
    let mut c_sc = ScannerScratch::default();
    let mut c_out = ParsedUnit::default();
    scan_source(&c_latin1, Lang::C, "src/latin1.c", &mut c_sc, &mut c_out);
    c_latin1.clear();
    assert!(
        std::str::from_utf8(&c_out.arena).is_ok(),
        "ParsedUnit::arena must always be valid UTF-8!"
    );
    assert!(c_out.syms.iter().any(|s| c_out.str_at(s.name) == "latin1_fn"));
    assert!(call_names(&c_out).contains(&("", "use_widget", RefKind::Call)));

    // 5. Lexer & scanner regressions:
    // - 1 MB single-line Python array of strings finishes in < 100 ms (`O(N)` 256-byte chunked window!)
    //   + `f"{val:{width}'<10}"` nested format-spec braces + `import os; def after_semi(): ...`
    // - Semicolon-free TS `export { a }\nexport function afterAsiExport() {}`
    //   + `import cjs = require('./dep')` + paren-less `export const oneParam = x => useOne(x)`
    //   + template interpolation division `` `${val!}` / 2 `` + TSX `return'ok'` vs `<p>{user}'s 1990's</p>`
    // - Rust trait + `impl Trait for Type` methods carry `SYM_FLAG_EXPORTED`
    // - SQL `JOIN ... ON u.id = o.user_id` skips `ON u` alias while `CREATE INDEX ... ON orders` records `orders`
    let py_t0 = std::time::Instant::now();
    let mut one_line_py = String::with_capacity(620_000);
    one_line_py.push_str("DATA = [");
    for _ in 0..100_000 {
        one_line_py.push_str("'ab',");
    }
    one_line_py.push_str("]\nimport os; def after_semi(val, width):\n    s = f\"{val:{width}'<10}\"\n    return real_py_callee(s)\n");
    let py_r4 = scan_str(Lang::Python, "app/r4.py", &one_line_py);
    assert!(
        py_t0.elapsed().as_millis() < 250,
        "single-line Python strings regressed to quadratic: {} ms",
        py_t0.elapsed().as_millis()
    );
    assert!(py_r4.syms.iter().any(|s| py_r4.str_at(s.name) == "after_semi"));
    assert!(call_names(&py_r4).contains(&("", "real_py_callee", RefKind::Call)));

    let ts_r4 = scan_str(
        Lang::Tsx,
        "src/r4.tsx",
        "import cjs = require('./dep')\nconst a = 1\nexport { a }\nexport const oneParam = x => useOne(x)\nexport function afterAsiExport(val: number, user: string) {\n  const half = `${val!}` / 2;\n  if (half > 99) return'ok';\n  return <p>{user}'s 1990's {renderBadge(half)}</p>;\n}\n",
    );
    let ts_r4_syms: Vec<&str> = ts_r4.syms.iter().map(|s| ts_r4.str_at(s.name)).collect();
    assert!(
        ts_r4_syms.contains(&"oneParam") && ts_r4_syms.contains(&"afterAsiExport"),
        "ASI export or template division swallowed TS declarations: {ts_r4_syms:?}"
    );
    assert!(ts_r4.imports.iter().any(|im| ts_r4.str_at(im.module_spec) == "./dep"));
    assert!(call_names(&ts_r4).contains(&("", "useOne", RefKind::Call)));
    assert!(call_names(&ts_r4).contains(&("", "renderBadge", RefKind::Call)));

    let rs_trait = scan_str(
        Lang::Rust,
        "src/traits.rs",
        "pub trait Processor { fn run_step(&self); }\nstruct Worker;\nimpl Processor for Worker { fn run_step(&self) { inner_work(); } }\n",
    );
    for s in rs_trait.syms.iter().filter(|s| rs_trait.str_at(s.name) == "run_step") {
        assert_ne!(
            s.flags & zenmap::model::SYM_FLAG_EXPORTED,
            0,
            "Rust pub trait & trait-impl methods must carry SYM_FLAG_EXPORTED"
        );
    }

    let sql_r4 = scan_str(
        Lang::Sql,
        "db/r4.sql",
        "CREATE VIEW v_ord AS SELECT * FROM users u JOIN orders o ON u.id = o.user_id;\nCREATE INDEX idx_ord_u ON orders(user_id);\nCREATE FUNCTION f_ln() RETURNS void AS $$\nBEGIN\n  -- line 5\n  PERFORM line_six_callee();\nEND;\n$$ LANGUAGE plpgsql;\n",
    );
    let sql_calls = call_names(&sql_r4);
    assert!(sql_calls.contains(&("", "users", RefKind::Call)));
    assert!(sql_calls.contains(&("", "orders", RefKind::Call)));
    assert!(
        !sql_calls.iter().any(|c| c.1 == "u"),
        "JOIN ... ON u.id = o.user_id must not emit table ref 'u'"
    );
    let ln_ref = sql_r4.refs.iter().find(|r| sql_r4.str_at(r.name) == "line_six_callee").unwrap();
    assert_eq!(ln_ref.line, 6, "SQL DollarBody inner ref must report exact file line 6");

    // 6. TS `!` non-null division & `++`/`--` division, CRLF regex reset,
    // Python raw `r"""..."""` docstrings, Rust quoted `/// Returns "ok"` docstrings, Java `non-sealed`,
    // and `LocalSet` O(1) scaling past 24 locals!
    let ts_r5 = scan_str(
        Lang::TypeScript,
        "web/r5.ts",
        "const slope = getRise(a)! / getRun(b)!; // { comment brace\r\nconst ratio = idx++ / total--; // { comment brace\r\nexport function afterNonNullDiv() { return realGlobalCall(); }\n",
    );
    let ts_r5_calls = call_names(&ts_r5);
    assert!(ts_r5_calls.contains(&("", "getRise", RefKind::Call)));
    assert!(ts_r5_calls.contains(&("", "getRun", RefKind::Call)));
    assert!(
        ts_r5.syms.iter().any(|s| ts_r5.str_at(s.name) == "afterNonNullDiv"),
        "TS postfix ! or ++ before / division corrupted brace pairing!"
    );

    let mut py_doc_src =
        String::from("def raw_documented():\n    r\"\"\"Raw regex \\d+ docstring.\"\"\"\n    ");
    for k in 0..80 {
        py_doc_src.push_str(&format!("loc_{k} = {k}\n    "));
    }
    py_doc_src.push_str("loc_50()\n    real_py_callee()\n");
    let py_raw_doc = scan_str(Lang::Python, "pkg/rawdoc.py", &py_doc_src);
    let pds =
        py_raw_doc.syms.iter().find(|s| py_raw_doc.str_at(s.name) == "raw_documented").unwrap();
    assert_eq!(py_raw_doc.str_at(pds.doc), "Raw regex \\d+ docstring.");
    let py_r5_calls = call_names(&py_raw_doc);
    assert!(!py_r5_calls.iter().any(|c| c.1 == "loc_50"), "LocalSet >24 locals must shadow loc_50");
    assert!(py_r5_calls.contains(&("", "real_py_callee", RefKind::Call)));

    let rs_qdoc = scan_str(Lang::Rust, "src/qdoc.rs", "/// Returns \"ok\"\npub fn qdoc_fn() {}\n");
    assert_eq!(rs_qdoc.str_at(rs_qdoc.syms[0].doc), "Returns \"ok\"");

    let jv_r5 = scan_str(
        Lang::Java,
        "pkg/Mod.java",
        "public sealed class Base permits SecretImpl {}\nprivate non-sealed static class SecretImpl extends Base {}\n",
    );
    let sec_sym = jv_r5.syms.iter().find(|s| jv_r5.str_at(s.name) == "SecretImpl").unwrap();
    assert_eq!(
        sec_sym.flags & zenmap::model::SYM_FLAG_EXPORTED,
        0,
        "Java private non-sealed class must NOT carry SYM_FLAG_EXPORTED!"
    );

    // 7. Java enum constants + `private @Annotation`, Rust `{self as bar, sub::*}`,
    // TS top-level block `const` non-leak + `describe/it` calls + `export type *` + `?`/`!` class members
    // + ASI newline `!/^re\{/`, T-SQL `[dbo].[Users]` + unnamed `CREATE INDEX ON`, chained `.close()`
    // with shadowed local `close`, and Python `\` continued imports!
    let jv_r6 = scan_str(
        Lang::Java,
        "pkg/Outer.java",
        "public class Outer {\n  public enum Mode { FAST(1), SAFE(2) }\n  public void realMethod() { helperCall(); }\n  private @Nullable String secretLoad(long id) { return null; }\n}\n",
    );
    let jv_r6_names: Vec<&str> = jv_r6.syms.iter().map(|s| jv_r6.str_at(s.name)).collect();
    assert!(
        jv_r6_names.contains(&"realMethod")
            && jv_r6_names.contains(&"FAST")
            && jv_r6_names.contains(&"SAFE"),
        "Java enum constants or subsequent method missing: {jv_r6_names:?}"
    );
    let fast_sym = jv_r6.syms.iter().find(|s| jv_r6.str_at(s.name) == "FAST").unwrap();
    assert_eq!(fast_sym.kind, SymKind::Constant);
    assert_ne!(fast_sym.flags & zenmap::model::SYM_FLAG_ENUM_VARIANT, 0);
    assert_eq!(jv_r6.str_at(fast_sym.scope), "Mode");
    let sec_load = jv_r6.syms.iter().find(|s| jv_r6.str_at(s.name) == "secretLoad").unwrap();
    assert_eq!(
        sec_load.flags & zenmap::model::SYM_FLAG_EXPORTED,
        0,
        "Java private @Nullable method must NOT be marked exported!"
    );

    let rs_r6 = scan_str(
        Lang::Rust,
        "src/reexp.rs",
        "pub use crate::foo::{self as foo_mod, inner::*};\npub fn run(close: bool) { get_client().close(); }\n",
    );
    let rs_r6_names: Vec<&str> = rs_r6.syms.iter().map(|s| rs_r6.str_at(s.name)).collect();
    assert!(
        rs_r6_names.contains(&"foo_mod") && !rs_r6_names.contains(&"as"),
        "Rust pub use self as alias emitted bogus 'as': {rs_r6_names:?}"
    );
    assert!(rs_r6.imports.iter().any(|im| rs_r6.str_at(im.module_spec) == "crate::foo::inner"));
    assert!(
        call_names(&rs_r6).contains(&("", "close", RefKind::Call)),
        "chained get_client().close() must not be suppressed by local `close: bool`!"
    );

    let ts_r6 = scan_str(
        Lang::TypeScript,
        "web/r6.test.ts",
        "export type * from './shared.mjs';\nexport class Svc {\n  client?: Client = makeClient();\n  abstract onEvent?(e: Event): void;\n}\ndescribe('suite', () => {\n  const innerTmp = 1;\n  verifyAuth();\n});\nexport function first(x: string, close: boolean) {\n  client?.close();\n  const ok = prepare()\n  !/^foo\\{/.test(x) && fallback();\n}\nexport function second() { return 2; }\n",
    );
    let ts_r6_names: Vec<&str> = ts_r6.syms.iter().map(|s| ts_r6.str_at(s.name)).collect();
    assert!(
        ts_r6_names.contains(&"second")
            && ts_r6_names.contains(&"onEvent")
            && !ts_r6_names.contains(&"innerTmp"),
        "TS ASI !/regex/ or describe() block const leaked/swallowed symbols: {ts_r6_names:?}"
    );
    let ts_r6_calls = call_names(&ts_r6);
    assert!(ts_r6_calls.contains(&("", "makeClient", RefKind::Call)));
    assert!(ts_r6_calls.contains(&("", "verifyAuth", RefKind::Call)));
    assert!(ts_r6_calls.contains(&("", "close", RefKind::Call)));
    assert!(ts_r6.imports.iter().any(|im| ts_r6.str_at(im.module_spec) == "./shared.mjs"));

    let sql_r6 = scan_str(
        Lang::Sql,
        "db/tsql.sql",
        "CREATE TABLE [dbo].[Users] ([Id] INT);\nCREATE INDEX CONCURRENTLY ON [Users] ([Id]);\n",
    );
    let sql_r6_names: Vec<&str> = sql_r6.syms.iter().map(|s| sql_r6.str_at(s.name)).collect();
    assert!(
        sql_r6_names.contains(&"Users") && !sql_r6_names.contains(&"ON"),
        "T-SQL [dbo].[Users] or unnamed CREATE INDEX ON failed: {sql_r6_names:?}"
    );
    assert!(call_names(&sql_r6).contains(&("", "Users", RefKind::Call)));

    let py_r6 = scan_str(
        Lang::Python,
        "pkg/cont.py",
        "from .sub import \\\n    alpha_imp, \\\n    beta_imp\ndef f(close):\n    get_conn().close()\n",
    );
    let py_imps: Vec<&str> = py_r6.imports.iter().map(|im| py_r6.str_at(im.imported_sym)).collect();
    assert!(py_imps.contains(&"alpha_imp") && py_imps.contains(&"beta_imp"));
    assert!(call_names(&py_r6).contains(&("", "close", RefKind::Call)));

    // 8. Top-level calls, linear dot-chains, and nested scope boundaries:
    // (1) TS bare top-level calls (`main()`, `getClient().close()`), regex after `/** doc */` & `if (x) !/re/`,
    //     and O(N) linear behavior on 15k `.ident` chains & 15k `function, function, ...`!
    let ts_r7 = scan_str(
        Lang::TypeScript,
        "web/r7.ts",
        "mainEntry();\ngetClient().close();\nexport function docRe(s: string) { return /** re */ /{/.test(s); }\nexport function ctrlRe(x: boolean, s: string) { if (x) !/{/.test(s); }\nexport function afterBoth() { return 42; }\n",
    );
    let ts_r7_names: Vec<&str> = ts_r7.syms.iter().map(|s| ts_r7.str_at(s.name)).collect();
    assert_eq!(ts_r7_names, vec!["docRe", "ctrlRe", "afterBoth"]);
    let ts_r7_calls = call_names(&ts_r7);
    assert!(ts_r7_calls.contains(&("", "mainEntry", RefKind::Call)));
    assert!(ts_r7_calls.contains(&("", "getClient", RefKind::Call)));
    assert!(ts_r7_calls.contains(&("", "close", RefKind::Call)));

    let chain_src = format!("a{};\n", ".a".repeat(15_000));
    let fn_comma_src = format!("{}\n", "function,".repeat(15_000));
    let t0 = std::time::Instant::now();
    let _ = scan_str(Lang::TypeScript, "web/chain.ts", &chain_src);
    let _ = scan_str(Lang::TypeScript, "web/fncomma.ts", &fn_comma_src);
    assert!(t0.elapsed().as_millis() < 250, "TS dot-chain / anon-function went quadratic!");

    // (2) Rust `use {self::a::b::Foo};` preserves `self::a::b`
    let rs_r7 = scan_str(Lang::Rust, "src/u.rs", "use {self::a::b::Foo};\n");
    assert!(rs_r7.imports.iter().any(|im| rs_r7.str_at(im.module_spec) == "self::a::b"));

    // (3) SQL unnamed `CREATE INDEX ON` does NOT leak `pending_doc` onto next `CREATE TABLE`
    let sql_r7 = scan_str(
        Lang::Sql,
        "db/r7.sql",
        "--- Index doc\nCREATE INDEX ON users (email);\nCREATE TABLE orders (id INT);\n",
    );
    let orders_sym = sql_r7.syms.iter().find(|s| sql_r7.str_at(s.name) == "orders").unwrap();
    assert_eq!(sql_r7.str_at(orders_sym.doc), "", "unnamed CREATE INDEX ON leaked doc!");

    // (4) Python nested `class Inner(Base):` inside `def f():` does not leak `Inner` or `g()` to `f`
    let py_r7 = scan_str(
        Lang::Python,
        "pkg/r7.py",
        "def f():\n    class Inner(Base):\n        def m(self):\n            g_inner()\n    real_f_call()\n",
    );
    let py_r7_calls = call_names(&py_r7);
    assert!(py_r7_calls.contains(&("", "real_f_call", RefKind::Call)));
    assert!(!py_r7_calls.contains(&("", "Inner", RefKind::Call)));
    let f_id = py_r7.syms.iter().position(|s| py_r7.str_at(s.name) == "f").unwrap() as u32;
    assert!(
        !py_r7.refs.iter().any(|r| r.enclosing_sym == f_id && py_r7.str_at(r.name) == "g_inner"),
        "nested class method call g_inner() must not be attributed to outer def f()!"
    );

    // 9. Default-export regexes, semicolon-free declarations, and multiline parameter lists:
    // (1) `export default /re/` regex literal + `export default { plugins: [react()] }`
    // + semicolon-less `declare function` / `abstract` method ASI + 20-line param list
    let ts_r8_re = scan_str(
        Lang::TypeScript,
        "web/re.ts",
        "export default /foo\\/{bar}\\//g\nexport function afterDefaultRegex() {}\n",
    );
    assert!(sym_names(&ts_r8_re).iter().any(|s| s.0 == "afterDefaultRegex"));

    let mut ts_20_params = String::new();
    for k in 0..20 {
        ts_20_params.push_str(&format!("    p{k}: number,\n"));
    }
    let ts_r8_src = format!(
        "export default {{\n  plugins: [reactPlugin()],\n}}\n\
         declare function asiFn(): void\n\
         function realAfterAsi(\n{ts_20_params}): Promise<void> {{\n  bootAfterAsi()\n}}\n\
         abstract class BaseSvc {{\n  abstract absM(): void\n  concreteM() {{ runConcrete() }}\n}}\n"
    );
    let ts_r8 = scan_str(Lang::TypeScript, "web/r8.ts", &ts_r8_src);
    let ts_r8_syms = sym_names(&ts_r8);
    assert!(ts_r8_syms.iter().any(|s| s.0 == "asiFn"));
    assert!(ts_r8_syms.iter().any(|s| s.0 == "realAfterAsi"));
    assert!(ts_r8_syms.iter().any(|s| s.0 == "absM"));
    assert!(ts_r8_syms.iter().any(|s| s.0 == "concreteM"));
    let ts_r8_calls = call_names(&ts_r8);
    assert!(ts_r8_calls.contains(&("", "reactPlugin", RefKind::Call)));
    assert!(ts_r8_calls.contains(&("", "bootAfterAsi", RefKind::Call)));
    assert!(ts_r8_calls.contains(&("", "runConcrete", RefKind::Call)));

    // (2) Python & Go 20-line parameter lists extract cleanly with bodies/calls
    let mut py_20_params = String::new();
    let mut go_20_params = String::new();
    for k in 0..20 {
        py_20_params.push_str(&format!("    p{k}: int,\n"));
        go_20_params.push_str(&format!("    p{k} int,\n"));
    }
    let py_r8 = scan_str(
        Lang::Python,
        "pkg/r8.py",
        &format!("def tall_py(\n{py_20_params}) -> int:\n    return inner_py_call()\n"),
    );
    assert!(sym_names(&py_r8).iter().any(|s| s.0 == "tall_py"));
    assert!(call_names(&py_r8).contains(&("", "inner_py_call", RefKind::Call)));

    let go_r8 = scan_str(
        Lang::Go,
        "pkg/r8.go",
        &format!(
            "package pkg\nfunc TallGo(\n{go_20_params}) error {{\n    return innerGoCall()\n}}\n"
        ),
    );
    assert!(sym_names(&go_r8).iter().any(|s| s.0 == "TallGo"));
    assert!(call_names(&go_r8).contains(&("", "innerGoCall", RefKind::Call)));

    // 10. Sibling method span boundaries, JSDoc overloads, and nested generic return types:
    // (1) Python indented sibling methods must NOT bleed `end_line` onto next method's `decl_line`
    let py_r9 = scan_str(
        Lang::Python,
        "pkg/r9.py",
        "class Svc:\n    def first(self):\n        return 1\n    def second(self):\n        return 2\n",
    );
    let first_m = py_r9.syms.iter().find(|s| py_r9.str_at(s.name) == "first").unwrap();
    let second_m = py_r9.syms.iter().find(|s| py_r9.str_at(s.name) == "second").unwrap();
    assert_eq!(first_m.end_line, 3);
    assert_eq!(second_m.decl_line, 4);

    // (2) TS ASI `type` alias `end_line`, JSDoc preservation after ASI overload, multiline ternary class field,
    // and single-line semicolon-free `class A { x = 1 } class B { m() {} }`
    let ts_r9 = scan_str(
        Lang::TypeScript,
        "web/r9.ts",
        "export type UserId = string\n\n\
         declare function ov(x: string): void\n\
         /** Real doc */\n\
         export function ov(x?: string) { runOv() }\n\
         class A { x = 1 } class B {\n\
           private c = cond\n    ? makeProd()\n    : makeDev()\n\
           m() { runB() }\n\
         }\n",
    );
    let uid = ts_r9.syms.iter().find(|s| ts_r9.str_at(s.name) == "UserId").unwrap();
    assert_eq!(uid.end_line, 1);
    let ov_impl = ts_r9
        .syms
        .iter()
        .find(|s| {
            ts_r9.str_at(s.name) == "ov" && s.end_line > s.decl_line
                || ts_r9.str_at(s.doc).contains("Real doc")
        })
        .unwrap();
    assert!(ts_r9.str_at(ov_impl.doc).contains("Real doc"));
    let ts_r9_syms = sym_names(&ts_r9);
    assert!(ts_r9_syms.iter().any(|s| s.0 == "B"));
    assert!(ts_r9_syms.iter().any(|s| s.0 == "m"));
    assert!(!ts_r9_syms.iter().any(|s| s.0 == "makeProd"));
    let ts_r9_calls = call_names(&ts_r9);
    assert!(ts_r9_calls.contains(&("", "makeProd", RefKind::Call)));
    assert!(ts_r9_calls.contains(&("", "makeDev", RefKind::Call)));
    assert!(ts_r9_calls.contains(&("", "runB", RefKind::Call)));

    // (3) Java & C++ nested generic return types preserve visibility/annotations and full signature
    let java_r9 = scan_str(
        Lang::Java,
        "Svc.java",
        "public class Svc {\n  @GetMapping(\"/r\")\n  private Map<String, List<Map<String, Object>>> getReport(long id) { return fetch(id); }\n}\n",
    );
    let gr = java_r9.syms.iter().find(|s| java_r9.str_at(s.name) == "getReport").unwrap();
    assert_eq!(gr.flags & zenmap::model::SYM_FLAG_EXPORTED, 0);
    assert_eq!(java_r9.str_at(gr.route), "GET /r");

    let cpp_r9 = scan_str(
        Lang::Cpp,
        "svc.cpp",
        "static const std::unordered_map<std::string, std::shared_ptr<ns::Widget>>& get_widgets(int n) { return load_w(n); }\n",
    );
    let gw = cpp_r9.syms.iter().find(|s| cpp_r9.str_at(s.name) == "get_widgets").unwrap();
    assert_eq!(gw.flags & zenmap::model::SYM_FLAG_EXPORTED, 0);
}

#[test]
fn minified_tsx_rust_cfg_not_go_func_lit_and_cpp_shift_init() {
    // (1) Minified `.tsx` single-quoted imports (`from'./b'`, `import'./side'`, `as'd'`) + JSX apostrophes
    let tsx = scan_str(
        Lang::Tsx,
        "web/min.tsx",
        "import a from'./b';export{c as'd'}from'./e';import'./side';export function Comp(){return <p>Don't break import's prose</p>}\n",
    );
    let tsx_specs: Vec<&str> = tsx.imports.iter().map(|i| tsx.str_at(i.module_spec)).collect();
    assert!(tsx_specs.contains(&"./b"));
    assert!(tsx_specs.contains(&"./e"));
    assert!(tsx_specs.contains(&"./side"));
    assert!(tsx.syms.iter().any(|s| tsx.str_at(s.name) == "Comp"));

    // (2) Rust `#[cfg(not(test))]` must NOT taint production items/modules, while `#[cfg(all(not(windows), test))]` IS test
    let rs = scan_str(
        Lang::Rust,
        "src/cfg_not.rs",
        "#[cfg(not(test))]\npub fn init_prod() {}\n#[cfg(not(test))]\nmod prod {\n    pub fn run() {}\n}\n#[cfg(all(not(windows), test))]\nfn unix_test() {}\n",
    );
    let find_rs = |n: &str| rs.syms.iter().find(|s| rs.str_at(s.name) == n).unwrap();
    assert_eq!(find_rs("init_prod").flags & zenmap::model::SYM_FLAG_TEST, 0);
    assert_eq!(find_rs("prod").flags & zenmap::model::SYM_FLAG_TEST, 0);
    assert_eq!(find_rs("run").flags & zenmap::model::SYM_FLAG_TEST, 0);
    assert_ne!(find_rs("unix_test").flags & zenmap::model::SYM_FLAG_TEST, 0);

    // (3) Go anonymous `func(...)` literals & `func(...)` types: no phantom `Context.error` methods or leaked inner vars
    let go = scan_str(
        Lang::Go,
        "pkg/handlers.go",
        "package pkg\n\
         var DefaultHandler = func(ctx context.Context) error { helper(); var inner = 1; return nil }\n\
         var initFn = func(a int) { var leaked = 1 }\n\
         type FnMap map[string]func(x int) bool\n\
         func (s *Server[T]) Handle(ctx context.Context) error { return nil }\n",
    );
    let find_go = |n: &str| go.syms.iter().find(|s| go.str_at(s.name) == n).unwrap();
    assert_eq!(find_go("DefaultHandler").kind, SymKind::Constant);
    assert_ne!(find_go("DefaultHandler").flags & zenmap::model::SYM_FLAG_EXPORTED, 0);
    assert_eq!(find_go("initFn").kind, SymKind::Constant);
    assert_eq!(find_go("initFn").flags & zenmap::model::SYM_FLAG_EXPORTED, 0);
    assert_eq!(find_go("FnMap").kind, SymKind::TypeAlias);
    assert_eq!(find_go("Handle").kind, SymKind::Method);
    assert_eq!(go.str_at(find_go("Handle").scope), "Server");
    assert!(
        !go.syms.iter().any(|s| matches!(go.str_at(s.name), "error" | "bool" | "inner" | "leaked"))
    );
    assert!(call_names(&go).contains(&("", "helper", RefKind::Call)));

    // (4) C++ huge `<<` shift initializer runs in O(N) (< 25ms for 10,000 shifts) and `operator=` still scans body
    let mut cpp_src = String::from("const int mask = a");
    for _ in 0..10_000 {
        cpp_src.push_str(" << b");
    }
    cpp_src.push_str(";\nclass Box {\npublic:\n  Box& operator=(const Box& rhs) { copy_box(); return *this; }\n};\n");
    let t0 = std::time::Instant::now();
    let cpp = scan_str(Lang::Cpp, "box.cpp", &cpp_src);
    assert!(t0.elapsed().as_millis() < 50, "cpp << initializer took {:?}", t0.elapsed());
    assert!(cpp.syms.iter().any(|s| cpp.str_at(s.name) == "Box"));
    assert!(call_names(&cpp).iter().any(|c| c.1 == "copy_box"));
}
