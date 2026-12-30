//! Domain model for supported languages, symbol declarations, structural references, and imports.

use std::path::Path;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Lang {
    Rust = 1,
    TypeScript = 2,
    Tsx = 3,
    JavaScript = 4,
    Python = 5,
    Go = 6,
    C = 7,
    Cpp = 8,
    Java = 9,
    Solidity = 10,
    Sql = 11,
}

impl Lang {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Rust),
            2 => Some(Self::TypeScript),
            3 => Some(Self::Tsx),
            4 => Some(Self::JavaScript),
            5 => Some(Self::Python),
            6 => Some(Self::Go),
            7 => Some(Self::C),
            8 => Some(Self::Cpp),
            9 => Some(Self::Java),
            10 => Some(Self::Solidity),
            11 => Some(Self::Sql),
            _ => None,
        }
    }

    pub fn from_path(path: &Path) -> Option<Self> {
        Self::from_path_bytes(path.as_os_str().as_encoded_bytes())
    }

    pub fn from_path_bytes(path_bytes: &[u8]) -> Option<Self> {
        let dot = path_bytes.iter().rposition(|&b| b == b'.' || b == b'/' || b == b'\\')?;
        if path_bytes[dot] != b'.' {
            return None;
        }
        let ext = &path_bytes[dot + 1..];
        if ext.is_empty() || ext.len() > 8 {
            return None;
        }
        let mut buf = [0u8; 8];
        for (i, &b) in ext.iter().enumerate() {
            buf[i] = b.to_ascii_lowercase();
        }
        match &buf[..ext.len()] {
            b"rs" => Some(Self::Rust),
            b"ts" | b"mts" | b"cts" => Some(Self::TypeScript),
            b"tsx" | b"jsx" => Some(Self::Tsx),
            b"js" | b"mjs" | b"cjs" => Some(Self::JavaScript),
            b"py" | b"pyi" | b"pyw" => Some(Self::Python),
            b"go" => Some(Self::Go),
            b"c" => Some(Self::C),
            b"h" | b"cc" | b"cpp" | b"cxx" | b"hh" | b"hpp" | b"hxx" | b"ipp" | b"cu" | b"cuh" => {
                if &buf[..ext.len()] == b"h" {
                    Some(Self::C)
                } else {
                    Some(Self::Cpp)
                }
            }
            b"java" => Some(Self::Java),
            b"sol" => Some(Self::Solidity),
            b"sql" => Some(Self::Sql),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        self.label()
    }

    pub fn from_filter_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rs" | "rust" => Some(Self::Rust),
            "ts" | "typescript" => Some(Self::TypeScript),
            "tsx" | "jsx" => Some(Self::Tsx),
            "js" | "javascript" => Some(Self::JavaScript),
            "py" | "python" => Some(Self::Python),
            "go" | "golang" => Some(Self::Go),
            "c" => Some(Self::C),
            "cpp" | "c++" | "cxx" | "cc" => Some(Self::Cpp),
            "java" => Some(Self::Java),
            "sol" | "solidity" => Some(Self::Solidity),
            "sql" | "postgres" | "postgresql" => Some(Self::Sql),
            _ => None,
        }
    }

    pub fn matches_filter(self, filter: Self) -> bool {
        if self == filter {
            return true;
        }
        matches!(
            (filter, self),
            (Self::TypeScript, Self::Tsx)
                | (Self::JavaScript, Self::Tsx)
                | (Self::Cpp, Self::C)
                | (Self::C, Self::Cpp)
        )
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "ts",
            Self::Tsx => "tsx",
            Self::JavaScript => "js",
            Self::Python => "python",
            Self::Go => "go",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Java => "java",
            Self::Solidity => "solidity",
            Self::Sql => "sql",
        }
    }

    pub const fn ctags_lang_name(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::TypeScript | Self::Tsx => "TypeScript",
            Self::JavaScript => "JavaScript",
            Self::Python => "Python",
            Self::Go => "Go",
            Self::C => "C",
            Self::Cpp => "C++",
            Self::Java => "Java",
            Self::Solidity => "Solidity",
            Self::Sql => "SQL",
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SymKind {
    Module = 1,
    Struct = 2,
    Class = 3,
    Interface = 4,
    Trait = 5,
    Enum = 6,
    Union = 7,
    TypeAlias = 8,
    Function = 9,
    Method = 10,
    Constructor = 11,
    Constant = 12,
    Field = 13,
    Macro = 14,
    Contract = 15,
    Event = 16,
    ErrorDef = 17,
    Modifier = 18,
    Table = 19,
    View = 20,
    SqlIndex = 21,
    Trigger = 22,
    ImplBlock = 23,
    Endpoint = 24,
}

impl SymKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Module),
            2 => Some(Self::Struct),
            3 => Some(Self::Class),
            4 => Some(Self::Interface),
            5 => Some(Self::Trait),
            6 => Some(Self::Enum),
            7 => Some(Self::Union),
            8 => Some(Self::TypeAlias),
            9 => Some(Self::Function),
            10 => Some(Self::Method),
            11 => Some(Self::Constructor),
            12 => Some(Self::Constant),
            13 => Some(Self::Field),
            14 => Some(Self::Macro),
            15 => Some(Self::Contract),
            16 => Some(Self::Event),
            17 => Some(Self::ErrorDef),
            18 => Some(Self::Modifier),
            19 => Some(Self::Table),
            20 => Some(Self::View),
            21 => Some(Self::SqlIndex),
            22 => Some(Self::Trigger),
            23 => Some(Self::ImplBlock),
            24 => Some(Self::Endpoint),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::Struct => "struct",
            Self::Class => "class",
            Self::Interface => "interface",
            Self::Trait => "trait",
            Self::Enum => "enum",
            Self::Union => "union",
            Self::TypeAlias => "type",
            Self::Function => "fn",
            Self::Method => "method",
            Self::Constructor => "ctor",
            Self::Constant => "const",
            Self::Field => "field",
            Self::Macro => "macro",
            Self::Contract => "contract",
            Self::Event => "event",
            Self::ErrorDef => "error",
            Self::Modifier => "modifier",
            Self::Table => "table",
            Self::View => "view",
            Self::SqlIndex => "index",
            Self::Trigger => "trigger",
            Self::ImplBlock => "impl",
            Self::Endpoint => "endpoint",
        }
    }

    pub const fn ctags_kind_name(self) -> &'static str {
        self.ctags_kind(Lang::Rust).0
    }

    pub const fn ctags_kind_char(self) -> char {
        self.ctags_kind(Lang::Rust).1
    }

    pub const fn ctags_kind(self, lang: Lang) -> (&'static str, char) {
        match (self, lang) {
            (Self::Module, Lang::Rust) => ("module", 'n'),
            (Self::Module, Lang::Go | Lang::Java) => ("package", 'p'),
            (Self::Module, _) => ("namespace", 'n'),
            (Self::Struct, _) => ("struct", 's'),
            (Self::Class, _) => ("class", 'c'),
            (Self::Interface, _) => ("interface", 'i'),
            (Self::Trait, _) => ("interface", 'i'),
            (Self::Enum, _) => ("enum", 'g'),
            (Self::Union, _) => ("union", 'u'),
            (Self::TypeAlias, _) => ("typedef", 't'),
            (Self::Function, _) => ("function", 'f'),
            (Self::Method, Lang::Rust) => ("method", 'P'),
            (Self::Method, _) => ("member", 'm'),
            (Self::Constructor, _) => ("method", 'm'),
            (Self::Constant, _) => ("constant", 'C'),
            (Self::Field, Lang::Rust) => ("field", 'm'),
            (Self::Field, _) => ("member", 'm'),
            (Self::Macro, _) => ("macro", 'd'),
            (Self::Contract, _) => ("contract", 'c'),
            (Self::Event, _) => ("event", 'e'),
            (Self::ErrorDef, _) => ("error", 'r'),
            (Self::Modifier, _) => ("modifier", 'm'),
            (Self::Table, _) => ("table", 't'),
            (Self::View, _) => ("view", 'v'),
            (Self::SqlIndex, _) => ("index", 'i'),
            (Self::Trigger, _) => ("trigger", 'T'),
            (Self::ImplBlock, _) => ("implementation", 'c'),
            (Self::Endpoint, _) => ("endpoint", 'f'),
        }
    }

    /// Higher score means more canonical definition when ranking `zmap def`.
    pub const fn canonical_rank(self) -> u8 {
        match self {
            Self::Struct
            | Self::Class
            | Self::Trait
            | Self::Interface
            | Self::Enum
            | Self::Union
            | Self::Contract
            | Self::Table
            | Self::View => 10,
            Self::Function
            | Self::Method
            | Self::Constructor
            | Self::Modifier
            | Self::Macro
            | Self::Endpoint => 9,
            Self::Constant | Self::Event | Self::ErrorDef | Self::Trigger | Self::SqlIndex => 8,
            Self::TypeAlias | Self::Module => 7,
            Self::Field => 5,
            Self::ImplBlock => 3,
        }
    }
}

pub const SYM_FLAG_EXPORTED: u8 = 1 << 0;
pub const SYM_FLAG_REEXPORT: u8 = 1 << 1;
pub const SYM_FLAG_PROTOTYPE: u8 = 1 << 2;
pub const SYM_FLAG_TEST: u8 = 1 << 3;
pub const SYM_FLAG_MOCK: u8 = 1 << 4;
pub const SYM_FLAG_ASYNC: u8 = 1 << 5;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RefKind {
    Call = 1,
    Impl = 2,
    Extends = 3,
    TypeRef = 4,
    Import = 5,
    ReExport = 6,
}

impl RefKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Call),
            2 => Some(Self::Impl),
            3 => Some(Self::Extends),
            4 => Some(Self::TypeRef),
            5 => Some(Self::Import),
            6 => Some(Self::ReExport),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Impl => "impl",
            Self::Extends => "extends",
            Self::TypeRef => "type",
            Self::Import => "import",
            Self::ReExport => "re-export",
        }
    }
}

pub const REF_FLAG_TEST: u8 = 1 << 0;
pub const REF_FLAG_QUALIFIED: u8 = 1 << 1;
pub const REF_FLAG_STATIC_PATH: u8 = 1 << 2;

pub const IMP_FLAG_REEXPORT: u8 = 1 << 0;
pub const IMP_FLAG_WILDCARD: u8 = 1 << 1;
pub const IMP_FLAG_DEFAULT: u8 = 1 << 2;

/// Truncates `bytes` to at most `max_len` bytes without ever splitting a multi-byte UTF-8 scalar.
#[inline]
pub fn truncate_utf8_bytes(bytes: &[u8], max_len: usize) -> &[u8] {
    if bytes.len() <= max_len {
        return bytes;
    }
    let mut cut = max_len;
    // Back off across UTF-8 continuation bytes (`10xxxxxx`), up to 3 bytes
    let min_cut = max_len.saturating_sub(3);
    while cut > min_cut && (bytes[cut] & 0xC0) == 0x80 {
        cut -= 1;
    }
    &bytes[..cut]
}

/// Slice descriptor into `ParsedUnit::arena` / `ZMAPIDX1` arena (`#[repr(C)]` with explicit zeroed
/// `_pad` so POD byte slices never observe uninitialized padding bytes).
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Span32 {
    pub off: u32,
    pub len: u16,
    pub _pad: u16,
}

impl Span32 {
    #[inline]
    pub const fn new(off: u32, len: u16) -> Self {
        Self { off, len, _pad: 0 }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ExtractedSym {
    pub name: Span32,
    pub scope: Span32,
    pub sig: Span32,
    pub doc: Span32,
    pub route: Span32,
    pub kind: SymKind,
    pub flags: u8,
    /// 1-based start line including leading attributes/decorators/doc comments (used by `slice`).
    pub attr_start_line: u32,
    /// 1-based declaration line (used by `ctags` & `def`).
    pub decl_line: u32,
    /// 1-based inclusive end line of the complete syntactic item.
    pub end_line: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct ExtractedRef {
    pub name: Span32,
    pub qualifier: Span32,
    /// Index into `ParsedUnit::syms` (`u32::MAX` if module/top-level).
    pub enclosing_sym: u32,
    pub line: u32,
    pub kind: RefKind,
    pub flags: u8,
}

#[derive(Clone, Copy, Debug)]
pub struct ExtractedImport {
    pub module_spec: Span32,
    pub imported_sym: Span32,
    pub local_alias: Span32,
    pub line: u32,
    pub flags: u8,
}

/// Compact per-file structural extraction output backed by a single flat `arena: Vec<u8>`.
#[derive(Clone, Default, Debug)]
pub struct ParsedUnit {
    pub total_lines: u32,
    pub is_test_file: bool,
    pub arena: Vec<u8>,
    pub syms: Vec<ExtractedSym>,
    pub refs: Vec<ExtractedRef>,
    pub imports: Vec<ExtractedImport>,
}

impl ParsedUnit {
    pub fn clear(&mut self) {
        self.total_lines = 0;
        self.is_test_file = false;
        self.arena.clear();
        self.syms.clear();
        self.refs.clear();
        self.imports.clear();
    }

    #[inline]
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Span32 {
        if bytes.is_empty() {
            return Span32::default();
        }
        let clipped = truncate_utf8_bytes(bytes, u16::MAX as usize);
        if std::str::from_utf8(clipped).is_ok() {
            let Some(off) = u32::try_from(self.arena.len()).ok() else {
                return Span32::default();
            };
            if self.arena.len().saturating_add(clipped.len()) > u32::MAX as usize {
                return Span32::default();
            }
            self.arena.extend_from_slice(clipped);
            Span32::new(off, clipped.len() as u16)
        } else {
            // Sanitize non-UTF-8 source slices (e.g. Latin-1 comments inside C/C++ signatures)
            // so `ParsedUnit::arena` and `ZMAPIDX1`/`ZMAPWTP7` uphold strict UTF-8 invariants.
            let lossy = String::from_utf8_lossy(clipped);
            let safe = truncate_utf8_bytes(lossy.as_bytes(), u16::MAX as usize);
            let Some(off) = u32::try_from(self.arena.len()).ok() else {
                return Span32::default();
            };
            if self.arena.len().saturating_add(safe.len()) > u32::MAX as usize {
                return Span32::default();
            }
            self.arena.extend_from_slice(safe);
            Span32::new(off, safe.len() as u16)
        }
    }

    #[inline]
    pub fn str_at(&self, sp: Span32) -> &str {
        if sp.len == 0 {
            return "";
        }
        let s = sp.off as usize;
        let e = s + sp.len as usize;
        std::str::from_utf8(&self.arena[s..e]).unwrap_or("")
    }

    #[inline]
    pub fn bytes_at(&self, sp: Span32) -> &[u8] {
        if sp.len == 0 {
            return &[];
        }
        let s = sp.off as usize;
        &self.arena[s..s + sp.len as usize]
    }
}

#[inline]
fn starts_with_ignore_ascii_case(hay: &[u8], needle_lower: &[u8]) -> bool {
    hay.len() >= needle_lower.len() && hay[..needle_lower.len()].eq_ignore_ascii_case(needle_lower)
}

#[inline]
fn ends_with_ignore_ascii_case(hay: &[u8], needle_lower: &[u8]) -> bool {
    hay.len() >= needle_lower.len()
        && hay[hay.len() - needle_lower.len()..].eq_ignore_ascii_case(needle_lower)
}

#[inline]
fn contains_ignore_ascii_case(hay: &[u8], needle_lower: &[u8]) -> bool {
    let n = needle_lower.len();
    if n == 0 {
        return true;
    }
    if hay.len() < n {
        return false;
    }
    let first = needle_lower[0];
    let limit = hay.len() - n;
    let mut i = 0usize;
    while i <= limit {
        if hay[i].to_ascii_lowercase() == first && hay[i..i + n].eq_ignore_ascii_case(needle_lower)
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Zero-allocation heuristic test-file classification across all supported ecosystems.
pub fn is_test_path(rel_slash: &str) -> bool {
    let b = rel_slash.as_bytes();
    let base = match b.iter().rposition(|&c| c == b'/') {
        Some(idx) => &b[idx + 1..],
        None => b,
    };
    if starts_with_ignore_ascii_case(base, b"test_")
        || ends_with_ignore_ascii_case(base, b"_test.rs")
        || ends_with_ignore_ascii_case(base, b"_test.go")
        || ends_with_ignore_ascii_case(base, b"_test.py")
        || ends_with_ignore_ascii_case(base, b"_test.c")
        || ends_with_ignore_ascii_case(base, b"_test.cc")
        || ends_with_ignore_ascii_case(base, b"_test.cpp")
        || ends_with_ignore_ascii_case(base, b".test.ts")
        || ends_with_ignore_ascii_case(base, b".test.tsx")
        || ends_with_ignore_ascii_case(base, b".test.js")
        || ends_with_ignore_ascii_case(base, b".test.jsx")
        || ends_with_ignore_ascii_case(base, b".spec.ts")
        || ends_with_ignore_ascii_case(base, b".spec.tsx")
        || ends_with_ignore_ascii_case(base, b".spec.js")
        || ends_with_ignore_ascii_case(base, b"test.java")
        || ends_with_ignore_ascii_case(base, b"tests.java")
        || ends_with_ignore_ascii_case(base, b".t.sol")
    {
        return true;
    }
    if b.len() == base.len() {
        return false;
    }
    // Check directory segments in a single zero-allocation pass without copying the path
    let dir_part = &b[..b.len() - base.len() - 1];
    for seg in dir_part.split(|&c| c == b'/') {
        if seg.eq_ignore_ascii_case(b"tests")
            || seg.eq_ignore_ascii_case(b"test")
            || seg.eq_ignore_ascii_case(b"__tests__")
            || seg.eq_ignore_ascii_case(b"testdata")
            || seg.eq_ignore_ascii_case(b"fixtures")
            || seg.eq_ignore_ascii_case(b"benches")
        {
            return true;
        }
    }
    false
}

#[inline]
pub fn is_mock_path(rel_slash: &str) -> bool {
    let b = rel_slash.as_bytes();
    starts_with_ignore_ascii_case(b, b"mocks/")
        || starts_with_ignore_ascii_case(b, b"__mocks__/")
        || contains_ignore_ascii_case(b, b"/mocks/")
        || contains_ignore_ascii_case(b, b"/__mocks__/")
        || contains_ignore_ascii_case(b, b"mock_")
        || contains_ignore_ascii_case(b, b"_mock.")
}

#[inline]
pub fn is_mock_name_or_path(name: &str, rel_slash: &str) -> bool {
    let nb = name.as_bytes();
    starts_with_ignore_ascii_case(nb, b"mock")
        || ends_with_ignore_ascii_case(nb, b"mock")
        || starts_with_ignore_ascii_case(nb, b"fake")
        || starts_with_ignore_ascii_case(nb, b"stub")
        || is_mock_path(rel_slash)
}
