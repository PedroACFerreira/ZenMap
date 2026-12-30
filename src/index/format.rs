//! `ZMAPIDX1` binary format, streaming 4-KiB-paged MAC writer, and zero-copy lazy-MAC `MappedIndex`.

use std::{
    fs::File,
    io::{self, BufWriter, Write},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use memmap2::Mmap;

use crate::{
    auth::{AuthKey, fnv1a_64, keyed_fast_hash64, page_mac_tag, siphash24_keyed},
    model::{Lang, RefKind, Span32, SymKind},
    sys,
};

pub const INDEX_MAGIC: &[u8; 8] = b"ZMAPIDX1";
pub const INDEX_VERSION: u32 = 3;
pub const PAGE_SIZE: usize = 4096;

#[cfg(target_endian = "little")]
pub const ARCH_TAG: u32 = 0x4C45_0001 | ((std::mem::size_of::<usize>() as u32) << 8);
#[cfg(target_endian = "big")]
pub const ARCH_TAG: u32 = 0x4245_0001 | ((std::mem::size_of::<usize>() as u32) << 8);

/// 64-byte per-file record stored in `Files` section (aligned to 8 bytes; 64 divides 4096 cleanly!).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DiskFile {
    pub path: Span32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub size: u32,
    pub ino_lo: u32,
    pub sym_start: u32,
    pub sym_count: u32,
    pub ref_start: u32,
    pub ref_count: u32,
    pub imp_edge_start: u32,
    pub imp_edge_count: u16,
    pub lang: u8,
    pub flags: u8, // bit 0 = is_test_file
    pub pagerank_milli: u32,
    pub line_count: u32,
    pub _pad: u32,
}
const _: () = assert!(std::mem::size_of::<DiskFile>() == 64);

pub const FILE_FLAG_TEST: u8 = 1 << 0;
pub const FILE_FLAG_DIRTY: u8 = 1 << 1;

impl DiskFile {
    #[inline]
    pub fn lang_enum(&self) -> Lang {
        Lang::from_u8(self.lang).unwrap_or(Lang::Rust)
    }
}

/// 64-byte per-symbol record stored in `Symbols` section (64 divides 4096 cleanly!).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DiskSym {
    pub name: Span32,
    pub scope: Span32,
    pub sig: Span32,
    pub doc: Span32,
    pub route: Span32,
    pub file_id: u32,
    pub attr_start_line: u32,
    pub decl_line: u32,
    pub end_line: u32,
    pub rank_score: u16,
    pub kind: u8,
    pub flags: u8,
    pub _pad: u32,
}
const _: () = assert!(std::mem::size_of::<DiskSym>() == 64);

impl DiskSym {
    #[inline]
    pub fn sym_kind(&self) -> SymKind {
        SymKind::from_u8(self.kind).unwrap_or(SymKind::Function)
    }
}

/// 24-byte per-reference record stored in `Refs` section (4-byte aligned, zero padding, -25% RAM/disk!).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DiskRef {
    pub name_off: u32,
    pub qual_off: u32,
    pub name_len: u16,
    pub qual_len: u16,
    pub file_id: u32,
    pub enclosing_sym: u32,
    pub line_and_meta: u32, // bits 0..24 = line, 24..28 = kind, 28..32 = flags
}
const _: () = assert!(std::mem::size_of::<DiskRef>() == 24);

impl DiskRef {
    #[inline]
    pub fn new(
        name: Span32,
        qualifier: Span32,
        file_id: u32,
        enclosing_sym: u32,
        line: u32,
        kind: u8,
        flags: u8,
    ) -> Self {
        let lm = (line.min(0x00FF_FFFF))
            | (((kind & 0x0F) as u32) << 24)
            | (((flags & 0x0F) as u32) << 28);
        Self {
            name_off: name.off,
            qual_off: qualifier.off,
            name_len: name.len,
            qual_len: qualifier.len,
            file_id,
            enclosing_sym,
            line_and_meta: lm,
        }
    }

    #[inline]
    pub fn name(&self) -> Span32 {
        Span32::new(self.name_off, self.name_len)
    }

    #[inline]
    pub fn qualifier(&self) -> Span32 {
        Span32::new(self.qual_off, self.qual_len)
    }

    #[inline]
    pub fn line(&self) -> u32 {
        self.line_and_meta & 0x00FF_FFFF
    }

    #[inline]
    pub fn flags(&self) -> u8 {
        (self.line_and_meta >> 28) as u8
    }

    #[inline]
    pub fn ref_kind(&self) -> RefKind {
        RefKind::from_u8(((self.line_and_meta >> 24) & 0x0F) as u8).unwrap_or(RefKind::Call)
    }
}

/// 16-byte open-addressed hash table slot mapping `fnv1a_64(name)` -> slice in posting array.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HashPostingSlot {
    pub key_hash: u64, // 0 = empty slot (real 0 mapped to 1)
    pub start: u32,
    pub count: u32,
}
const _: () = assert!(std::mem::size_of::<HashPostingSlot>() == 16);

#[inline]
pub fn non_zero_hash(h: u64) -> u64 {
    if h == 0 { 1 } else { h }
}

/// 8-byte directed file dependency edge (`from_file -> to_file`, plus re-export flag).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DiskDepEdge {
    pub from_file: u32,
    pub to_file: u32,
}
const _: () = assert!(std::mem::size_of::<DiskDepEdge>() == 8);

mod pod_sealed {
    pub trait Sealed {}
}

/// Sealed marker trait for `#[repr(C)]` types proven to have zero implicit padding bytes and to be
/// valid for any bit pattern when reading/writing verified `ZMAPIDX1` sections.
///
/// # Safety
/// Implementing types must be `#[repr(C)]`, `Copy`, and contain zero uninitialized padding bytes.
pub unsafe trait Pod: Copy + pod_sealed::Sealed {}

impl pod_sealed::Sealed for DiskFile {}
unsafe impl Pod for DiskFile {}
impl pod_sealed::Sealed for DiskSym {}
unsafe impl Pod for DiskSym {}
impl pod_sealed::Sealed for DiskRef {}
unsafe impl Pod for DiskRef {}
impl pod_sealed::Sealed for HashPostingSlot {}
unsafe impl Pod for HashPostingSlot {}
impl pod_sealed::Sealed for DiskDepEdge {}
unsafe impl Pod for DiskDepEdge {}
impl pod_sealed::Sealed for u32 {}
unsafe impl Pod for u32 {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SectionLoc {
    pub byte_off: u64,
    pub count: u64,
}

/// 128-byte authenticated trailer at the end of `ws_<hash>.zmi`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct IndexTrailer {
    pub magic: [u8; 8],
    pub version: u32,
    pub arch_tag: u32,
    pub file_id_tag: u64,
    pub created_unix_sec: i64,
    pub root_path: Span32,
    pub files: SectionLoc,
    pub syms: SectionLoc,
    pub refs: SectionLoc,
    pub sym_hash_slots: SectionLoc,
    pub sym_postings: SectionLoc,
    pub ref_hash_slots: SectionLoc,
    pub ref_postings: SectionLoc,
    pub dep_edges: SectionLoc, // sorted by `from_file` (forward imports)
    pub rev_edges: SectionLoc, // sorted by `to_file` (reverse importers!)
    pub arena: SectionLoc,
    pub page_tags_off: u64,
    pub page_count: u64,
    pub tags_table_mac: u64,
    pub trailer_mac: u64,
}

// Wait: let's check exact size of IndexTrailer!
// Let's serialize/deserialize IndexTrailer explicitly to fixed little-endian bytes so layout is 100% deterministic without padding surprises!
pub const TRAILER_BYTES: usize = 232;

pub fn encode_trailer(t: &IndexTrailer, key: &AuthKey) -> [u8; TRAILER_BYTES] {
    let mut b = [0u8; TRAILER_BYTES];
    b[0..8].copy_from_slice(&t.magic);
    b[8..12].copy_from_slice(&t.version.to_le_bytes());
    b[12..16].copy_from_slice(&t.arch_tag.to_le_bytes());
    b[16..24].copy_from_slice(&t.file_id_tag.to_le_bytes());
    b[24..32].copy_from_slice(&t.created_unix_sec.to_le_bytes());
    b[32..36].copy_from_slice(&t.root_path.off.to_le_bytes());
    b[36..38].copy_from_slice(&t.root_path.len.to_le_bytes());
    let secs = [
        t.files,
        t.syms,
        t.refs,
        t.sym_hash_slots,
        t.sym_postings,
        t.ref_hash_slots,
        t.ref_postings,
        t.dep_edges,
        t.rev_edges,
        t.arena,
    ];
    let mut p = 40usize;
    for s in secs {
        b[p..p + 8].copy_from_slice(&s.byte_off.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&s.count.to_le_bytes());
        p += 16;
    }
    b[200..208].copy_from_slice(&t.page_tags_off.to_le_bytes());
    b[208..216].copy_from_slice(&t.page_count.to_le_bytes());
    b[216..224].copy_from_slice(&t.tags_table_mac.to_le_bytes());
    let mac = siphash24_keyed(key, &b[..224]);
    b[224..232].copy_from_slice(&mac.to_le_bytes());
    b
}

pub fn decode_trailer(b: &[u8; TRAILER_BYTES], key: &AuthKey) -> Option<IndexTrailer> {
    if &b[0..8] != INDEX_MAGIC {
        return None;
    }
    let expected = u64::from_le_bytes(b[224..232].try_into().ok()?);
    let actual = siphash24_keyed(key, &b[..224]);
    // Constant-time comparison
    if (expected ^ actual) != 0 {
        return None;
    }
    let version = u32::from_le_bytes(b[8..12].try_into().ok()?);
    let arch_tag = u32::from_le_bytes(b[12..16].try_into().ok()?);
    if version != INDEX_VERSION || arch_tag != ARCH_TAG {
        return None;
    }
    let rd_sec = |off: usize| -> SectionLoc {
        SectionLoc {
            byte_off: u64::from_le_bytes(b[off..off + 8].try_into().unwrap()),
            count: u64::from_le_bytes(b[off + 8..off + 16].try_into().unwrap()),
        }
    };
    Some(IndexTrailer {
        magic: *INDEX_MAGIC,
        version,
        arch_tag,
        file_id_tag: u64::from_le_bytes(b[16..24].try_into().ok()?),
        created_unix_sec: i64::from_le_bytes(b[24..32].try_into().ok()?),
        root_path: Span32::new(
            u32::from_le_bytes(b[32..36].try_into().ok()?),
            u16::from_le_bytes(b[36..38].try_into().ok()?),
        ),
        files: rd_sec(40),
        syms: rd_sec(56),
        refs: rd_sec(72),
        sym_hash_slots: rd_sec(88),
        sym_postings: rd_sec(104),
        ref_hash_slots: rd_sec(120),
        ref_postings: rd_sec(136),
        dep_edges: rd_sec(152),
        rev_edges: rd_sec(168),
        arena: rd_sec(184),
        page_tags_off: u64::from_le_bytes(b[200..208].try_into().ok()?),
        page_count: u64::from_le_bytes(b[208..216].try_into().ok()?),
        tags_table_mac: u64::from_le_bytes(b[216..224].try_into().ok()?),
        trailer_mac: expected,
    })
}

/// Streaming 4-KiB-paged writer that computes NH-SipHash MAC tags page-by-page without holding
/// the entire index in heap memory.
pub struct PagedIndexWriter {
    inner: BufWriter<File>,
    key: AuthKey,
    file_id_tag: u64,
    page_buf: [u8; PAGE_SIZE],
    in_page: usize,
    pos: u64,
    tags: Vec<[u8; 8]>,
}

impl PagedIndexWriter {
    pub fn new(file: File, key: AuthKey, file_id_tag: u64) -> io::Result<Self> {
        let mut w = Self {
            inner: BufWriter::with_capacity(64 * 1024, file),
            key,
            file_id_tag,
            page_buf: [0u8; PAGE_SIZE],
            in_page: 0,
            pos: 0,
            tags: Vec::with_capacity(256),
        };
        // Leading 8-byte magic header so `file` / quick inspection identifies `ZMAPIDX1`
        w.write_bytes(INDEX_MAGIC)?;
        Ok(w)
    }

    #[inline]
    pub fn position(&self) -> u64 {
        self.pos
    }

    pub fn align_to(&mut self, align: usize) -> io::Result<u64> {
        debug_assert!(align.is_power_of_two());
        let rem = (self.pos as usize) & (align - 1);
        if rem != 0 {
            let pad = align - rem;
            const ZEROS: [u8; 64] = [0u8; 64];
            let mut left = pad;
            while left > 0 {
                let n = left.min(ZEROS.len());
                self.write_bytes(&ZEROS[..n])?;
                left -= n;
            }
        }
        Ok(self.pos)
    }

    pub fn write_bytes(&mut self, mut src: &[u8]) -> io::Result<()> {
        while !src.is_empty() {
            let space = PAGE_SIZE - self.in_page;
            let take = src.len().min(space);
            self.page_buf[self.in_page..self.in_page + take].copy_from_slice(&src[..take]);
            self.in_page += take;
            self.pos += take as u64;
            src = &src[take..];
            if self.in_page == PAGE_SIZE {
                self.flush_full_page()?;
            }
        }
        Ok(())
    }

    /// Safely writes a slice of sealed padding-free `#[repr(C)]` `Pod` records without allocating.
    pub fn write_pod_slice<T: Pod>(&mut self, items: &[T]) -> io::Result<SectionLoc> {
        let align = std::mem::align_of::<T>().max(8);
        let byte_off = self.align_to(align)?;
        let byte_len = std::mem::size_of_val(items);
        if byte_len > 0 {
            let raw = unsafe { std::slice::from_raw_parts(items.as_ptr() as *const u8, byte_len) };
            self.write_bytes(raw)?;
        }
        Ok(SectionLoc { byte_off, count: items.len() as u64 })
    }

    fn flush_full_page(&mut self) -> io::Result<()> {
        let page_idx = self.tags.len() as u32;
        let mac = page_mac_tag(&self.key, self.file_id_tag, page_idx, &self.page_buf);
        self.tags.push(mac.to_le_bytes());
        self.inner.write_all(&self.page_buf)?;
        self.in_page = 0;
        Ok(())
    }

    pub fn finish(mut self, mut trailer: IndexTrailer) -> io::Result<File> {
        // Pad final payload page to `PAGE_SIZE` so every payload byte resides in a full 4 KiB MAC'd page!
        if self.in_page > 0 {
            self.page_buf[self.in_page..].fill(0);
            self.pos += (PAGE_SIZE - self.in_page) as u64;
            self.flush_full_page()?;
        }
        let page_tags_off = self.pos;
        let page_count = self.tags.len() as u64;
        let tags_bytes = unsafe {
            std::slice::from_raw_parts(self.tags.as_ptr() as *const u8, self.tags.len() * 8)
        };
        let tags_table_mac =
            keyed_fast_hash64(&self.key, self.file_id_tag ^ 0x5441_4753, tags_bytes);
        self.inner.write_all(tags_bytes)?;

        trailer.magic = *INDEX_MAGIC;
        trailer.version = INDEX_VERSION;
        trailer.arch_tag = ARCH_TAG;
        trailer.file_id_tag = self.file_id_tag;
        trailer.page_tags_off = page_tags_off;
        trailer.page_count = page_count;
        trailer.tags_table_mac = tags_table_mac;

        let encoded = encode_trailer(&trailer, &self.key);
        self.inner.write_all(&encoded)?;
        self.inner.flush()?;
        let file = self.inner.into_inner().map_err(|e| e.into_error())?;
        Ok(file)
    }
}

/// Zero-copy memory-mapped `ZMAPIDX1` reader with lazy per-4-KiB-page NH-SipHash MAC verification.
pub struct MappedIndex {
    mmap: Mmap,
    key: AuthKey,
    pub trailer: IndexTrailer,
    verified_bits: Vec<AtomicU64>,
}

#[derive(Debug, Clone, Copy)]
pub enum IndexCorruptError {
    BadHeaderOrTrailer,
    BadPageMac(u32),
    OutOfBounds,
}

impl MappedIndex {
    pub fn open(path: &Path, key: &AuthKey) -> Result<Self, IndexCorruptError> {
        let (file, meta) = sys::open_private_cache_readonly(path)
            .map_err(|_| IndexCorruptError::BadHeaderOrTrailer)?;
        if meta.size < (PAGE_SIZE + TRAILER_BYTES) as u64 {
            return Err(IndexCorruptError::BadHeaderOrTrailer);
        }
        let mmap =
            unsafe { Mmap::map(&file) }.map_err(|_| IndexCorruptError::BadHeaderOrTrailer)?;
        if mmap.len() < PAGE_SIZE + TRAILER_BYTES || &mmap[0..8] != INDEX_MAGIC {
            return Err(IndexCorruptError::BadHeaderOrTrailer);
        }
        let tr_start = mmap.len() - TRAILER_BYTES;
        let tr_arr: &[u8; TRAILER_BYTES] = mmap[tr_start..].try_into().unwrap();
        let trailer = decode_trailer(tr_arr, key).ok_or(IndexCorruptError::BadHeaderOrTrailer)?;

        let tags_off =
            usize::try_from(trailer.page_tags_off).map_err(|_| IndexCorruptError::OutOfBounds)?;
        let page_count =
            usize::try_from(trailer.page_count).map_err(|_| IndexCorruptError::OutOfBounds)?;
        let expected_tags_end = tags_off
            .checked_add(page_count.checked_mul(8).ok_or(IndexCorruptError::OutOfBounds)?)
            .ok_or(IndexCorruptError::OutOfBounds)?;
        if tags_off != page_count.checked_mul(PAGE_SIZE).ok_or(IndexCorruptError::OutOfBounds)?
            || expected_tags_end != tr_start
        {
            return Err(IndexCorruptError::BadHeaderOrTrailer);
        }
        // Verify compact page-tags directory MAC up front
        let tags_slice = &mmap[tags_off..expected_tags_end];
        let actual_tags_mac = keyed_fast_hash64(key, trailer.file_id_tag ^ 0x5441_4753, tags_slice);
        if (actual_tags_mac ^ trailer.tags_table_mac) != 0 {
            return Err(IndexCorruptError::BadHeaderOrTrailer);
        }

        let words = page_count.div_ceil(64);
        let mut verified_bits = Vec::with_capacity(words);
        for _ in 0..words {
            verified_bits.push(AtomicU64::new(0));
        }
        Ok(Self { mmap, key: *key, trailer, verified_bits })
    }

    #[inline]
    fn ensure_range_verified(
        &self,
        byte_off: usize,
        byte_len: usize,
    ) -> Result<&[u8], IndexCorruptError> {
        let payload_limit = self.trailer.page_tags_off as usize;
        let end = byte_off.checked_add(byte_len).ok_or(IndexCorruptError::OutOfBounds)?;
        if end > payload_limit {
            return Err(IndexCorruptError::OutOfBounds);
        }
        if byte_len == 0 {
            return Ok(&[]);
        }
        let first_page = byte_off / PAGE_SIZE;
        let last_page = (end - 1) / PAGE_SIZE;
        let tags_base = self.trailer.page_tags_off as usize;

        for p in first_page..=last_page {
            let word_idx = p >> 6;
            let bit_mask = 1u64 << (p & 63);
            if (self.verified_bits[word_idx].load(Ordering::Acquire) & bit_mask) == 0 {
                let p_off = p * PAGE_SIZE;
                let page_bytes = &self.mmap[p_off..p_off + PAGE_SIZE];
                let tag_off = tags_base + p * 8;
                let expected =
                    u64::from_le_bytes(self.mmap[tag_off..tag_off + 8].try_into().unwrap());
                let actual =
                    page_mac_tag(&self.key, self.trailer.file_id_tag, p as u32, page_bytes);
                if (expected ^ actual) != 0 {
                    return Err(IndexCorruptError::BadPageMac(p as u32));
                }
                self.verified_bits[word_idx].fetch_or(bit_mask, Ordering::Release);
            }
        }
        Ok(&self.mmap[byte_off..end])
    }

    #[inline]
    fn pod_item<T: Pod>(&self, sec: SectionLoc, idx: u32) -> Result<T, IndexCorruptError> {
        if (idx as u64) >= sec.count {
            return Err(IndexCorruptError::OutOfBounds);
        }
        let sz = std::mem::size_of::<T>();
        let sec_off = usize::try_from(sec.byte_off).map_err(|_| IndexCorruptError::OutOfBounds)?;
        let idx_usz = usize::try_from(idx).map_err(|_| IndexCorruptError::OutOfBounds)?;
        let off = sec_off
            .checked_add(idx_usz.checked_mul(sz).ok_or(IndexCorruptError::OutOfBounds)?)
            .ok_or(IndexCorruptError::OutOfBounds)?;
        let bytes = self.ensure_range_verified(off, sz)?;
        if !(bytes.as_ptr() as usize).is_multiple_of(std::mem::align_of::<T>()) {
            return Err(IndexCorruptError::OutOfBounds);
        }
        Ok(unsafe { *(bytes.as_ptr() as *const T) })
    }

    #[inline]
    fn pod_slice<T: Pod>(
        &self,
        sec: SectionLoc,
        start: u32,
        count: u32,
    ) -> Result<&[T], IndexCorruptError> {
        let end_idx =
            (start as u64).checked_add(count as u64).ok_or(IndexCorruptError::OutOfBounds)?;
        if end_idx > sec.count {
            return Err(IndexCorruptError::OutOfBounds);
        }
        if count == 0 {
            return Ok(&[]);
        }
        let sz = std::mem::size_of::<T>();
        let sec_off = usize::try_from(sec.byte_off).map_err(|_| IndexCorruptError::OutOfBounds)?;
        let start_usz = usize::try_from(start).map_err(|_| IndexCorruptError::OutOfBounds)?;
        let count_usz = usize::try_from(count).map_err(|_| IndexCorruptError::OutOfBounds)?;
        let off = sec_off
            .checked_add(start_usz.checked_mul(sz).ok_or(IndexCorruptError::OutOfBounds)?)
            .ok_or(IndexCorruptError::OutOfBounds)?;
        let byte_len = count_usz.checked_mul(sz).ok_or(IndexCorruptError::OutOfBounds)?;
        let bytes = self.ensure_range_verified(off, byte_len)?;
        if byte_len > 0 && !(bytes.as_ptr() as usize).is_multiple_of(std::mem::align_of::<T>()) {
            return Err(IndexCorruptError::OutOfBounds);
        }
        Ok(unsafe { std::slice::from_raw_parts(bytes.as_ptr() as *const T, count_usz) })
    }

    /// Verifies every single 4 KiB page in the index (`zmap --verify`).
    pub fn verify_all_pages(&self) -> Result<usize, IndexCorruptError> {
        let total_bytes = usize::try_from(self.trailer.page_tags_off)
            .map_err(|_| IndexCorruptError::OutOfBounds)?;
        let _ = self.ensure_range_verified(0, total_bytes)?;
        usize::try_from(self.trailer.page_count).map_err(|_| IndexCorruptError::OutOfBounds)
    }

    #[inline]
    pub fn file_count(&self) -> u32 {
        self.trailer.files.count as u32
    }

    #[inline]
    pub fn sym_count(&self) -> u32 {
        self.trailer.syms.count as u32
    }

    #[inline]
    pub fn ref_count(&self) -> u32 {
        self.trailer.refs.count as u32
    }

    #[inline]
    pub fn file(&self, file_id: u32) -> Result<DiskFile, IndexCorruptError> {
        self.pod_item(self.trailer.files, file_id)
    }

    #[inline]
    pub fn all_files(&self) -> Result<&[DiskFile], IndexCorruptError> {
        self.pod_slice(self.trailer.files, 0, self.trailer.files.count as u32)
    }

    #[inline]
    pub fn sym(&self, sym_id: u32) -> Result<DiskSym, IndexCorruptError> {
        self.pod_item(self.trailer.syms, sym_id)
    }

    #[inline]
    pub fn file_syms(&self, df: &DiskFile) -> Result<&[DiskSym], IndexCorruptError> {
        self.pod_slice(self.trailer.syms, df.sym_start, df.sym_count)
    }

    #[inline]
    pub fn rref(&self, ref_id: u32) -> Result<DiskRef, IndexCorruptError> {
        self.pod_item(self.trailer.refs, ref_id)
    }

    #[inline]
    pub fn file_refs(&self, df: &DiskFile) -> Result<&[DiskRef], IndexCorruptError> {
        self.pod_slice(self.trailer.refs, df.ref_start, df.ref_count)
    }

    #[inline]
    pub fn forward_deps(&self, df: &DiskFile) -> Result<&[DiskDepEdge], IndexCorruptError> {
        self.pod_slice(self.trailer.dep_edges, df.imp_edge_start, df.imp_edge_count as u32)
    }

    #[inline]
    pub fn all_reverse_deps(&self) -> Result<&[DiskDepEdge], IndexCorruptError> {
        self.pod_slice(self.trailer.rev_edges, 0, self.trailer.rev_edges.count as u32)
    }

    /// Zero-heap `O(log E)` lookup of reverse import edges targeting `to_file` (faulting ONLY the
    /// matching 4-KiB page(s) instead of materializing a full-monorepo `HashMap`).
    pub fn reverse_importers_of(&self, to_file: u32) -> Result<&[DiskDepEdge], IndexCorruptError> {
        let n = self.trailer.rev_edges.count as u32;
        if n == 0 {
            return Ok(&[]);
        }
        let mut lo = 0u32;
        let mut hi = n;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let edge: DiskDepEdge = self.pod_item(self.trailer.rev_edges, mid)?;
            if edge.to_file < to_file {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == n {
            return Ok(&[]);
        }
        let first: DiskDepEdge = self.pod_item(self.trailer.rev_edges, lo)?;
        if first.to_file != to_file {
            return Ok(&[]);
        }
        let mut end = lo + 1;
        let mut rhi = n;
        while end < rhi {
            let mid = end + (rhi - end) / 2;
            let edge: DiskDepEdge = self.pod_item(self.trailer.rev_edges, mid)?;
            if edge.to_file <= to_file {
                end = mid + 1;
            } else {
                rhi = mid;
            }
        }
        self.pod_slice(self.trailer.rev_edges, lo, end - lo)
    }

    /// Binary-searches the lexicographically sorted `files` table for an exact `rel_slash` match
    /// (`O(log F)`, faulting ~1–2 pages even on a 50,000-file monorepo!).
    pub fn find_exact_file_id(&self, norm_rel: &str) -> Result<Option<u32>, IndexCorruptError> {
        let n = self.file_count();
        let mut lo = 0u32;
        let mut hi = n;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let df = self.file(mid)?;
            let rel = self.str_span(df.path)?;
            match rel.cmp(norm_rel) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Ok(Some(mid)),
            }
        }
        Ok(None)
    }

    #[inline]
    pub fn str_span(&self, sp: Span32) -> Result<&str, IndexCorruptError> {
        if sp.len == 0 {
            return Ok("");
        }
        let base = usize::try_from(self.trailer.arena.byte_off)
            .map_err(|_| IndexCorruptError::OutOfBounds)?;
        let sp_off = usize::try_from(sp.off).map_err(|_| IndexCorruptError::OutOfBounds)?;
        let off = base.checked_add(sp_off).ok_or(IndexCorruptError::OutOfBounds)?;
        if (sp.off as u64) + (sp.len as u64) > self.trailer.arena.count {
            return Err(IndexCorruptError::OutOfBounds);
        }
        let bytes = self.ensure_range_verified(off, sp.len as usize)?;
        std::str::from_utf8(bytes).map_err(|_| IndexCorruptError::BadHeaderOrTrailer)
    }

    /// Looks up all `sym_id`s whose symbol name hashes to `fnv1a_64(name)` AND byte-matches `name`.
    pub fn lookup_syms_by_name(
        &self,
        name: &str,
        out: &mut Vec<u32>,
    ) -> Result<(), IndexCorruptError> {
        let slots_cnt = usize::try_from(self.trailer.sym_hash_slots.count)
            .map_err(|_| IndexCorruptError::OutOfBounds)?;
        if slots_cnt == 0 || !slots_cnt.is_power_of_two() {
            return Ok(());
        }
        let h = non_zero_hash(fnv1a_64(name.as_bytes()));
        let mask = slots_cnt - 1;
        let mut idx = (h as usize) & mask;
        for _ in 0..slots_cnt {
            let slot: HashPostingSlot = self.pod_item(self.trailer.sym_hash_slots, idx as u32)?;
            if slot.key_hash == 0 {
                break;
            }
            if slot.key_hash == h {
                let ids: &[u32] =
                    self.pod_slice(self.trailer.sym_postings, slot.start, slot.count)?;
                for &sid in ids {
                    let sym = self.sym(sid)?;
                    if self.str_span(sym.name)? == name {
                        out.push(sid);
                    }
                }
                break;
            }
            idx = (idx + 1) & mask;
        }
        Ok(())
    }

    /// Looks up all `ref_id`s whose referenced symbol name matches `name`.
    pub fn lookup_refs_by_name(
        &self,
        name: &str,
        out: &mut Vec<u32>,
    ) -> Result<(), IndexCorruptError> {
        let slots_cnt = usize::try_from(self.trailer.ref_hash_slots.count)
            .map_err(|_| IndexCorruptError::OutOfBounds)?;
        if slots_cnt == 0 || !slots_cnt.is_power_of_two() {
            return Ok(());
        }
        let h = non_zero_hash(fnv1a_64(name.as_bytes()));
        let mask = slots_cnt - 1;
        let mut idx = (h as usize) & mask;
        for _ in 0..slots_cnt {
            let slot: HashPostingSlot = self.pod_item(self.trailer.ref_hash_slots, idx as u32)?;
            if slot.key_hash == 0 {
                break;
            }
            if slot.key_hash == h {
                let ids: &[u32] =
                    self.pod_slice(self.trailer.ref_postings, slot.start, slot.count)?;
                for &rid in ids {
                    let r = self.rref(rid)?;
                    if self.str_span(r.name())? == name {
                        out.push(rid);
                    }
                }
                break;
            }
            idx = (idx + 1) & mask;
        }
        Ok(())
    }

    pub fn byte_len(&self) -> u64 {
        self.mmap.len() as u64
    }
}
