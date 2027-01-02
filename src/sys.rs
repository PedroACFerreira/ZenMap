//! Cross-platform OS/filesystem primitives, `0700`/`0600` private cache I/O, bounded non-mmap
//! source-file reads (SIGBUS-immune), 1-hop parent-FD-cached VFS operations, Windows `kernel32`
//! 64-bit file identity & working-set telemetry, and umbrella-directory guards.

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicBool;
use std::{
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
};

pub const MAX_SOURCE_FILE_BYTES: usize = 16 * 1024 * 1024;

static TEMP_SEQ: AtomicU32 = AtomicU32::new(1);

macro_rules! int_at {
    ($name:ident, $ty:ty, $conv:ident, $n:literal) => {
        #[inline(always)]
        pub(crate) fn $name(b: &[u8], off: usize) -> $ty {
            <$ty>::$conv(b[off..off + $n].try_into().unwrap())
        }
    };
}
int_at!(le_u16, u16, from_le_bytes, 2);
int_at!(le_u32, u32, from_le_bytes, 4);
int_at!(le_u64, u64, from_le_bytes, 8);
int_at!(le_i64, i64, from_le_bytes, 8);
int_at!(be_u16, u16, from_be_bytes, 2);
int_at!(be_u32, u32, from_be_bytes, 4);

#[cfg(target_os = "linux")]
pub(crate) const OPEN_LARGEFILE_FLAG: libc::c_int = libc::O_LARGEFILE;
#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) const OPEN_LARGEFILE_FLAG: libc::c_int = 0;

#[cfg(unix)]
#[inline]
pub fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

#[inline]
pub fn is_elevated_setid() -> bool {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        use std::sync::atomic::AtomicU8;
        static AT_SEC_STATE: AtomicU8 = AtomicU8::new(0); // 0 = unknown, 1 = normal, 2 = secure
        let st = match AT_SEC_STATE.load(Ordering::Relaxed) {
            0 => {
                // Weak `dlsym` avoids linking hard against `getauxval@GLIBC_2.16`, keeping the
                // dynamic `-linux-gnu` binary runnable even on pre-2.16 legacy glibc systems.
                let sym = libc::dlsym(libc::RTLD_DEFAULT, c"getauxval".as_ptr());
                let sec = if !sym.is_null() {
                    let f: unsafe extern "C" fn(libc::c_ulong) -> libc::c_ulong =
                        std::mem::transmute(sym);
                    f(libc::AT_SECURE) != 0
                } else {
                    false
                };
                let v = if sec { 2 } else { 1 };
                AT_SEC_STATE.store(v, Ordering::Relaxed);
                v
            }
            v => v,
        };
        st == 2 || libc::getuid() != libc::geteuid() || libc::getgid() != libc::getegid()
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(all(target_os = "linux", target_env = "gnu"))
    ))]
    unsafe {
        libc::getauxval(libc::AT_SECURE) != 0
            || libc::getuid() != libc::geteuid()
            || libc::getgid() != libc::getegid()
    }
    #[cfg(all(
        unix,
        not(any(target_os = "linux", target_os = "android")),
        any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly",
            target_os = "illumos",
            target_os = "solaris"
        )
    ))]
    unsafe {
        unsafe extern "C" {
            fn issetugid() -> libc::c_int;
        }
        issetugid() != 0 || libc::getuid() != libc::geteuid() || libc::getgid() != libc::getegid()
    }
    #[cfg(all(
        unix,
        not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly",
            target_os = "illumos",
            target_os = "solaris"
        ))
    ))]
    unsafe {
        libc::getuid() != libc::geteuid() || libc::getgid() != libc::getegid()
    }
    #[cfg(not(unix))]
    false
}

pub fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let (first, limit, mut off) = (needle[0], haystack.len() - needle.len() + 1, 0usize);
    while off < limit {
        #[cfg(unix)]
        let rel = unsafe {
            let base = haystack.as_ptr().add(off);
            let found = libc::memchr(base as *const libc::c_void, i32::from(first), limit - off);
            (!found.is_null()).then(|| (found as usize) - (base as usize))
        };
        #[cfg(not(unix))]
        let rel = haystack[off..limit].iter().position(|&b| b == first);
        let Some(r) = rel else { return false };
        let idx = off + r;
        if &haystack[idx..idx + needle.len()] == needle {
            return true;
        }
        off = idx + 1;
    }
    false
}

// ==================== WINDOWS NATIVE KERNEL32 PRIMITIVES ====================
#[cfg(windows)]
mod win_ffi {
    use std::{ffi::c_void, fs::File, io, os::windows::io::AsRawHandle, path::Path};

    use super::FileMeta;

    pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const WIN_TICKS_PER_SEC: i64 = 10_000_000;
    const WIN_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct WinFileTime {
        pub dw_low_date_time: u32,
        pub dw_high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct ByHandleFileInformation {
        pub dw_file_attributes: u32,
        pub ft_creation_time: WinFileTime,
        pub ft_last_access_time: WinFileTime,
        pub ft_last_write_time: WinFileTime,
        pub dw_volume_serial_number: u32,
        pub n_file_size_high: u32,
        pub n_file_size_low: u32,
        pub n_number_of_links: u32,
        pub n_file_index_high: u32,
        pub n_file_index_low: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct ProcessMemoryCounters {
        pub cb: u32,
        pub page_fault_count: u32,
        pub peak_working_set_size: usize,
        pub working_set_size: usize,
        pub quota_peak_paged_pool_usage: usize,
        pub quota_paged_pool_usage: usize,
        pub quota_peak_non_paged_pool_usage: usize,
        pub quota_non_paged_pool_usage: usize,
        pub pagefile_usage: usize,
        pub peak_pagefile_usage: usize,
    }

    unsafe extern "system" {
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFinalPathNameByHandleW(
            h_file: *mut c_void,
            lpsz_file_path: *mut u16,
            cch_file_path: u32,
            dw_flags: u32,
        ) -> u32;
        fn GetCurrentProcess() -> *mut c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    #[inline]
    fn filetime_to_unix(ft: WinFileTime) -> (i64, u32) {
        let ticks = ((ft.dw_high_date_time as u64) << 32) | (ft.dw_low_date_time as u64);
        const EPOCH_TICKS: u64 = (WIN_TO_UNIX_EPOCH_SECS as u64) * (WIN_TICKS_PER_SEC as u64);
        if ticks < EPOCH_TICKS {
            return (0, 0);
        }
        let unix_ticks = ticks - EPOCH_TICKS;
        let secs_unix = (unix_ticks / (WIN_TICKS_PER_SEC as u64)) as i64;
        let rem_ticks = (unix_ticks % (WIN_TICKS_PER_SEC as u64)) as u32;
        (secs_unix, rem_ticks * 100)
    }

    pub fn handle_file_meta(file: &File) -> io::Result<FileMeta> {
        let mut info = ByHandleFileInformation::default();
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let (mtime_sec, mtime_nsec) = filetime_to_unix(info.ft_last_write_time);
        let size = ((info.n_file_size_high as u64) << 32) | (info.n_file_size_low as u64);
        let ino = ((info.n_file_index_high as u64) << 32) | (info.n_file_index_low as u64);
        let dev = info.dw_volume_serial_number as u64;
        let is_dir = (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        let is_reparse = (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        let is_sym = if is_reparse { file.metadata()?.file_type().is_symlink() } else { false };
        Ok(FileMeta {
            mtime_sec,
            mtime_nsec,
            ctime_sec: mtime_sec,
            ctime_nsec: mtime_nsec,
            size,
            dev,
            ino,
            is_dir: is_dir && !is_sym,
            is_reg: !is_dir && !is_sym,
            is_symlink: is_sym,
        })
    }

    /// Queries the 64-bit `(volume_serial, file_index)` of a directory for cycle detection on Windows.
    pub fn query_dir_identity(path: &Path) -> Option<(u64, u64)> {
        use std::os::windows::ffi::OsStrExt;
        const OPEN_EXISTING: u32 = 3;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const INVALID_HANDLE: isize = -1;
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide.push(0);
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                7,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if (h as isize) == INVALID_HANDLE || h.is_null() {
            return None;
        }
        let mut info = ByHandleFileInformation::default();
        let ok = unsafe { GetFileInformationByHandle(h, &mut info) };
        unsafe {
            let _ = CloseHandle(h);
        }
        if ok == 0 {
            return None;
        }
        let dev = info.dw_volume_serial_number as u64;
        let ino = ((info.n_file_index_high as u64) << 32) | (info.n_file_index_low as u64);
        // Require `ino != 0` so ReFS 128-bit-ID volumes / FAT / virtual FSes with `nFileIndex == 0`
        // never trigger false-positive `(dev, 0)` symlink-cycle skips!
        (ino != 0).then_some((dev, ino))
    }

    #[inline]
    pub fn trim_trailing_sep_u16(mut s: &[u16]) -> &[u16] {
        // Preserve full `\\?\C:\...`, `\\?\UNC\...`, and `\\?\Volume{guid}\...` prefixes intact so
        // UNC hostnames and volume GUIDs can NEVER collide; only trim trailing separators.
        while s.len() > 4 && matches!(s.last(), Some(&0x005C | &0x002F)) {
            s = &s[..s.len() - 1];
        }
        s
    }

    trait AsciiCaseU16 {
        fn eq_ignore_ascii_case_u16(&self, other: &[u16]) -> bool;
    }
    impl AsciiCaseU16 for [u16] {
        #[inline]
        fn eq_ignore_ascii_case_u16(&self, other: &[u16]) -> bool {
            self.len() == other.len()
                && self.iter().zip(other.iter()).all(|(&a, &b)| {
                    let la = if (b'A' as u16..=b'Z' as u16).contains(&a) { a + 32 } else { a };
                    let lb = if (b'A' as u16..=b'Z' as u16).contains(&b) { b + 32 } else { b };
                    la == lb
                })
        }
    }

    fn with_final_path_u16<R>(file: &File, f: impl FnOnce(&[u16]) -> R) -> Option<R> {
        let mut stack = [0u16; 520];
        let n = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                stack.as_mut_ptr(),
                stack.len() as u32,
                0,
            ) as usize
        };
        if n == 0 {
            return None;
        }
        if n < stack.len() {
            return Some(f(trim_trailing_sep_u16(&stack[..n])));
        }
        let mut heap = vec![0u16; n + 16];
        let n2 = unsafe {
            GetFinalPathNameByHandleW(file.as_raw_handle(), heap.as_mut_ptr(), heap.len() as u32, 0)
                as usize
        };
        (n2 > 0 && n2 < heap.len()).then(|| f(trim_trailing_sep_u16(&heap[..n2])))
    }

    pub fn final_path_u16_of_handle(file: &File) -> Option<Vec<u16>> {
        with_final_path_u16(file, <[u16]>::to_vec)
    }

    pub fn is_handle_beneath_root(file: &File, norm_root_u16: &[u16]) -> bool {
        if norm_root_u16.is_empty() {
            return false;
        }
        // Fail closed (`false`) when target handle lacks a resolvable DOS/UNC final path
        with_final_path_u16(file, |norm| {
            norm.len() >= norm_root_u16.len()
                && norm[..norm_root_u16.len()].eq_ignore_ascii_case_u16(norm_root_u16)
                && (norm.len() == norm_root_u16.len()
                    || norm_root_u16.last() == Some(&0x005C)
                    || matches!(norm[norm_root_u16.len()], 0x005C | 0x002F))
        })
        .unwrap_or(false)
    }

    pub fn peak_rss_kib() -> u64 {
        let mut pmc = ProcessMemoryCounters {
            cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
            ..Default::default()
        };
        let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) };
        if ok != 0 { (pmc.peak_working_set_size / 1024) as u64 } else { 0 }
    }
}

#[cfg(windows)]
fn is_windows_reserved_device_segment(seg: &str) -> bool {
    let stem = seg.split(['.', ':']).next().unwrap_or(seg).trim_end_matches(' ').as_bytes();
    match stem.len() {
        3 => ["CON", "PRN", "AUX", "NUL"].iter().any(|r| stem.eq_ignore_ascii_case(r.as_bytes())),
        4 if matches!(stem[3], b'1'..=b'9') => {
            stem[..3].eq_ignore_ascii_case(b"COM") || stem[..3].eq_ignore_ascii_case(b"LPT")
        }
        6 => stem.eq_ignore_ascii_case(b"CONIN$"),
        7 => stem.eq_ignore_ascii_case(b"CONOUT$"),
        _ => false,
    }
}

#[cfg(windows)]
fn is_windows_reserved_device_path(p: &Path) -> bool {
    p.components().any(|comp| match comp {
        std::path::Component::Normal(os) => match os.to_str() {
            Some(s) => s.split(['/', '\\']).any(is_windows_reserved_device_segment),
            None => os.to_string_lossy().split(['/', '\\']).any(is_windows_reserved_device_segment),
        },
        _ => false,
    })
}

pub fn open_nosym_ro(p: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        if is_windows_reserved_device_path(p) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "reserved Windows device name",
            ));
        }
        // Reject NTFS symlinks & junctions (`is_symlink()` covers all name-surrogate reparse tags)
        // WITHOUT passing `FILE_FLAG_OPEN_REPARSE_POINT` so Windows 11 OneDrive, ProjFS (VFS-for-Git),
        // and Dedup filter reparse points hydrate transparently on open!
        if fs::symlink_metadata(p)?.file_type().is_symlink() {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "symlink/junction blocked"));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | OPEN_LARGEFILE_FLAG);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(7);
    }
    let f = opts.open(p)?;
    #[cfg(windows)]
    if f.metadata()?.file_type().is_symlink() {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "symlink/junction blocked"));
    }
    Ok(f)
}

#[cfg(unix)]
fn pread_into_spare(file: &File, target: usize, out: &mut Vec<u8>) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    out.clear();
    if target == 0 {
        return Ok(());
    }
    out.reserve(target);
    let base_ptr = out.spare_capacity_mut().as_mut_ptr() as *mut u8;
    let fd = file.as_raw_fd();
    let mut off = 0usize;
    while off < target {
        let chunk = (target - off).min(0x7fff_f000);
        let n = unsafe {
            libc::pread(fd, base_ptr.add(off) as *mut libc::c_void, chunk, off as libc::off_t)
        };
        if n == 0 {
            break;
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        off += n as usize;
    }
    unsafe {
        out.set_len(off);
    }
    Ok(())
}

fn read_nosym_with_stamp_into(
    path: &Path,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> io::Result<FileStamp> {
    out.clear();
    let file = open_nosym_ro(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let meta = fstat_raw_fd(file.as_raw_fd())?;
        if !meta.is_reg {
            return Err(io::Error::new(ErrorKind::InvalidInput, "not a regular file"));
        }
        if meta.size > max_bytes as u64 {
            return Err(io::Error::new(ErrorKind::InvalidData, "file exceeds max source size"));
        }
        pread_into_spare(&file, (meta.size as usize).min(max_bytes), out)?;
        Ok(FileStamp { mtime_sec: meta.mtime_sec, mtime_nsec: meta.mtime_nsec, size: meta.size })
    }
    #[cfg(not(unix))]
    {
        use std::io::Read;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(ErrorKind::InvalidInput, "not a regular file"));
        }
        let len = meta.len();
        if len > max_bytes as u64 {
            return Err(io::Error::new(ErrorKind::InvalidData, "file exceeds max source size"));
        }
        let stamp = FileStamp::from_meta(&meta);
        out.reserve((len as usize).min(max_bytes));
        (&file).take((max_bytes + 1) as u64).read_to_end(out)?;
        if out.len() > max_bytes {
            out.clear();
            return Err(io::Error::new(ErrorKind::InvalidData, "file grew past max source size"));
        }
        Ok(stamp)
    }
}

/// Reads a mutable source file via bounded `pread` / `read` into a reusable buffer without `mmap`,
/// without redundant userspace zero-filling, and with `O_NOFOLLOW` (guaranteeing SIGBUS immunity).
pub fn read_source_bounded_into(
    path: &Path,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    read_nosym_with_stamp_into(path, max_bytes, out).map(|_| ())
}

/// Opens `path` once with `O_NOFOLLOW`, validates regular-file bounds on the opened descriptor,
/// and returns `(bytes, FileStamp)` with zero double-open TOCTOU.
pub fn read_bounded_file_with_stamp(
    path: &Path,
    max_bytes: usize,
) -> io::Result<(Vec<u8>, FileStamp)> {
    let mut out = Vec::new();
    let stamp = read_nosym_with_stamp_into(path, max_bytes, &mut out)?;
    Ok((out, stamp))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct FileStamp {
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub size: u64,
}

impl FileStamp {
    pub fn from_meta(m: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            Self { mtime_sec: m.mtime(), mtime_nsec: m.mtime_nsec() as u32, size: m.len() }
        }
        #[cfg(not(unix))]
        {
            let (sec, nsec) = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::SystemTime::UNIX_EPOCH).ok())
                .map_or((0, 0), |d| (d.as_secs() as i64, d.subsec_nanos()));
            Self { mtime_sec: sec, mtime_nsec: nsec, size: m.len() }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileMeta {
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
    pub size: u64,
    pub dev: u64,
    pub ino: u64,
    pub is_dir: bool,
    pub is_reg: bool,
    pub is_symlink: bool,
}

impl FileMeta {
    #[inline]
    pub fn ctime_hash(&self) -> u32 {
        (self.ctime_sec as u32).wrapping_mul(0x9E37_79B1) ^ self.ctime_nsec
    }

    #[inline]
    pub fn same_version_as(&self, other: &Self) -> bool {
        self.mtime_sec == other.mtime_sec
            && self.mtime_nsec == other.mtime_nsec
            && self.ctime_sec == other.ctime_sec
            && self.ctime_nsec == other.ctime_nsec
            && self.size == other.size
            && (self.ino == 0 || other.ino == 0 || (self.dev == other.dev && self.ino == other.ino))
            && self.is_reg == other.is_reg
    }
}

#[inline]
pub fn is_invalid_rel_path(rel: &str) -> bool {
    #[cfg(unix)]
    {
        rel.starts_with('/') || rel.as_bytes().contains(&0) || rel.split('/').any(|s| s == "..")
    }
    #[cfg(not(unix))]
    {
        rel.starts_with('/')
            || rel.starts_with('\\')
            || rel.contains(':')
            || rel.as_bytes().contains(&0)
            || rel.split(['/', '\\']).any(|s| s == "..")
    }
}

#[inline]
pub fn same_file_identity(fd_meta: &fs::Metadata, path_meta: &FileMeta) -> bool {
    #[cfg(unix)]
    {
        path_meta.ino == 0 || (fd_meta.dev() == path_meta.dev && fd_meta.ino() == path_meta.ino)
    }
    #[cfg(not(unix))]
    {
        let s = FileStamp::from_meta(fd_meta);
        s.mtime_sec == path_meta.mtime_sec
            && s.mtime_nsec == path_meta.mtime_nsec
            && s.size == path_meta.size
    }
}

#[cfg(unix)]
#[inline]
fn file_meta_from_std_meta(m: &fs::Metadata) -> FileMeta {
    let ft = m.file_type();
    FileMeta {
        mtime_sec: m.mtime(),
        mtime_nsec: m.mtime_nsec() as u32,
        ctime_sec: m.ctime(),
        ctime_nsec: m.ctime_nsec() as u32,
        size: m.len(),
        dev: m.dev(),
        ino: m.ino(),
        is_dir: ft.is_dir(),
        is_reg: ft.is_file(),
        is_symlink: ft.is_symlink(),
    }
}

#[cfg(not(unix))]
#[inline]
pub(crate) fn file_meta_from_std_meta_non_unix(m: &fs::Metadata) -> FileMeta {
    let ft = m.file_type();
    let stamp = FileStamp::from_meta(m);
    // Rust's `FileType::is_symlink()` on Windows returns `true` for name-surrogate reparse points
    // (`IO_REPARSE_TAG_SYMLINK` and `IO_REPARSE_TAG_MOUNT_POINT` junctions) while leaving OneDrive,
    // ProjFS, and NTFS Dedup filter reparse points indexable as regular files/directories!
    let is_sym = ft.is_symlink();
    FileMeta {
        mtime_sec: stamp.mtime_sec,
        mtime_nsec: stamp.mtime_nsec,
        ctime_sec: stamp.mtime_sec,
        ctime_nsec: stamp.mtime_nsec,
        size: stamp.size,
        dev: 0,
        ino: 0,
        is_dir: ft.is_dir() && !is_sym,
        is_reg: ft.is_file() && !is_sym,
        is_symlink: is_sym,
    }
}

#[cfg(windows)]
#[inline]
pub(crate) fn enrich_dir_identity_win(path: &Path, meta: &mut FileMeta) {
    if let Some((dev, ino)) = win_ffi::query_dir_identity(path) {
        meta.dev = dev;
        meta.ino = ino;
    }
}

pub fn stat_nofollow(path: &Path) -> io::Result<FileMeta> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        if !bytes.is_empty() && bytes.len() < 1020 && !bytes.contains(&0) {
            let mut cbuf: std::mem::MaybeUninit<[u8; 1024]> = std::mem::MaybeUninit::uninit();
            let ptr = cbuf.as_mut_ptr() as *mut u8;
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
                *ptr.add(bytes.len()) = 0;
            }
            return fstatat_raw_fd(libc::AT_FDCWD, ptr as *const libc::c_char);
        }
        let m = fs::symlink_metadata(path)?;
        Ok(file_meta_from_std_meta(&m))
    }
    #[cfg(not(unix))]
    {
        let m = fs::symlink_metadata(path)?;
        Ok(file_meta_from_std_meta_non_unix(&m))
    }
}

/// Anchored workspace root directory handle enabling zero-allocation `fstatat` / `openat2` /
/// parent-FD-cached relative lookups on Linux (2.6.16..7.x), macOS, BSDs, Illumos, Android,
/// and handle-verified `GetFinalPathNameByHandleW` + `GetFileInformationByHandle` on Windows.
pub struct RootDirHandle {
    root: PathBuf,
    #[cfg(windows)]
    norm_root_u16: Option<Vec<u16>>,
    #[cfg(all(not(unix), not(windows)))]
    canon_root: Option<PathBuf>,
    #[cfg(unix)]
    dir_file: Option<File>,
}

#[cfg(target_os = "linux")]
static OPENAT2_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

/// Test hook to exercise the older-Linux-kernel (`< 5.6`, Debian 9/10, RHEL 7/8,
/// restricted seccomp container) `fstatat` + `openat_walk_nosym_unix` code path on modern hosts.
#[doc(hidden)]
pub fn set_force_legacy_syscalls_for_test(force: bool) {
    #[cfg(target_os = "linux")]
    OPENAT2_UNSUPPORTED.store(force, Ordering::SeqCst);
    #[cfg(not(target_os = "linux"))]
    let _ = force;
}

#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32"))]
pub(crate) type UnixStatBuf = libc::stat64;
#[cfg(all(unix, not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32"))))]
pub(crate) type UnixStatBuf = libc::stat;

#[cfg(unix)]
#[inline]
#[allow(clippy::unnecessary_cast)]
pub(crate) fn file_meta_from_libc_stat(st: &UnixStatBuf) -> FileMeta {
    let fmt = (st.st_mode as u32) & (libc::S_IFMT as u32);
    #[cfg(target_os = "netbsd")]
    let (mt_ns, ct_ns) = (st.st_mtimensec as u32, st.st_ctimensec as u32);
    #[cfg(not(target_os = "netbsd"))]
    let (mt_ns, ct_ns) = (st.st_mtime_nsec as u32, st.st_ctime_nsec as u32);
    FileMeta {
        mtime_sec: st.st_mtime as i64,
        mtime_nsec: mt_ns,
        ctime_sec: st.st_ctime as i64,
        ctime_nsec: ct_ns,
        size: st.st_size.max(0) as u64,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        is_dir: fmt == (libc::S_IFDIR as u32),
        is_reg: fmt == (libc::S_IFREG as u32),
        is_symlink: fmt == (libc::S_IFLNK as u32),
    }
}

#[cfg(unix)]
#[inline]
pub(crate) fn fstat_raw_fd(fd: libc::c_int) -> io::Result<FileMeta> {
    let mut st: std::mem::MaybeUninit<UnixStatBuf> = std::mem::MaybeUninit::uninit();
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32"))]
    let rc = unsafe { libc::fstat64(fd, st.as_mut_ptr()) };
    #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32")))]
    let rc = unsafe { libc::fstat(fd, st.as_mut_ptr()) };
    if rc == 0 {
        let st = unsafe { st.assume_init() };
        Ok(file_meta_from_libc_stat(&st))
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(unix)]
#[inline]
pub(crate) fn fstatat_raw_fd(
    dir_fd: libc::c_int,
    cptr: *const libc::c_char,
) -> io::Result<FileMeta> {
    let mut st: std::mem::MaybeUninit<UnixStatBuf> = std::mem::MaybeUninit::uninit();
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32"))]
    let rc = unsafe { libc::fstatat64(dir_fd, cptr, st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
    #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32")))]
    let rc = unsafe { libc::fstatat(dir_fd, cptr, st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
    if rc == 0 {
        let st = unsafe { st.assume_init() };
        Ok(file_meta_from_libc_stat(&st))
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Component-by-component `openat(..., O_NOFOLLOW)` fallback for older Linux kernels
/// (`< 5.6`, e.g. Debian 9/10, RHEL 7/8, older Docker seccomp), paths >= 1020 bytes, macOS, and BSDs.
/// Guarantees symlinks and `..` escapes are rejected at EVERY intermediate path component!
#[cfg(unix)]
fn openat_walk_nosym_unix(root_fd: libc::c_int, rel: &[u8], leaf_is_dir: bool) -> io::Result<File> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let mut cur_dir: Option<File> = None;
    let mut comps = rel.split(|&b| b == b'/').filter(|s| !s.is_empty() && *s != b".").peekable();
    if comps.peek().is_none() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "empty relative path"));
    }
    let mut seg_buf: std::mem::MaybeUninit<[u8; 512]> = std::mem::MaybeUninit::uninit();
    let seg_ptr = seg_buf.as_mut_ptr() as *mut u8;
    while let Some(seg) = comps.next() {
        if seg == b".." || seg.contains(&0) {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "traversal rejected"));
        }
        let parent_fd = cur_dir.as_ref().map_or(root_fd, |f| f.as_raw_fd());
        let is_last = comps.peek().is_none();
        let flags = if is_last && !leaf_is_dir {
            libc::O_RDONLY
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC
                | libc::O_NOFOLLOW
                | OPEN_LARGEFILE_FLAG
        } else {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW
        };
        let fd = if seg.len() < 511 {
            unsafe {
                std::ptr::copy_nonoverlapping(seg.as_ptr(), seg_ptr, seg.len());
                *seg_ptr.add(seg.len()) = 0;
                libc::openat(parent_fd, seg_ptr as *const libc::c_char, flags)
            }
        } else {
            let cstr = std::ffi::CString::new(seg)
                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "nul in path"))?;
            unsafe { libc::openat(parent_fd, cstr.as_ptr(), flags) }
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let next_f = unsafe { File::from_raw_fd(fd) };
        if is_last {
            return Ok(next_f);
        }
        cur_dir = Some(next_f);
    }
    Err(io::Error::new(ErrorKind::NotFound, "path not found"))
}

#[cfg(unix)]
pub(crate) fn open_rel_nosym_unix(
    root_fd: libc::c_int,
    rel: &[u8],
    leaf_is_dir: bool,
) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    if !OPENAT2_UNSUPPORTED.load(Ordering::Relaxed)
        && !rel.is_empty()
        && rel.len() < 1020
        && !rel.contains(&0)
    {
        use std::os::unix::io::FromRawFd;
        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
        const RESOLVE_NO_SYMLINKS: u64 = 0x04;
        const RESOLVE_BENEATH: u64 = 0x08;

        let mut cbuf: std::mem::MaybeUninit<[u8; 1024]> = std::mem::MaybeUninit::uninit();
        let base_ptr = cbuf.as_mut_ptr() as *mut u8;
        let cptr = unsafe {
            std::ptr::copy_nonoverlapping(rel.as_ptr(), base_ptr, rel.len());
            *base_ptr.add(rel.len()) = 0;
            base_ptr as *const libc::c_char
        };
        let raw_flags = if leaf_is_dir {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW
        } else {
            libc::O_RDONLY
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC
                | libc::O_NOFOLLOW
                | OPEN_LARGEFILE_FLAG
        };
        let how = OpenHow {
            flags: (raw_flags as u32) as u64,
            mode: 0,
            resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
        };
        let raw_fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root_fd,
                cptr,
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            ) as libc::c_int
        };
        if raw_fd >= 0 {
            return Ok(unsafe { File::from_raw_fd(raw_fd) });
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENOSYS | libc::EPERM) => {
                OPENAT2_UNSUPPORTED.store(true, Ordering::Relaxed);
            }
            Some(libc::EINVAL | libc::EOPNOTSUPP | libc::EAGAIN) => {}
            _ => return Err(err),
        }
    }
    openat_walk_nosym_unix(root_fd, rel, leaf_is_dir)
}

#[cfg(unix)]
fn read_unix_file_fast(
    file: &File,
    walk_meta: Option<&FileMeta>,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> io::Result<(FileMeta, FileMeta)> {
    use std::os::unix::io::AsRawFd;
    let fd = file.as_raw_fd();

    // Fast path: when we already have `walk_meta` from the workspace walk milliseconds ago,
    // read straight into uninitialized spare capacity (`0` userspace memset!) and issue ONE
    // `fstat(fd)` afterwards; if `post_meta == walk_meta` and `off == post_meta.size`, we just
    // saved 50,000 redundant `pre_meta` `fstat` syscalls with 100% identical torn-read detection!
    if let Some(wm) = walk_meta
        && wm.is_reg
        && wm.size <= max_bytes as u64
    {
        let exp = wm.size as usize;
        let cap = exp.saturating_add(64).min(max_bytes.saturating_add(1));
        out.clear();
        out.reserve(cap);
        let ptr = out.spare_capacity_mut().as_mut_ptr() as *mut u8;
        let mut off = 0usize;
        let mut read_ok = true;
        while off <= exp && off < cap {
            let chunk = (cap - off).min(0x7fff_f000);
            let n = unsafe { libc::read(fd, ptr.add(off) as *mut libc::c_void, chunk) };
            if n == 0 {
                break;
            }
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                read_ok = false;
                break;
            }
            off += n as usize;
            // For non-empty unchanged regular files, VFS returns all `exp` bytes in the very first `read`!
            if exp > 0 && off == exp {
                break;
            }
        }
        if read_ok {
            let post_meta = fstat_raw_fd(fd)?;
            if !post_meta.is_reg {
                return Err(io::Error::new(ErrorKind::InvalidInput, "not a regular file"));
            }
            if post_meta.size > max_bytes as u64 {
                return Err(io::Error::new(ErrorKind::InvalidData, "file exceeds max source size"));
            }
            if post_meta.same_version_as(wm) && off == post_meta.size as usize {
                unsafe {
                    out.set_len(off);
                }
                return Ok((post_meta, post_meta));
            }
        }
    }

    // Fallback when `walk_meta` was absent or the file changed size/mtime since the walk
    let pre_meta = fstat_raw_fd(fd)?;
    if !pre_meta.is_reg {
        return Err(io::Error::new(ErrorKind::InvalidInput, "not a regular file"));
    }
    if pre_meta.size > max_bytes as u64 {
        return Err(io::Error::new(ErrorKind::InvalidData, "file exceeds max source size"));
    }
    pread_into_spare(file, (pre_meta.size as usize).min(max_bytes), out)?;
    let post_meta =
        fstat_raw_fd(fd).unwrap_or_else(|_| FileMeta { mtime_sec: -1, ..Default::default() });
    Ok((pre_meta, post_meta))
}

impl RootDirHandle {
    pub fn open(root: &Path) -> Self {
        #[cfg(unix)]
        let dir_file = {
            let mut opts = OpenOptions::new();
            opts.read(true).custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
            opts.open(root).ok()
        };
        #[cfg(windows)]
        let norm_root_u16 = {
            let mut opts = OpenOptions::new();
            use std::os::windows::fs::OpenOptionsExt;
            opts.access_mode(0).share_mode(7).custom_flags(0x0200_0000); // FILE_FLAG_BACKUP_SEMANTICS
            opts.open(root).ok().and_then(|f| win_ffi::final_path_u16_of_handle(&f))
        };
        #[cfg(all(not(unix), not(windows)))]
        let canon_root = fs::canonicalize(root).ok();
        Self {
            root: root.to_path_buf(),
            #[cfg(windows)]
            norm_root_u16,
            #[cfg(all(not(unix), not(windows)))]
            canon_root,
            #[cfg(unix)]
            dir_file,
        }
    }

    #[cfg(unix)]
    #[inline]
    pub(crate) fn raw_dir_fd(&self) -> Option<libc::c_int> {
        use std::os::unix::io::AsRawFd;
        self.dir_file.as_ref().map(|f| f.as_raw_fd())
    }

    #[inline]
    pub fn stat_rel_nofollow(&self, rel: &str) -> io::Result<FileMeta> {
        if !rel.is_empty() && is_invalid_rel_path(rel) {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "invalid relative path"));
        }
        #[cfg(unix)]
        if let Some(df) = &self.dir_file
            && rel.len() < 1020
        {
            use std::os::unix::io::AsRawFd;
            let root_fd = df.as_raw_fd();
            if rel.is_empty() {
                return fstatat_raw_fd(root_fd, c".".as_ptr());
            }
            let bytes = rel.as_bytes();
            if let Some(slash) = bytes.iter().rposition(|&b| b == b'/') {
                let parent = &bytes[..slash];
                let leaf = &bytes[slash + 1..];
                if leaf.is_empty() || leaf == b"." || leaf == b".." || leaf.len() >= 511 {
                    return Err(io::Error::new(ErrorKind::PermissionDenied, "invalid leaf"));
                }
                let pfile = open_rel_nosym_unix(root_fd, parent, true)?;
                let mut lbuf: std::mem::MaybeUninit<[u8; 512]> = std::mem::MaybeUninit::uninit();
                let ptr = lbuf.as_mut_ptr() as *mut u8;
                let cptr = unsafe {
                    std::ptr::copy_nonoverlapping(leaf.as_ptr(), ptr, leaf.len());
                    *ptr.add(leaf.len()) = 0;
                    ptr as *const libc::c_char
                };
                return fstatat_raw_fd(pfile.as_raw_fd(), cptr);
            }
            let mut cbuf: std::mem::MaybeUninit<[u8; 1024]> = std::mem::MaybeUninit::uninit();
            let base_ptr = cbuf.as_mut_ptr() as *mut u8;
            let cptr = unsafe {
                std::ptr::copy_nonoverlapping(rel.as_ptr(), base_ptr, rel.len());
                *base_ptr.add(rel.len()) = 0;
                base_ptr as *const libc::c_char
            };
            return fstatat_raw_fd(root_fd, cptr);
        }
        let abs = if rel.is_empty() { self.root.clone() } else { self.root.join(rel) };
        stat_nofollow(&abs)
    }

    /// Reads `rel` relative to `self.root` with symlink blocking (`openat2` `RESOLVE_BENEATH |
    /// RESOLVE_NO_SYMLINKS` on Linux 5.6+, component-by-component `O_NOFOLLOW` `openat` on older
    /// Debian/RHEL/containers/macOS/BSDs, and zero-`canonicalize` `GetFinalPathNameByHandleW` on
    /// Windows) and returns `(pre_meta, post_meta)` so concurrent writers are detected cleanly.
    #[inline]
    pub fn read_rel_bounded_with_meta(
        &self,
        rel: &str,
        max_bytes: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<(FileMeta, FileMeta)> {
        self.read_rel_with_walk_meta(rel, None, max_bytes, out)
    }

    #[inline]
    pub fn read_rel_with_walk_meta(
        &self,
        rel: &str,
        walk_meta: Option<&FileMeta>,
        max_bytes: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<(FileMeta, FileMeta)> {
        if rel.is_empty() || is_invalid_rel_path(rel) {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "invalid relative path"));
        }
        #[cfg(unix)]
        if let Some(df) = &self.dir_file {
            use std::os::unix::io::AsRawFd;
            out.clear();
            let file = open_rel_nosym_unix(df.as_raw_fd(), rel.as_bytes(), false)?;
            return read_unix_file_fast(&file, walk_meta, max_bytes, out);
        }
        #[cfg(windows)]
        {
            use std::io::Read;
            let _ = walk_meta;
            out.clear();
            let abs = self.root.join(rel);
            let file = open_nosym_ro(&abs)?;
            // Verify root containment directly on the ALREADY-OPEN `HANDLE` via `GetFinalPathNameByHandleW`
            // (eliminating 50,000 extra `fs::canonicalize` `CreateFileW` opens on Windows!)
            let Some(root_u16) = &self.norm_root_u16 else {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "unresolvable workspace root",
                ));
            };
            if !win_ffi::is_handle_beneath_root(&file, root_u16) {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "reparse traversal blocked",
                ));
            }
            let pre = win_ffi::handle_file_meta(&file)?;
            if !pre.is_reg {
                return Err(io::Error::new(ErrorKind::InvalidInput, "not a regular file"));
            }
            if pre.size > max_bytes as u64 {
                return Err(io::Error::new(ErrorKind::InvalidData, "file exceeds max source size"));
            }
            out.reserve((pre.size as usize).min(max_bytes));
            (&file).take((max_bytes + 1) as u64).read_to_end(out)?;
            if out.len() > max_bytes {
                out.clear();
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "file grew past max source size",
                ));
            }
            let post = win_ffi::handle_file_meta(&file)
                .unwrap_or_else(|_| FileMeta { mtime_sec: -1, ..Default::default() });
            Ok((pre, post))
        }
        #[cfg(all(not(unix), not(windows)))]
        {
            use std::io::Read;
            let _ = walk_meta;
            out.clear();
            let abs = self.root.join(rel);
            if let (Some(canon_root), Ok(canon_abs)) = (&self.canon_root, fs::canonicalize(&abs))
                && !canon_abs.starts_with(canon_root)
            {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "reparse traversal blocked",
                ));
            }
            let file = open_nosym_ro(&abs)?;
            let pre_m = file.metadata()?;
            if !pre_m.is_file() || pre_m.file_type().is_symlink() {
                return Err(io::Error::new(ErrorKind::InvalidInput, "not a regular file"));
            }
            let pre = file_meta_from_std_meta_non_unix(&pre_m);
            if pre.size > max_bytes as u64 {
                return Err(io::Error::new(ErrorKind::InvalidData, "file exceeds max source size"));
            }
            out.reserve((pre.size as usize).min(max_bytes));
            (&file).take((max_bytes + 1) as u64).read_to_end(out)?;
            if out.len() > max_bytes {
                out.clear();
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "file grew past max source size",
                ));
            }
            let post = file
                .metadata()
                .map(|m| file_meta_from_std_meta_non_unix(&m))
                .unwrap_or_else(|_| FileMeta { mtime_sec: -1, ..Default::default() });
            return Ok((pre, post));
        }
        #[cfg(unix)]
        {
            let _ = walk_meta;
            let abs = self.root.join(rel);
            let pre = stat_nofollow(&abs)?;
            if pre.is_symlink || !pre.is_reg {
                return Err(io::Error::new(ErrorKind::InvalidInput, "not a regular file"));
            }
            read_source_bounded_into(&abs, max_bytes, out)?;
            let post = stat_nofollow(&abs)
                .unwrap_or_else(|_| FileMeta { mtime_sec: -1, ..Default::default() });
            Ok((pre, post))
        }
    }

    #[inline]
    pub fn read_rel_bounded_into(
        &self,
        rel: &str,
        max_bytes: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        self.read_rel_bounded_with_meta(rel, max_bytes, out).map(|_| ())
    }
}

/// Per-worker 1-slot open parent directory FD cache for sorted path sequences (`is_index_fresh`
/// and `build_workspace_index` worker slices). Collapses 6-component VFS path walks + permission
/// checks down to a single leaf dentry lookup (`fstatat(dir_fd, basename)` / `openat(dir_fd, basename)`).
pub struct ParentDirFdCache {
    #[cfg(unix)]
    cur_dir: Vec<u8>,
    #[cfg(unix)]
    cur_fd: Option<File>,
    #[cfg(unix)]
    cur_dir_id: u32,
    #[cfg(unix)]
    cur_root_fd: libc::c_int,
}

impl Default for ParentDirFdCache {
    #[inline]
    fn default() -> Self {
        Self {
            #[cfg(unix)]
            cur_dir: Vec::new(),
            #[cfg(unix)]
            cur_fd: None,
            #[cfg(unix)]
            cur_dir_id: u32::MAX,
            #[cfg(unix)]
            cur_root_fd: -1,
        }
    }
}

impl ParentDirFdCache {
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(unix)]
    #[inline]
    fn clear_cached_fd(&mut self) {
        self.cur_fd = None;
        self.cur_dir.clear();
        self.cur_dir_id = u32::MAX;
        self.cur_root_fd = -1;
    }

    #[cfg(unix)]
    #[inline]
    fn dir_fd_for(&mut self, root_fd: libc::c_int, parent: &[u8]) -> io::Result<libc::c_int> {
        use std::os::unix::io::AsRawFd;
        if parent.is_empty() {
            return Ok(root_fd);
        }
        if self.cur_root_fd == root_fd
            && let Some(f) = &self.cur_fd
            && !self.cur_dir.is_empty()
            && self.cur_dir.as_slice() == parent
        {
            return Ok(f.as_raw_fd());
        }
        // Drop previous FD BEFORE opening the next directory so per-worker FD usage stays <= 1!
        self.clear_cached_fd();
        let opened = open_rel_nosym_unix(root_fd, parent, true)?;
        let raw = opened.as_raw_fd();
        self.cur_dir.extend_from_slice(parent);
        self.cur_root_fd = root_fd;
        self.cur_fd = Some(opened);
        Ok(raw)
    }

    /// 1-cycle integer-ID-cached leaf `fstatat` for `(parent_dir_id, leaf_cstr)` `.dirs` records:
    /// avoids backwards `/` scanning, avoids `memcmp` on directory prefixes, and keeps deduplicated
    /// leaf basenames hot inside L1 CPU cache across 50,000+ file workspaces.
    #[inline]
    pub fn stat_by_dir_id(
        &mut self,
        root: &RootDirHandle,
        dir_id: u32,
        dir_nul_rel: &[u8],
        leaf_nul: &[u8],
    ) -> io::Result<FileMeta> {
        if dir_id == u32::MAX || dir_nul_rel.last() != Some(&0) || leaf_nul.last() != Some(&0) {
            return Err(io::Error::new(ErrorKind::InvalidData, "unterminated or invalid dir id"));
        }
        let dir_rel = &dir_nul_rel[..dir_nul_rel.len() - 1];
        let leaf = &leaf_nul[..leaf_nul.len() - 1];
        if leaf.is_empty()
            || leaf == b"."
            || leaf == b".."
            || leaf.contains(&b'/')
            || leaf.contains(&0)
            || dir_rel.contains(&0)
        {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "invalid leaf or dir"));
        }
        #[cfg(unix)]
        if let Some(root_fd) = root.raw_dir_fd() {
            use std::os::unix::io::AsRawFd;
            let leaf_cptr = leaf_nul.as_ptr() as *const libc::c_char;
            if dir_rel.is_empty() {
                return fstatat_raw_fd(root_fd, leaf_cptr);
            }
            if self.cur_root_fd == root_fd
                && self.cur_dir_id == dir_id
                && let Some(f) = &self.cur_fd
            {
                return fstatat_raw_fd(f.as_raw_fd(), leaf_cptr);
            }
            self.clear_cached_fd();
            let opened = open_rel_nosym_unix(root_fd, dir_rel, true)?;
            let raw = opened.as_raw_fd();
            self.cur_dir_id = dir_id;
            self.cur_root_fd = root_fd;
            self.cur_fd = Some(opened);
            return fstatat_raw_fd(raw, leaf_cptr);
        }
        let d_str = std::str::from_utf8(dir_rel)
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "non-utf8 dir"))?;
        let l_str = std::str::from_utf8(leaf)
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "non-utf8 leaf"))?;
        if d_str.is_empty() {
            root.stat_rel_nofollow(l_str)
        } else {
            let mut joined = String::with_capacity(d_str.len() + 1 + l_str.len());
            joined.push_str(d_str);
            joined.push('/');
            joined.push_str(l_str);
            root.stat_rel_nofollow(&joined)
        }
    }

    /// Stats a MAC-authenticated NUL-terminated relative path slice (`rel\0`, where the final byte
    /// of `nul_rel` is `0`) with ZERO userspace buffer copies, ZERO UTF-8 scans, and 1-hop leaf VFS lookup!
    #[inline]
    pub fn stat_trusted_nul_rel(
        &mut self,
        root: &RootDirHandle,
        nul_rel: &[u8],
    ) -> io::Result<FileMeta> {
        if nul_rel.last() != Some(&0) {
            return Err(io::Error::new(ErrorKind::InvalidData, "unterminated path"));
        }
        let rel = &nul_rel[..nul_rel.len() - 1];
        if rel.contains(&0)
            || rel.first() == Some(&b'/')
            || rel == b"."
            || rel == b".."
            || rel.starts_with(b"../")
            || rel.ends_with(b"/..")
            || contains_subslice(rel, b"/../")
        {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "invalid relative path"));
        }
        #[cfg(unix)]
        if let Some(root_fd) = root.raw_dir_fd() {
            if rel.is_empty() {
                return fstatat_raw_fd(root_fd, c".".as_ptr());
            }
            if let Some(slash) = rel.iter().rposition(|&b| b == b'/') {
                let parent = &rel[..slash];
                let leaf = &rel[slash + 1..];
                if leaf.is_empty() || leaf == b"." || leaf == b".." {
                    return Err(io::Error::new(ErrorKind::PermissionDenied, "invalid leaf"));
                }
                let dfd = self.dir_fd_for(root_fd, parent)?;
                let leaf_cptr = unsafe { nul_rel.as_ptr().add(slash + 1) as *const libc::c_char };
                return fstatat_raw_fd(dfd, leaf_cptr);
            }
            return fstatat_raw_fd(root_fd, nul_rel.as_ptr() as *const libc::c_char);
        }
        let s = std::str::from_utf8(rel)
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "non-utf8 path"))?;
        root.stat_rel_nofollow(s)
    }

    /// Reads a workspace-relative source file using cached parent directory FD + bare leaf `openat`
    /// and single-`fstat` zero-`memset` `read`.
    #[inline]
    pub fn read_rel_with_hint(
        &mut self,
        root: &RootDirHandle,
        rel: &str,
        walk_meta: Option<&FileMeta>,
        max_bytes: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<(FileMeta, FileMeta)> {
        #[cfg(unix)]
        if !rel.is_empty()
            && !is_invalid_rel_path(rel)
            && let Some(root_fd) = root.raw_dir_fd()
        {
            use std::os::unix::io::FromRawFd;
            let bytes = rel.as_bytes();
            let (parent, leaf) = match bytes.iter().rposition(|&b| b == b'/') {
                Some(s) => (&bytes[..s], &bytes[s + 1..]),
                None => (&b""[..], bytes),
            };
            if !leaf.is_empty() && leaf != b"." && leaf != b".." && leaf.len() < 511 {
                match self.dir_fd_for(root_fd, parent) {
                    Ok(dfd) => {
                        let mut lbuf: std::mem::MaybeUninit<[u8; 512]> =
                            std::mem::MaybeUninit::uninit();
                        let ptr = lbuf.as_mut_ptr() as *mut u8;
                        let fd = unsafe {
                            std::ptr::copy_nonoverlapping(leaf.as_ptr(), ptr, leaf.len());
                            *ptr.add(leaf.len()) = 0;
                            libc::openat(
                                dfd,
                                ptr as *const libc::c_char,
                                libc::O_RDONLY
                                    | libc::O_NONBLOCK
                                    | libc::O_CLOEXEC
                                    | libc::O_NOFOLLOW
                                    | OPEN_LARGEFILE_FLAG,
                            )
                        };
                        if fd >= 0 {
                            let file = unsafe { File::from_raw_fd(fd) };
                            return read_unix_file_fast(&file, walk_meta, max_bytes, out);
                        }
                        let err = io::Error::last_os_error();
                        if !matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
                            return Err(err);
                        }
                        self.clear_cached_fd();
                    }
                    Err(err)
                        if !matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) =>
                    {
                        return Err(err);
                    }
                    Err(_) => {
                        self.clear_cached_fd();
                    }
                }
            }
        }
        root.read_rel_with_walk_meta(rel, walk_meta, max_bytes, out)
    }
}

#[cfg(unix)]
#[inline]
pub fn clear_errno() {
    #[cfg(any(target_os = "illumos", target_os = "solaris"))]
    use libc::___errno as errno_loc;
    #[cfg(any(target_os = "netbsd", target_os = "android"))]
    use libc::__errno as errno_loc;
    #[cfg(target_os = "linux")]
    use libc::__errno_location as errno_loc;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    use libc::__error as errno_loc;
    unsafe { *errno_loc() = 0 };
}

pub fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[inline]
pub(crate) fn modified_within(path: &Path, window: std::time::Duration) -> Option<bool> {
    let m = stat_nofollow(path).ok()?;
    let now = unix_now_secs();
    Some(now.saturating_sub(m.mtime_sec.max(0) as u64) < window.as_secs())
}

pub fn unix_now_ns() -> (i64, u32) {
    match std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

/// Lowers `glibc` `M_MMAP_THRESHOLD` during multi-threaded index builds so medium/large `Vec`s
/// allocated on worker threads are backed by `mmap` and returned directly to the OS kernel on `drop()`
/// instead of lingering in per-thread `ptmalloc` heaps.
#[inline]
pub fn enable_eager_munmap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| unsafe {
            libc::mallopt(libc::M_MMAP_THRESHOLD, 64 * 1024);
        });
    }
}

#[inline]
pub fn release_unused_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        let _ = libc::malloc_trim(0);
    }
}

pub(crate) fn cache_root_or(override_dir: Option<&Path>) -> io::Result<PathBuf> {
    let dir = if let Some(custom) = override_dir {
        validate_custom_cache_dir(custom.to_path_buf())
    } else {
        cache_root_dir()
    };
    dir.ok_or_else(|| {
        io::Error::new(ErrorKind::PermissionDenied, "unsafe or unavailable cache root")
    })
}

pub fn ensure_cache_root() -> io::Result<PathBuf> {
    ensure_cache_root_or(None)
}

pub fn ensure_cache_root_or(override_dir: Option<&Path>) -> io::Result<PathBuf> {
    let p = cache_root_or(override_dir)?;
    create_private_dir_all(&p)?;
    Ok(p)
}

pub fn create_private_temp_file(dir: &Path, stem: &str) -> io::Result<(File, PathBuf)> {
    create_private_dir_all(dir)?;
    open_private_temp(&dir.join(stem), "zmap")
}

pub fn open_private_cache_readonly(path: &Path) -> io::Result<(File, FileMeta)> {
    let (f, m) = open_private_ro_meta(path).ok_or_else(|| {
        io::Error::new(ErrorKind::NotFound, "private cache file missing or untrusted")
    })?;
    #[cfg(unix)]
    {
        Ok((f, file_meta_from_std_meta(&m)))
    }
    #[cfg(windows)]
    {
        let hm =
            win_ffi::handle_file_meta(&f).unwrap_or_else(|_| file_meta_from_std_meta_non_unix(&m));
        Ok((f, hm))
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        Ok((f, file_meta_from_std_meta_non_unix(&m)))
    }
}

pub fn read_source_bounded(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    read_source_bounded_into(path, max_bytes, &mut buf)?;
    Ok(buf)
}

/// Portable exclusive file lock supporting Linux, macOS, FreeBSD, NetBSD, OpenBSD, DragonFlyBSD,
/// Illumos, Solaris (`fcntl` `F_SETLKW`), Android, and Windows, with automatic `EINTR` retry!
fn flock_or_fcntl(file: &File, blocking: bool) -> io::Result<()> {
    #[cfg(all(unix, not(target_os = "solaris")))]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let op = if blocking { libc::LOCK_EX } else { libc::LOCK_EX | libc::LOCK_NB };
        loop {
            if unsafe { libc::flock(fd, op) } == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL)) {
                return fcntl_lock_unix(fd, blocking);
            }
            return Err(err);
        }
    }
    #[cfg(target_os = "solaris")]
    {
        use std::os::unix::io::AsRawFd;
        fcntl_lock_unix(file.as_raw_fd(), blocking)
    }
    #[cfg(not(unix))]
    {
        if blocking { file.lock() } else { file.try_lock().map_err(io::Error::from) }
    }
}

pub fn lock_exclusive_blocking(file: &File) -> io::Result<()> {
    flock_or_fcntl(file, true)
}

pub fn try_lock_exclusive(file: &File) -> io::Result<()> {
    flock_or_fcntl(file, false)
}

#[cfg(unix)]
fn fcntl_lock_unix(fd: libc::c_int, blocking: bool) -> io::Result<()> {
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = libc::F_WRLCK as _;
    fl.l_whence = libc::SEEK_SET as _;
    fl.l_start = 0;
    fl.l_len = 0;
    let cmd = if blocking { libc::F_SETLKW } else { libc::F_SETLK };
    loop {
        if unsafe { libc::fcntl(fd, cmd, &fl) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if blocking && err.kind() == ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(windows)]
pub(crate) fn windows_handle_matches_path(file: &File, path: &Path) -> bool {
    match (win_ffi::handle_file_meta(file), win_ffi::query_dir_identity(path)) {
        (Ok(hm), Some((pdev, pino))) => hm.ino != 0 && hm.dev == pdev && hm.ino == pino,
        (Ok(hm), None) => hm.ino == 0 && stat_nofollow(path).is_ok_and(|m| m.is_reg),
        _ => false,
    }
}

pub fn acquire_exclusive_lock(lock_path: &Path) -> io::Result<File> {
    if let Some(parent) = lock_path.parent() {
        create_private_dir_all(parent)?;
    }
    // Re-verify post-`lock()` inode/file identity so a concurrent `--cache clear` unlink between
    // `open` and `lock()` can NEVER leave a waiter holding an orphaned unlinked lockfile!
    for _ in 0..4 {
        let f = open_private_rw(lock_path, false)?;
        lock_exclusive_blocking(&f)?;
        #[cfg(windows)]
        if windows_handle_matches_path(&f, lock_path) {
            return Ok(f);
        }
        #[cfg(not(windows))]
        if let (Ok(fd_m), Ok(path_m)) = (f.metadata(), stat_nofollow(lock_path))
            && same_file_identity(&fd_m, &path_m)
        {
            return Ok(f);
        }
    }
    let f = open_private_rw(lock_path, false)?;
    lock_exclusive_blocking(&f)?;
    Ok(f)
}

pub fn is_executable_file(p: &Path) -> bool {
    let Ok(meta) = fs::metadata(p) else { return false };
    #[cfg(unix)]
    {
        meta.is_file() && (meta.mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    meta.is_file()
}

pub fn open_private_rw(path: &Path, truncate: bool) -> io::Result<File> {
    #[cfg(windows)]
    {
        if is_windows_reserved_device_path(path) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "reserved Windows device name",
            ));
        }
        match fs::symlink_metadata(path) {
            Ok(pm) if pm.file_type().is_symlink() || pm.is_dir() => {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "non-regular or symlink cache file",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | OPEN_LARGEFILE_FLAG);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Pre-checked `!is_symlink()` above so OneDrive / NTFS Dedup filter reparse points in
        // `%LOCALAPPDATA%` hydrate cleanly instead of opening raw unhydrated reparse stubs!
        opts.share_mode(7);
    }
    let f = opts.open(path)?;
    #[cfg(unix)]
    {
        let std_m = f.metadata()?;
        if !std_m.file_type().is_file() {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "non-regular cache file"));
        }
        if std_m.uid() != euid() {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "untrusted cache file"));
        }
        if (std_m.permissions().mode() & 0o777) != 0o600 {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(windows)]
    {
        let m = f.metadata()?;
        if !m.is_file() || m.file_type().is_symlink() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "non-regular or symlink cache file",
            ));
        }
    }
    #[cfg(all(not(unix), not(windows)))]
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "non-regular cache file"));
    }
    if truncate {
        f.set_len(0)?;
    }
    Ok(f)
}

pub fn open_private_ro_meta(path: &Path) -> Option<(File, fs::Metadata)> {
    let f = open_nosym_ro(path).ok()?;
    let m = f.metadata().ok().filter(|m| m.is_file())?;
    #[cfg(unix)]
    {
        if m.uid() != euid() {
            return None;
        }
        if (m.permissions().mode() & 0o077) != 0 {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    Some((f, m))
}

pub fn open_private_temp(target: &Path, tag: &str) -> io::Result<(File, PathBuf)> {
    #[cfg(windows)]
    if is_windows_reserved_device_path(target) {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "reserved Windows device name"));
    }
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = target.with_extension(format!("{tag}.tmp.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | OPEN_LARGEFILE_FLAG);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(7);
        }
        match opts.open(&tmp) {
            Ok(f) => {
                #[cfg(windows)]
                if let Ok(m) = f.metadata()
                    && (!m.is_file() || m.file_type().is_symlink())
                {
                    drop(f);
                    let _ = fs::remove_file(&tmp);
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        "non-regular or symlink temp file",
                    ));
                }
                return Ok((f, tmp));
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(ErrorKind::AlreadyExists, "exhausted temp slots"))
}

pub fn retire_remove_file(path: &Path) {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let retired = path.with_extension(format!("retire.{}.{seq}", std::process::id()));
    match fs::rename(path, &retired) {
        Ok(()) => {
            let _ = fs::remove_file(&retired);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => {
            let _ = fs::remove_file(path);
        }
    }
}

pub fn atomic_replace_file(staged: &Path, target: &Path) -> io::Result<()> {
    match fs::rename(staged, target) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(e)
            if (e.kind() == ErrorKind::PermissionDenied
                || matches!(e.raw_os_error(), Some(5 | 32 | 1224)))
                && target.exists() =>
        {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let retired = target.with_extension(format!("retire.{}.{seq}", std::process::id()));
            let _ = fs::remove_file(&retired);
            fs::rename(target, &retired)?;
            match fs::rename(staged, target) {
                Ok(()) => {
                    let _ = fs::remove_file(&retired);
                    Ok(())
                }
                Err(re) => {
                    let _ = fs::rename(&retired, target);
                    Err(re)
                }
            }
        }
        Err(e) => Err(e),
    }
}

pub fn atomic_write_private(
    target: &Path,
    tag: &str,
    payload: &[u8],
    fsync: bool,
) -> io::Result<()> {
    if let Some(parent) = target.parent() {
        create_private_dir_all(parent)?;
    }
    let (mut f, tmp) = open_private_temp(target, tag)?;
    let res = f.write_all(payload).and_then(|()| if fsync { f.sync_data() } else { Ok(()) });
    drop(f);
    let res = res.and_then(|()| atomic_replace_file(&tmp, target));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[inline]
pub fn write_all_at_file(file: &File, buf: &[u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::FileExt::write_all_at(file, buf, offset);
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let (mut rem, mut cur_off) = (buf, offset);
        while !rem.is_empty() {
            match file.seek_write(rem, cur_off) {
                Ok(0) => return Err(io::Error::new(ErrorKind::WriteZero, "short write")),
                Ok(n) => (rem, cur_off) = (&rem[n..], cur_off.saturating_add(n as u64)),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, buf, offset);
        Err(io::Error::new(ErrorKind::Unsupported, "unsupported platform"))
    }
}

pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let existed = dir.exists();
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        // Open directory with `O_DIRECTORY | O_NOFOLLOW` and inspect/chmod the FD (`fchmod`)
        // directly so a concurrent symlink swap can NEVER chmod an external target!
        let mut opts = OpenOptions::new();
        opts.read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let dir_f = opts.open(dir)?;
        let m = dir_f.metadata()?;
        if !m.file_type().is_dir() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "cache directory cannot be a symlink or non-directory",
            ));
        }
        if m.uid() != euid() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "cache directory is owned by a different user",
            ));
        }
        let is_zmap_owned_name = dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n == "zmap" || n.starts_with("zmap-") || n == "cache" || n == "scratch"
        }) || dir.components().any(|c| c.as_os_str() == "zmap");
        if (m.permissions().mode() & 0o077) != 0
            && (!existed || is_zmap_owned_name)
            && !is_umbrella_dir(dir)
        {
            dir_f.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
        let m = fs::symlink_metadata(dir)?;
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "cache directory cannot be a symlink or non-directory",
            ));
        }
        Ok(())
    }
}

pub fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key).filter(|s| !s.is_empty()).map(PathBuf::from)
}

pub fn user_home_dir() -> Option<PathBuf> {
    env_path("HOME").or_else(|| env_path("USERPROFILE")).filter(|p| p.is_absolute())
}

fn canonical_home_dir() -> Option<PathBuf> {
    struct HomeCache {
        home: Option<OsString>,
        userprofile: Option<OsString>,
        canon: Option<PathBuf>,
    }
    static STARTUP_HOME: OnceLock<HomeCache> = OnceLock::new();
    let cur_h = env::var_os("HOME");
    let cur_u = env::var_os("USERPROFILE");
    let c = STARTUP_HOME.get_or_init(|| HomeCache {
        home: env::var_os("HOME"),
        userprofile: env::var_os("USERPROFILE"),
        canon: user_home_dir().map(|p| fs::canonicalize(&p).unwrap_or(p)),
    });
    if cur_h == c.home && cur_u == c.userprofile {
        return c.canon.clone();
    }
    user_home_dir().map(|p| fs::canonicalize(&p).unwrap_or(p))
}

pub fn is_ramdisk_prefix(p: &Path) -> bool {
    [
        "/tmp",
        "/private/tmp",
        "/var/tmp",
        "/private/var/tmp",
        "/System/Volumes/Data/private/tmp",
        "/System/Volumes/Data/private/var/tmp",
        "/dev/shm",
        "/run/shm",
    ]
    .iter()
    .any(|x| p.starts_with(x))
}

pub(crate) fn is_safe_cache_path(p: &Path) -> bool {
    if !p.is_absolute() || is_ramdisk_prefix(p) {
        return false;
    }
    #[cfg(windows)]
    if is_windows_reserved_device_path(p) {
        return false;
    }
    let mut anc = p;
    while !anc.exists() {
        let Some(parent) = anc.parent() else { return false };
        anc = parent;
    }
    let Ok(canon_anc) = fs::canonicalize(anc) else {
        return false;
    };
    if is_ramdisk_prefix(&canon_anc) {
        return false;
    }
    let Ok(rel) = p.strip_prefix(anc) else {
        return false;
    };
    let mut resolved = canon_anc;
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => resolved.push(seg),
            std::path::Component::CurDir => {}
            _ => return false,
        }
    }
    !(is_ramdisk_prefix(&resolved) || is_umbrella_dir(&resolved))
}

/// Resolves the out-of-repo cache directory (`~/.cache/zmap/v1` on Unix, `%LOCALAPPDATA%\zmap\v1`
/// on Windows, or `ZMAP_CACHE_DIR`), strictly refusing `/tmp`, umbrella roots, or foreign symlinks.
fn validate_custom_cache_dir(custom: PathBuf) -> Option<PathBuf> {
    if is_elevated_setid() || !is_safe_cache_path(&custom) {
        return None;
    }
    #[cfg(unix)]
    if let Ok(dm) = fs::symlink_metadata(&custom)
        && (dm.file_type().is_symlink() || !dm.file_type().is_dir() || dm.uid() != euid())
    {
        return None;
    }
    #[cfg(not(unix))]
    if let Ok(dm) = fs::symlink_metadata(&custom)
        && (dm.file_type().is_symlink() || !dm.file_type().is_dir())
    {
        return None;
    }
    Some(custom)
}

fn resolve_default_cache_dir() -> Option<PathBuf> {
    if let Some(xdg) = env_path("XDG_CACHE_HOME") {
        let leaf = xdg.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let parent_leaf =
            xdg.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()).unwrap_or("");
        let cand = if leaf.eq_ignore_ascii_case("v1") && parent_leaf.eq_ignore_ascii_case("zmap") {
            xdg
        } else if leaf.eq_ignore_ascii_case("zmap") {
            xdg.join("v1")
        } else {
            xdg.join("zmap").join("v1")
        };
        if is_safe_cache_path(&cand) {
            return Some(cand);
        }
    }
    #[cfg(windows)]
    if let Some(la) = env_path("LOCALAPPDATA") {
        let cand = la.join("zmap").join("v1");
        if is_safe_cache_path(&cand) {
            return Some(cand);
        }
    }
    let cand = user_home_dir()?.join(".cache").join("zmap").join("v1");
    is_safe_cache_path(&cand).then_some(cand)
}

pub fn cache_root_dir() -> Option<PathBuf> {
    if is_elevated_setid() {
        return None;
    }
    if let Some(custom) = env_path("ZMAP_CACHE_DIR") {
        return validate_custom_cache_dir(custom);
    }
    struct DefaultCacheSnap {
        xdg: Option<OsString>,
        localappdata: Option<OsString>,
        home: Option<OsString>,
        userprofile: Option<OsString>,
        resolved: Option<PathBuf>,
    }
    static DEFAULT_CACHE: OnceLock<DefaultCacheSnap> = OnceLock::new();
    let cur_xdg = env::var_os("XDG_CACHE_HOME");
    let cur_la = env::var_os("LOCALAPPDATA");
    let cur_h = env::var_os("HOME");
    let cur_u = env::var_os("USERPROFILE");
    let snap = DEFAULT_CACHE.get_or_init(|| DefaultCacheSnap {
        xdg: env::var_os("XDG_CACHE_HOME"),
        localappdata: env::var_os("LOCALAPPDATA"),
        home: env::var_os("HOME"),
        userprofile: env::var_os("USERPROFILE"),
        resolved: resolve_default_cache_dir(),
    });
    if cur_xdg == snap.xdg
        && cur_la == snap.localappdata
        && cur_h == snap.home
        && cur_u == snap.userprofile
    {
        return snap.resolved.clone();
    }
    resolve_default_cache_dir()
}

/// Checks whether `canon` is an umbrella filesystem root that must never be crawled unboundedly.
pub fn is_umbrella_dir(canon: &Path) -> bool {
    if env::var_os("ZMAP_ALLOW_UMBRELLA").is_some_and(|v| v == "1") {
        return false;
    }
    if canon.parent().is_none() {
        return true;
    }
    let s = canon.to_string_lossy();
    let no_verbatim = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let raw_trimmed = no_verbatim.trim_end_matches(['/', '\\']);
    let trimmed = raw_trimmed.strip_prefix("/System/Volumes/Data").unwrap_or(raw_trimmed);
    if matches!(
        trimmed,
        "" | "/home"
            | "/usr/home"
            | "/Users"
            | "/System"
            | "/Volumes"
            | "/mnt"
            | "/media"
            | "/run"
            | "/var"
            | "/usr"
            | "/etc"
            | "/proc"
            | "/sys"
            | "/dev"
            | "/tmp"
            | "/private"
            | "/private/tmp"
            | "/private/var"
            | "/root"
            | "/sdcard"
            | "/storage"
            | "/storage/emulated"
            | "/storage/emulated/0"
            | "/storage/self"
            | "/storage/self/primary"
            | "/data"
    ) {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("/storage/emulated/")
        && !rest.is_empty()
        && !rest.contains('/')
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    let tb = trimmed.as_bytes();
    if tb.first().is_some_and(u8::is_ascii_alphabetic) && tb.get(1) == Some(&b':') {
        if tb.len() == 2 {
            return true;
        }
        if matches!(tb.get(2), Some(b'/' | b'\\')) {
            let rest = &trimmed[3..];
            let mut parts = rest.split(['/', '\\']);
            let first = parts.next().unwrap_or("");
            let second = parts.next();
            let third = parts.next();
            let fourth = parts.next();
            if second.is_none()
                && ["Users", "Windows", "Program Files", "Program Files (x86)", "ProgramData"]
                    .iter()
                    .any(|d| first.eq_ignore_ascii_case(d))
            {
                return true;
            }
            if first.eq_ignore_ascii_case("Users")
                && let Some(user) = second
                && !user.is_empty()
                && (third.is_none()
                    || (fourth.is_none()
                        && third.is_some_and(|sub| {
                            ["Desktop", "AppData", ".cache", "Library"]
                                .iter()
                                .any(|k| sub.eq_ignore_ascii_case(k))
                        })))
            {
                return true;
            }
        }
    }
    for prefix in ["/home/", "/Users/", "/usr/home/"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let mut parts = rest.split('/');
            let first = parts.next().unwrap_or("");
            let second = parts.next();
            let third = parts.next();
            if !first.is_empty()
                && (second.is_none()
                    || (third.is_none()
                        && matches!(second, Some("Desktop" | ".cache" | "Library" | "AppData"))))
            {
                return true;
            }
        }
    }
    if let Some(rest) = trimmed.strip_prefix("/run/media/")
        && rest.split('/').count() <= 2
    {
        return true;
    }
    if let Some(hc) = canonical_home_dir() {
        if canon == hc {
            return true;
        }
        for sub in [".cache", ".local/share", "Library", "AppData", "Desktop"] {
            if canon == hc.join(sub) {
                return true;
            }
        }
    }
    if let Some(extra) = env::var_os("ZMAP_EXTRA_UMBRELLA_DIRS") {
        for p in env::split_paths(&extra) {
            if !p.as_os_str().is_empty()
                && (canon == p || fs::canonicalize(&p).is_ok_and(|c| c == canon))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn parse_cgroup_v2_cpu_max(path: &Path) -> Option<usize> {
    let s = fs::read_to_string(path).ok()?;
    let mut parts = s.split_whitespace();
    let (q_s, p_s) = (parts.next()?, parts.next()?);
    if q_s == "max" {
        return None;
    }
    let (q, p) = (q_s.parse::<u64>().ok()?, p_s.parse::<u64>().ok()?);
    (q > 0 && p > 0).then(|| (q.div_ceil(p) as usize).max(1))
}

#[cfg(target_os = "linux")]
fn parse_cgroup_v1_cfs(dir: &Path) -> Option<usize> {
    let qs = fs::read_to_string(dir.join("cpu.cfs_quota_us")).ok()?;
    let ps = fs::read_to_string(dir.join("cpu.cfs_period_us")).ok()?;
    let (q, p) = (qs.trim().parse::<i64>().ok()?, ps.trim().parse::<i64>().ok()?);
    (q > 0 && p > 0).then(|| ((q as u64).div_ceil(p as u64) as usize).max(1))
}

#[cfg(target_os = "linux")]
fn cgroup_cpu_quota_cores() -> Option<usize> {
    static CGROUP_CORES: OnceLock<Option<usize>> = OnceLock::new();
    *CGROUP_CORES.get_or_init(|| {
        let mut best: Option<usize> = None;
        let mut fold_min = |cand: Option<usize>| {
            if let Some(c) = cand {
                best = Some(best.map_or(c, |b| b.min(c)));
            }
        };

        if let Ok(cg_self) = fs::read_to_string("/proc/self/cgroup") {
            for line in cg_self.lines() {
                let mut cols = line.splitn(3, ':');
                let (Some(hid), Some(subsys), Some(rel)) = (cols.next(), cols.next(), cols.next())
                else {
                    continue;
                };
                let rel_clean = rel.trim().trim_start_matches('/');
                if rel_clean.contains("..") {
                    continue;
                }
                if hid == "0" && subsys.is_empty() {
                    let mut cur = Path::new("/sys/fs/cgroup").join(rel_clean);
                    loop {
                        fold_min(parse_cgroup_v2_cpu_max(&cur.join("cpu.max")));
                        if cur == Path::new("/sys/fs/cgroup") {
                            break;
                        }
                        let Some(parent) = cur.parent() else { break };
                        if !parent.starts_with("/sys/fs/cgroup") {
                            break;
                        }
                        cur = parent.to_path_buf();
                    }
                } else if subsys.split(',').any(|s| s == "cpu") {
                    let root_v1 = Path::new("/sys/fs/cgroup/cpu");
                    let mut cur = root_v1.join(rel_clean);
                    loop {
                        fold_min(parse_cgroup_v1_cfs(&cur));
                        if cur == root_v1 {
                            break;
                        }
                        let Some(parent) = cur.parent() else { break };
                        if !parent.starts_with(root_v1) {
                            break;
                        }
                        cur = parent.to_path_buf();
                    }
                }
            }
        }
        fold_min(parse_cgroup_v2_cpu_max(Path::new("/sys/fs/cgroup/cpu.max")));
        fold_min(parse_cgroup_v1_cfs(Path::new("/sys/fs/cgroup/cpu")));
        best
    })
}

pub fn worker_threads() -> usize {
    for k in ["ZMAP_THREADS", "RAYON_NUM_THREADS"] {
        if let Some(n) = env::var(k).ok().and_then(|v| v.parse::<usize>().ok()).filter(|&n| n > 0) {
            return n.min(64);
        }
    }
    let avail = std::thread::available_parallelism().map_or(4, |n| n.get());
    #[cfg(target_os = "linux")]
    let avail = match cgroup_cpu_quota_cores() {
        Some(cg) => avail.min(cg),
        None => avail,
    };
    (avail / 2).max(avail.min(4)).clamp(1, 8)
}

#[inline]
fn is_bidi_or_c1(ch: char) -> bool {
    matches!(
        ch,
        '\u{007F}'
            | '\u{0080}'..='\u{009F}'
            | '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

#[inline]
fn needs_json_escape_byte(b: u8) -> bool {
    b < 0x20 || matches!(b, b'"' | b'\\' | 0x7F | 0xC2 | 0xD8 | 0xE2)
}

pub fn json_escape_into(s: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let Some(mut start) = s.bytes().position(needs_json_escape_byte) else {
        out.push_str(s);
        return;
    };
    while start > 0 && !s.is_char_boundary(start) {
        start -= 1;
    }
    out.push_str(&s[..start]);
    let mut clean = start;
    for (off, ch) in s[start..].char_indices() {
        let idx = start + off;
        let esc = match ch {
            '"' => "\\\"",
            '\\' => "\\\\",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            c if (c as u32) < 0x20 || is_bidi_or_c1(c) => {
                if clean < idx {
                    out.push_str(&s[clean..idx]);
                }
                let v = c as u32;
                let u = [
                    b'\\',
                    b'u',
                    HEX[((v >> 12) & 0xF) as usize],
                    HEX[((v >> 8) & 0xF) as usize],
                    HEX[((v >> 4) & 0xF) as usize],
                    HEX[(v & 0xF) as usize],
                ];
                out.push_str(std::str::from_utf8(&u).unwrap());
                clean = idx + ch.len_utf8();
                continue;
            }
            _ => continue,
        };
        if clean < idx {
            out.push_str(&s[clean..idx]);
        }
        out.push_str(esc);
        clean = idx + ch.len_utf8();
    }
    if clean < s.len() {
        out.push_str(&s[clean..]);
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    json_escape_into(s, &mut out);
    out
}

/// Sanitizes C0/C1 terminal escape injection bytes, embedded newlines/CRs (preventing output-line
/// forgery from crafted filenames), and Unicode BiDi Trojan-Source overrides (`U+061C`, `U+200E/F`,
/// `U+202A..202E`, `U+2066..2069`) when writing untrusted text or paths to a TTY.
pub fn sanitize_tty_str(s: &str, is_tty: bool) -> std::borrow::Cow<'_, str> {
    if !is_tty
        || !s.bytes().any(|b| (b < 0x20 && b != b'\t') || matches!(b, 0x7f | 0xC2 | 0xD8 | 0xE2))
    {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut clean = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '\t' || (!ch.is_control() && !is_bidi_or_c1(ch)) {
            clean.push(ch);
        } else if ch == '\n' || ch == '\r' {
            clean.push(' ');
        } else {
            clean.push('?');
        }
    }
    std::borrow::Cow::Owned(clean)
}

/// Peak RSS in KiB (`ru_maxrss` on Linux/BSD/macOS, `K32GetProcessMemoryInfo` on Windows).
pub fn current_peak_rss_kib() -> u64 {
    #[cfg(unix)]
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut ru) == 0 {
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                return (ru.ru_maxrss as u64) / 1024;
            }
            #[cfg(not(any(target_os = "macos", target_os = "ios")))]
            {
                return ru.ru_maxrss.max(0) as u64;
            }
        }
        0
    }
    #[cfg(windows)]
    {
        win_ffi::peak_rss_kib()
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        0
    }
}

/// Dedicated test/scratch directory helper that NEVER calls OS ramdisk temp helpers and NEVER
/// writes to `/tmp`. Always creates a uniquely tagged child directory inside `$TMPDIR` (when safe)
/// or `~/.cache/scratch` and removes ONLY that isolated child directory on `Drop`.
pub struct TestScratchDir {
    path: PathBuf,
}

impl TestScratchDir {
    pub fn new(tag: &str) -> Self {
        static SEQ: AtomicU32 = AtomicU32::new(1);
        let base = env_path("TMPDIR")
            .filter(|p| is_safe_cache_path(p))
            .or_else(|| {
                env_path("XDG_CACHE_HOME")
                    .map(|p| p.join("scratch"))
                    .filter(|p| is_safe_cache_path(p))
            })
            .or_else(|| {
                user_home_dir().map(|h| h.join(".cache/scratch")).filter(|p| is_safe_cache_path(p))
            })
            .or_else(|| env_path("RUNNER_TEMP").filter(|p| is_safe_cache_path(p)))
            .expect("no non-tmpfs scratch base available (set TMPDIR or HOME)");
        create_private_dir_all(&base).expect("create scratch base");
        let clean_tag: String = tag
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .take(32)
            .collect();
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let child = base.join(format!("zmap-test-{clean_tag}-{}-{id}", std::process::id()));
        assert!(
            child.parent() == Some(base.as_path()) && !is_ramdisk_prefix(&child),
            "refusing unsafe scratch path {}",
            child.display()
        );
        let _ = fs::remove_dir_all(&child);
        create_private_dir_all(&child).expect("create isolated test scratch child");
        Self { path: child }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestScratchDir {
    fn drop(&mut self) {
        if self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("zmap-test-"))
            && !is_ramdisk_prefix(&self.path)
            && self.path.components().count() >= 4
        {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
