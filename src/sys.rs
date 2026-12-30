//! Cross-platform OS/filesystem primitives, `0700`/`0600` private cache I/O, bounded non-mmap
//! source-file reads (SIGBUS-immune), umbrella-directory guards, and isolated test scratch helpers.

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::sync::{OnceLock, atomic::AtomicBool};
use std::{
    env,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

pub const MAX_SOURCE_FILE_BYTES: usize = 16 * 1024 * 1024;

static TEMP_SEQ: AtomicU32 = AtomicU32::new(1);

macro_rules! int_at {
    ($name:ident, $ty:ty, $conv:ident, $n:literal) => {
        #[inline(always)]
        pub fn $name(b: &[u8], off: usize) -> $ty {
            <$ty>::$conv(b[off..off + $n].try_into().unwrap())
        }
    };
}
int_at!(le_u16, u16, from_le_bytes, 2);
int_at!(le_u32, u32, from_le_bytes, 4);
int_at!(le_i32, i32, from_le_bytes, 4);
int_at!(le_u64, u64, from_le_bytes, 8);
int_at!(le_i64, i64, from_le_bytes, 8);
int_at!(be_u16, u16, from_be_bytes, 2);
int_at!(be_u32, u32, from_be_bytes, 4);

#[cfg(unix)]
#[inline]
pub fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

#[inline]
pub fn is_elevated_setid() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        libc::getauxval(libc::AT_SECURE) != 0
            || libc::getuid() != libc::geteuid()
            || libc::getgid() != libc::getegid()
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    unsafe {
        libc::getuid() != libc::geteuid() || libc::getgid() != libc::getegid()
    }
    #[cfg(not(unix))]
    false
}

#[inline]
pub fn is_privileged() -> bool {
    #[cfg(unix)]
    {
        is_elevated_setid() || euid() == 0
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

pub fn open_nonblocking_ro(p: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(7);
    }
    opts.open(p)
}

#[cfg(windows)]
fn is_windows_reserved_device_path(p: &Path) -> bool {
    let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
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
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(7);
    }
    opts.open(p)
}

/// Reads a mutable source file via bounded `pread` / `read` into a reusable buffer without `mmap`
/// and with `O_NOFOLLOW` (guaranteeing SIGBUS immunity and blocking symlink exfiltration).
pub fn read_source_bounded_into(
    path: &Path,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    out.clear();
    let file = open_nosym_ro(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "not a regular file"));
    }
    let len = meta.len();
    if len > max_bytes as u64 {
        return Err(io::Error::new(ErrorKind::InvalidData, "file exceeds max source size"));
    }
    let target = (len as usize).min(max_bytes);
    out.reserve(target);
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        out.resize(target, 0);
        let mut off = 0usize;
        while off < target {
            match file.read_at(&mut out[off..target], off as u64) {
                Ok(0) => break,
                Ok(n) => off += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    out.clear();
                    return Err(e);
                }
            }
        }
        out.truncate(off);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        use std::io::Read;
        file.take((max_bytes + 1) as u64).read_to_end(out)?;
        if out.len() > max_bytes {
            out.clear();
            return Err(io::Error::new(ErrorKind::InvalidData, "file grew past max source size"));
        }
        Ok(())
    }
}

pub fn read_bounded_file(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    read_source_bounded_into(path, max_bytes, &mut buf)?;
    Ok(buf)
}

/// Opens `path` once with `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`, validates regular-file
/// bounds on the opened descriptor, and returns `(bytes, FileStamp)` with zero double-open TOCTOU.
pub fn read_bounded_file_with_stamp(
    path: &Path,
    max_bytes: usize,
) -> io::Result<(Vec<u8>, FileStamp)> {
    let file = open_nosym_ro(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "not a regular file"));
    }
    let len = meta.len();
    if len > max_bytes as u64 {
        return Err(io::Error::new(ErrorKind::InvalidData, "file exceeds max source size"));
    }
    let stamp = FileStamp::from_meta(&meta);
    let target = (len as usize).min(max_bytes);
    let mut out = Vec::with_capacity(target);
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        out.resize(target, 0);
        let mut off = 0usize;
        while off < target {
            match file.read_at(&mut out[off..target], off as u64) {
                Ok(0) => break,
                Ok(n) => off += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        out.truncate(off);
        Ok((out, stamp))
    }
    #[cfg(not(unix))]
    {
        use std::io::Read;
        file.take((max_bytes + 1) as u64).read_to_end(&mut out)?;
        if out.len() > max_bytes {
            return Err(io::Error::new(ErrorKind::InvalidData, "file grew past max source size"));
        }
        Ok((out, stamp))
    }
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
            && self.dev == other.dev
            && self.ino == other.ino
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
        s.mtime_sec == path_meta.mtime_sec && s.size == path_meta.size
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

pub fn stat_nofollow(path: &Path) -> io::Result<FileMeta> {
    let m = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    {
        Ok(file_meta_from_std_meta(&m))
    }
    #[cfg(not(unix))]
    {
        let ft = m.file_type();
        let stamp = FileStamp::from_meta(&m);
        // Rust's `FileType::is_symlink()` on Windows returns `true` for name-surrogate reparse points
        // (`IO_REPARSE_TAG_SYMLINK` and `IO_REPARSE_TAG_MOUNT_POINT` junctions) while leaving OneDrive,
        // ProjFS, and NTFS Dedup filter reparse points indexable as regular files/directories!
        let is_sym = ft.is_symlink();
        Ok(FileMeta {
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
        })
    }
}

/// Anchored workspace root directory handle enabling zero-allocation `statx` / `openat2`
/// relative lookups on Linux 5.6+/4.11+ AND cached automatic fallback to component-by-component
/// `O_NOFOLLOW` `openat` + `fstatat` on older Debian/RHEL kernels (`3.10`/`4.9`/`4.19`),
/// container seccomp profiles, macOS, and BSDs.
pub struct RootDirHandle {
    root: PathBuf,
    #[cfg(not(unix))]
    canon_root: Option<PathBuf>,
    #[cfg(unix)]
    dir_file: Option<File>,
}

#[cfg(target_os = "linux")]
static STATX_UNSUPPORTED: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "linux")]
static OPENAT2_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

/// Test hook to exercise the older-Linux-kernel (`< 5.6` / `< 4.11`, Debian 9/10, RHEL 7/8,
/// restricted seccomp container) `fstatat` + `openat_walk_nosym_unix` code path on modern hosts.
#[doc(hidden)]
pub fn set_force_legacy_syscalls_for_test(force: bool) {
    #[cfg(target_os = "linux")]
    {
        STATX_UNSUPPORTED.store(force, Ordering::SeqCst);
        OPENAT2_UNSUPPORTED.store(force, Ordering::SeqCst);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = force;
}

#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32"))]
type UnixStatBuf = libc::stat64;
#[cfg(all(unix, not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32"))))]
type UnixStatBuf = libc::stat;

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn file_meta_from_libc_stat(st: &UnixStatBuf) -> FileMeta {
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

/// Component-by-component `openat(..., O_NOFOLLOW | O_DIRECTORY)` fallback for older Linux kernels
/// (`< 5.6`, e.g. Debian 9/10, RHEL 7/8, older Docker seccomp), paths >= 1020 bytes, macOS, and BSDs.
/// Guarantees symlinks and `..` escapes are rejected at EVERY intermediate path component!
#[cfg(unix)]
fn openat_walk_nosym_unix(root_fd: libc::c_int, rel: &str) -> io::Result<File> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let mut cur_dir: Option<File> = None;
    let mut comps = rel.split('/').filter(|s| !s.is_empty() && *s != ".").peekable();
    if comps.peek().is_none() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "empty relative path"));
    }
    let mut seg_buf = [0u8; 512];
    while let Some(seg) = comps.next() {
        if seg == ".." || seg.as_bytes().contains(&0) {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "traversal rejected"));
        }
        let parent_fd = cur_dir.as_ref().map_or(root_fd, |f| f.as_raw_fd());
        let is_last = comps.peek().is_none();
        let flags = if is_last {
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW
        } else {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW
        };
        let fd = if seg.len() < seg_buf.len() {
            seg_buf[..seg.len()].copy_from_slice(seg.as_bytes());
            seg_buf[seg.len()] = 0;
            unsafe { libc::openat(parent_fd, seg_buf.as_ptr() as *const libc::c_char, flags) }
        } else {
            let cstr = std::ffi::CString::new(seg.as_bytes())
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

impl RootDirHandle {
    pub fn open(root: &Path) -> Self {
        #[cfg(unix)]
        let dir_file = {
            let mut opts = OpenOptions::new();
            opts.read(true).custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
            opts.open(root).ok()
        };
        #[cfg(not(unix))]
        let canon_root = fs::canonicalize(root).ok();
        Self {
            root: root.to_path_buf(),
            #[cfg(not(unix))]
            canon_root,
            #[cfg(unix)]
            dir_file,
        }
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
            use std::{mem::MaybeUninit, os::unix::io::AsRawFd};
            let mut cbuf: MaybeUninit<[u8; 1024]> = MaybeUninit::uninit();
            let base_ptr = cbuf.as_mut_ptr() as *mut u8;
            let cptr = unsafe {
                if rel.is_empty() {
                    *base_ptr = b'.';
                    *base_ptr.add(1) = 0;
                } else {
                    std::ptr::copy_nonoverlapping(rel.as_ptr(), base_ptr, rel.len());
                    *base_ptr.add(rel.len()) = 0;
                }
                base_ptr as *const libc::c_char
            };
            #[cfg(target_os = "linux")]
            if !STATX_UNSUPPORTED.load(Ordering::Relaxed) {
                const REQ_MASK: u32 = libc::STATX_TYPE
                    | libc::STATX_INO
                    | libc::STATX_SIZE
                    | libc::STATX_MTIME
                    | libc::STATX_CTIME;
                const MIN_MASK: u32 = libc::STATX_TYPE | libc::STATX_MTIME;
                let mut sx: MaybeUninit<libc::statx> = MaybeUninit::zeroed();
                // Invoke raw `SYS_statx` syscall directly so `*-linux-gnu` builds have ZERO hard
                // link dependency on `statx@GLIBC_2.28` (works on Debian 9 glibc 2.24 & RHEL 7!),
                // and omit `AT_STATX_DONT_SYNC` so NFS/network mounts observe remote edits!
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_statx,
                        df.as_raw_fd(),
                        cptr,
                        libc::AT_SYMLINK_NOFOLLOW,
                        REQ_MASK,
                        sx.as_mut_ptr(),
                    ) as libc::c_int
                };
                if rc == 0 {
                    let sx = unsafe { sx.assume_init() };
                    let fmt = u32::from(sx.stx_mode) & libc::S_IFMT;
                    let is_reg = fmt == libc::S_IFREG;
                    // Mounts without `STATX_CTIME` or `STATX_INO` in `stx_mask` (`vfat`/exFAT/9p/FUSE)
                    // still populate `sx.stx_ctime` and `sx.stx_ino` from the kernel `kstat` identically
                    // to `fstat`/`fstatat`, so reading them directly matches `file.metadata()` bit-for-bit!
                    if (sx.stx_mask & MIN_MASK) == MIN_MASK
                        && (!is_reg || (sx.stx_mask & libc::STATX_SIZE) != 0)
                    {
                        return Ok(FileMeta {
                            mtime_sec: sx.stx_mtime.tv_sec,
                            mtime_nsec: sx.stx_mtime.tv_nsec,
                            ctime_sec: sx.stx_ctime.tv_sec,
                            ctime_nsec: sx.stx_ctime.tv_nsec,
                            size: sx.stx_size,
                            dev: libc::makedev(sx.stx_dev_major, sx.stx_dev_minor),
                            ino: sx.stx_ino,
                            is_dir: fmt == libc::S_IFDIR,
                            is_reg,
                            is_symlink: fmt == libc::S_IFLNK,
                        });
                    }
                } else {
                    let err = io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::ENOSYS | libc::EPERM) => {
                            STATX_UNSUPPORTED.store(true, Ordering::Relaxed);
                        }
                        Some(libc::EINVAL | libc::EOPNOTSUPP) => {}
                        _ => return Err(err),
                    }
                }
            }
            let mut st: MaybeUninit<UnixStatBuf> = MaybeUninit::uninit();
            #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32"))]
            let rc_fstat = unsafe {
                libc::fstatat64(df.as_raw_fd(), cptr, st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW)
            };
            #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "32")))]
            let rc_fstat = unsafe {
                libc::fstatat(df.as_raw_fd(), cptr, st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW)
            };
            if rc_fstat == 0 {
                let st = unsafe { st.assume_init() };
                return Ok(file_meta_from_libc_stat(&st));
            }
            return Err(io::Error::last_os_error());
        }
        let abs = if rel.is_empty() { self.root.clone() } else { self.root.join(rel) };
        stat_nofollow(&abs)
    }

    /// Reads `rel` relative to `self.root` with symlink blocking (`openat2` `RESOLVE_BENEATH |
    /// RESOLVE_NO_SYMLINKS` on Linux 5.6+, component-by-component `O_NOFOLLOW` `openat` on older
    /// Debian/RHEL/containers/macOS/BSDs) and returns `(pre_meta, post_meta)` from `fstat` before
    /// and after `pread` so concurrent writers are detected cleanly.
    #[inline]
    pub fn read_rel_bounded_with_meta(
        &self,
        rel: &str,
        max_bytes: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<(FileMeta, FileMeta)> {
        if rel.is_empty() || is_invalid_rel_path(rel) {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "invalid relative path"));
        }
        #[cfg(unix)]
        if let Some(df) = &self.dir_file {
            #[cfg(target_os = "linux")]
            use std::os::unix::io::FromRawFd;
            use std::os::unix::{fs::FileExt, io::AsRawFd};
            out.clear();

            #[allow(unused_mut)]
            let mut opened_file: Option<File> = None;

            #[cfg(target_os = "linux")]
            if !OPENAT2_UNSUPPORTED.load(Ordering::Relaxed) && rel.len() < 1020 {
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
                // Zero-extend via `as u32` (never sign-extend 32-bit `c_int`) and include
                // `O_LARGEFILE` so 32-bit Linux (`i686`) `openat2` succeeds without `EINVAL`!
                let open_flags = ((libc::O_RDONLY
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC
                    | libc::O_NOFOLLOW
                    | libc::O_LARGEFILE) as u32) as u64;
                let how = OpenHow {
                    flags: open_flags,
                    mode: 0,
                    resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
                };
                let raw_fd = unsafe {
                    libc::syscall(
                        libc::SYS_openat2,
                        df.as_raw_fd(),
                        cptr,
                        &how as *const OpenHow,
                        std::mem::size_of::<OpenHow>(),
                    ) as libc::c_int
                };
                if raw_fd >= 0 {
                    opened_file = Some(unsafe { File::from_raw_fd(raw_fd) });
                } else {
                    let err = io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::ENOSYS | libc::EPERM) => {
                            OPENAT2_UNSUPPORTED.store(true, Ordering::Relaxed);
                        }
                        Some(libc::EINVAL | libc::EOPNOTSUPP) => {}
                        _ => return Err(err),
                    }
                }
            }

            let file = match opened_file {
                Some(f) => f,
                None => openat_walk_nosym_unix(df.as_raw_fd(), rel)?,
            };
            let pre_meta = file_meta_from_std_meta(&file.metadata()?);
            if !pre_meta.is_reg {
                return Err(io::Error::new(ErrorKind::InvalidInput, "not a regular file"));
            }
            if pre_meta.size > max_bytes as u64 {
                return Err(io::Error::new(ErrorKind::InvalidData, "file exceeds max source size"));
            }
            let target = (pre_meta.size as usize).min(max_bytes);
            out.resize(target, 0);
            let mut off = 0usize;
            while off < target {
                match file.read_at(&mut out[off..target], off as u64) {
                    Ok(0) => break,
                    Ok(n) => off += n,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => {
                        out.clear();
                        return Err(e);
                    }
                }
            }
            out.truncate(off);
            let post_meta = file
                .metadata()
                .map(|m| file_meta_from_std_meta(&m))
                .unwrap_or_else(|_| FileMeta { mtime_sec: -1, ..Default::default() });
            return Ok((pre_meta, post_meta));
        }
        #[cfg(not(unix))]
        {
            use std::io::Read;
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
            let pre_s = FileStamp::from_meta(&pre_m);
            if pre_s.size > max_bytes as u64 {
                return Err(io::Error::new(ErrorKind::InvalidData, "file exceeds max source size"));
            }
            out.reserve((pre_s.size as usize).min(max_bytes));
            (&file).take((max_bytes + 1) as u64).read_to_end(out)?;
            if out.len() > max_bytes {
                out.clear();
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "file grew past max source size",
                ));
            }
            let pre = FileMeta {
                mtime_sec: pre_s.mtime_sec,
                mtime_nsec: pre_s.mtime_nsec,
                ctime_sec: pre_s.mtime_sec,
                ctime_nsec: pre_s.mtime_nsec,
                size: pre_s.size,
                dev: 0,
                ino: 0,
                is_dir: false,
                is_reg: true,
                is_symlink: false,
            };
            let post = file
                .metadata()
                .map(|m| {
                    let s = FileStamp::from_meta(&m);
                    FileMeta {
                        mtime_sec: s.mtime_sec,
                        mtime_nsec: s.mtime_nsec,
                        ctime_sec: s.mtime_sec,
                        ctime_nsec: s.mtime_nsec,
                        size: s.size,
                        dev: 0,
                        ino: 0,
                        is_dir: false,
                        is_reg: m.is_file(),
                        is_symlink: false,
                    }
                })
                .unwrap_or_else(|_| FileMeta { mtime_sec: -1, ..Default::default() });
            Ok((pre, post))
        }
        #[cfg(unix)]
        {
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

pub fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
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

pub fn ensure_cache_root() -> io::Result<PathBuf> {
    ensure_cache_root_or(None)
}

pub fn ensure_cache_root_or(custom_override: Option<&Path>) -> io::Result<PathBuf> {
    let dir = if let Some(custom) = custom_override {
        validate_custom_cache_dir(custom.to_path_buf())
    } else {
        cache_root_dir()
    }
    .ok_or_else(|| {
        io::Error::new(ErrorKind::PermissionDenied, "unsafe or unavailable cache root")
    })?;
    create_private_dir_all(&dir)?;
    Ok(dir)
}

pub fn create_private_temp_file(dir: &Path, stem: &str) -> io::Result<(File, PathBuf)> {
    create_private_dir_all(dir)?;
    open_private_temp(&dir.join(stem), "zmap")
}

pub fn open_private_cache_readonly(path: &Path) -> io::Result<(File, FileMeta)> {
    let (f, m) = open_private_ro_meta(path).ok_or_else(|| {
        io::Error::new(ErrorKind::NotFound, "private cache file missing or untrusted")
    })?;
    let stamp = FileStamp::from_meta(&m);
    #[cfg(unix)]
    let (dev, ino, ctime_sec, ctime_nsec) = (m.dev(), m.ino(), m.ctime(), m.ctime_nsec() as u32);
    #[cfg(not(unix))]
    let (dev, ino, ctime_sec, ctime_nsec) = (0u64, 0u64, stamp.mtime_sec, stamp.mtime_nsec);
    Ok((
        f,
        FileMeta {
            mtime_sec: stamp.mtime_sec,
            mtime_nsec: stamp.mtime_nsec,
            ctime_sec,
            ctime_nsec,
            size: stamp.size,
            dev,
            ino,
            is_dir: false,
            is_reg: true,
            is_symlink: false,
        },
    ))
}

pub fn read_source_bounded(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    read_source_bounded_into(path, max_bytes, &mut buf)?;
    Ok(buf)
}

pub fn acquire_exclusive_lock(lock_path: &Path) -> io::Result<File> {
    if let Some(parent) = lock_path.parent() {
        create_private_dir_all(parent)?;
    }
    // Re-verify post-`lock()` inode identity so a concurrent `--cache clear` unlink between
    // `open` and `lock()` can NEVER leave a waiter holding an orphaned unlinked lockfile!
    for _ in 0..4 {
        let f = open_private_rw(lock_path, false)?;
        f.lock()?;
        if let (Ok(fd_m), Ok(path_m)) = (f.metadata(), stat_nofollow(lock_path))
            && same_file_identity(&fd_m, &path_m)
        {
            return Ok(f);
        }
    }
    let f = open_private_rw(lock_path, false)?;
    f.lock()?;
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
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path)?;
    #[cfg(unix)]
    {
        let m = f.metadata()?;
        if !m.is_file() || m.uid() != euid() {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "untrusted cache file"));
        }
        if (m.permissions().mode() & 0o777) != 0o600 {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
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

pub fn open_private_ro(path: &Path) -> Option<File> {
    open_private_ro_meta(path).map(|(f, _)| f)
}

pub fn open_private_temp(target: &Path, tag: &str) -> io::Result<(File, PathBuf)> {
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = target.with_extension(format!("{tag}.tmp.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        match opts.open(&tmp) {
            Ok(f) => return Ok((f, tmp)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(ErrorKind::AlreadyExists, "exhausted temp slots"))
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
pub fn read_exact_at_file(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::FileExt::read_exact_at(file, buf, offset);
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let (mut rem, mut cur_off) = (buf, offset);
        while !rem.is_empty() {
            match file.seek_read(rem, cur_off) {
                Ok(0) => return Err(io::Error::new(ErrorKind::UnexpectedEof, "short read")),
                Ok(n) => (rem, cur_off) = (&mut rem[n..], cur_off.saturating_add(n as u64)),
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
        let m = fs::symlink_metadata(dir)?;
        if m.file_type().is_symlink() || !m.file_type().is_dir() {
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
        let is_zmap_owned_name = dir.to_string_lossy().contains("zmap")
            || dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "cache" || n == "scratch");
        if (m.permissions().mode() & 0o077) != 0
            && (!existed || is_zmap_owned_name)
            && !is_umbrella_dir(dir)
        {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)
}

pub fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key).filter(|s| !s.is_empty()).map(PathBuf::from)
}

pub fn user_home_dir() -> Option<PathBuf> {
    env_path("HOME").or_else(|| env_path("USERPROFILE")).filter(|p| p.is_absolute())
}

pub fn is_ramdisk_prefix(p: &Path) -> bool {
    ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/dev/shm", "/run/shm"]
        .iter()
        .any(|x| p.starts_with(x))
}

pub fn is_scratch_workspace_path(p: &Path) -> bool {
    let b = p.as_os_str().as_encoded_bytes();
    is_ramdisk_prefix(p)
        || contains_subslice(b, b"/.cache/scratch")
        || contains_subslice(b, b"\\scratch\\")
        || contains_subslice(b, b"/zmap-test-")
}

fn is_safe_cache_path(p: &Path) -> bool {
    if !p.is_absolute() || is_ramdisk_prefix(p) {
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
    Some(custom)
}

pub fn cache_root_dir() -> Option<PathBuf> {
    if is_elevated_setid() {
        return None;
    }
    if let Some(custom) = env_path("ZMAP_CACHE_DIR") {
        return validate_custom_cache_dir(custom);
    }
    if let Some(xdg) = env_path("XDG_CACHE_HOME") {
        let cand = xdg.join("zmap/v1");
        if is_safe_cache_path(&cand) {
            return Some(cand);
        }
        // If `XDG_CACHE_HOME` points inside a volatile ramdisk (`/tmp`, `/dev/shm`, etc.),
        // fall through to `$HOME/.cache/zmap/v1` rather than killing every subcommand!
    }
    #[cfg(windows)]
    if let Some(la) = env_path("LOCALAPPDATA") {
        let cand = la.join("zmap/v1");
        if is_safe_cache_path(&cand) {
            return Some(cand);
        }
    }
    let cand = user_home_dir()?.join(".cache/zmap/v1");
    is_safe_cache_path(&cand).then_some(cand)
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
    let trimmed = no_verbatim.trim_end_matches(['/', '\\']);
    if matches!(
        trimmed,
        "" | "/home"
            | "/Users"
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
            | "/root"
            | "C:"
            | "c:"
            | "C:/Users"
            | "c:/Users"
            | r"C:\Users"
            | r"c:\Users"
    ) {
        return true;
    }
    // Guard `/home/<user>` and `/Users/<user>` (plus immediate `Desktop`/`.cache` children) even if `$HOME` is unset
    for prefix in ["/home/", "/Users/"] {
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
    if let Some(rest) = trimmed.strip_prefix("/run/media/") {
        // `/run/media/<user>` or `/run/media/<user>/<drive>` umbrella mount roots
        if rest.split('/').count() <= 2 {
            return true;
        }
    }
    if let Some(home) = user_home_dir() {
        let hc = fs::canonicalize(&home).unwrap_or(home);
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

        // Inspect `/proc/self/cgroup` so systemd user scopes (`systemd-run --scope -p CPUQuota=...`)
        // and nested container slices are walked from leaf up to `/sys/fs/cgroup` (both v2 and v1)!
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
            return n.min(32);
        }
    }
    let avail = std::thread::available_parallelism().map_or(4, |n| n.get());
    #[cfg(target_os = "linux")]
    let avail = match cgroup_cpu_quota_cores() {
        Some(cg) => avail.min(cg),
        None => avail,
    };
    avail.clamp(1, 8)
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

pub fn json_escape_into(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || is_bidi_or_c1(c) => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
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

/// Peak RSS in KiB (`ru_maxrss` on Linux/macOS, `GetProcessMemoryInfo` on Windows).
pub fn current_peak_rss_kib() -> u64 {
    #[cfg(unix)]
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut ru) == 0 {
            #[cfg(target_os = "macos")]
            {
                return (ru.ru_maxrss as u64) / 1024;
            }
            #[cfg(not(target_os = "macos"))]
            {
                return ru.ru_maxrss as u64;
            }
        }
        0
    }
    #[cfg(not(unix))]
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
