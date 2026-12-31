//! Fast hashing (`mix64`, `fnv1a_64`, `fast_hash64`, `content_fp20`), 8-lane superscalar
//! NH-SipHash-2-4 (`keyed_fast_hash64`), SipHash-2-4 MACs, and `0600` `zmap.key` management.

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

pub type AuthKey = [u8; 32];

pub fn hex128(v: u128) -> String {
    format!("{v:032x}")
}
use std::{
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::sys::{
    atomic_replace_file, create_private_dir_all, le_u64, open_nosym_ro, open_private_rw,
    open_private_temp, try_lock_exclusive,
};

#[inline(always)]
pub const fn mix64(mut h: u64) -> u64 {
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

pub const FNV1A_64_INIT: u64 = 0xcbf2_9ce4_8422_2325;

#[inline(always)]
pub const fn fnv1a_64_step(mut h: u64, bytes: &[u8]) -> u64 {
    let mut i = 0usize;
    while i < bytes.len() {
        h = (h ^ (bytes[i] as u64)).wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h
}

#[inline(always)]
pub const fn fnv1a_64_finish(h: u64) -> u64 {
    if h == 0 { 1 } else { h }
}

#[inline]
pub const fn fnv1a_64(bytes: &[u8]) -> u64 {
    fnv1a_64_finish(fnv1a_64_step(FNV1A_64_INIT, bytes))
}

#[inline]
pub fn fnv1a_128(bytes: &[u8]) -> u128 {
    let mut h: u128 = 0x6c62272e07bb014262b821756295c58d;
    for &b in bytes {
        h = (h ^ (b as u128)).wrapping_mul(0x0000000001000000000000000000013b);
    }
    h
}

#[inline(always)]
fn fold_mul128(a: u64, b: u64) -> u64 {
    let p = (a as u128).wrapping_mul(b as u128);
    (p as u64) ^ ((p >> 64) as u64)
}

#[inline(always)]
fn tail_u64(rem: &[u8]) -> u64 {
    let mut tail = [0u8; 8];
    tail[..rem.len()].copy_from_slice(rem);
    u64::from_le_bytes(tail)
}

pub fn fast_hash64_seeded(seed: u64, bytes: &[u8]) -> u64 {
    const WY0: u64 = 0xa076_1d64_78bd_642f;
    const WY1: u64 = 0xe703_7ed1_a0b4_28db;
    const WY2: u64 = 0x8ebc_6af0_9c88_c6e3;
    const WY3: u64 = 0x5899_65cc_7537_4cc3;
    let seed = mix64(seed ^ WY0 ^ (bytes.len() as u64));
    if bytes.len() < 64 {
        let mut s = seed;
        let (chunks, rem) = bytes.as_chunks::<8>();
        for (i, ch) in chunks.iter().enumerate() {
            let c = [WY0, WY1, WY2, WY3][i & 3];
            s = fold_mul128(u64::from_le_bytes(*ch) ^ c, s ^ WY1.rotate_left((i as u32) * 7));
        }
        if !rem.is_empty() {
            s = fold_mul128(tail_u64(rem) ^ WY3, s ^ ((rem.len() as u64) << 56));
        }
        return mix64(s ^ (bytes.len() as u64));
    }
    let (mut s0, mut s1, mut s2, mut s3) =
        (seed, seed ^ WY1, seed.rotate_left(17) ^ WY2, seed.rotate_left(37) ^ WY3);
    let (blocks, rest) = bytes.as_chunks::<64>();
    for b in blocks {
        s0 = fold_mul128(le_u64(b, 0) ^ WY0, le_u64(b, 8) ^ s0);
        s1 = fold_mul128(le_u64(b, 16) ^ WY1, le_u64(b, 24) ^ s1);
        s2 = fold_mul128(le_u64(b, 32) ^ WY2, le_u64(b, 40) ^ s2);
        s3 = fold_mul128(le_u64(b, 48) ^ WY3, le_u64(b, 56) ^ s3);
    }
    let mut s = fold_mul128(s0 ^ WY0, s1 ^ WY1) ^ fold_mul128(s2 ^ WY2, s3 ^ WY3);
    let (chunks, rem) = rest.as_chunks::<8>();
    for (i, ch) in chunks.iter().enumerate() {
        let c = [WY0, WY1, WY2, WY3][i & 3];
        s = fold_mul128(u64::from_le_bytes(*ch) ^ c, s);
    }
    if !rem.is_empty() {
        s = fold_mul128(tail_u64(rem) ^ WY3, s ^ ((rem.len() as u64) << 56));
    }
    mix64(s ^ (bytes.len() as u64))
}

/// Computes a fast 31-bit non-zero content racy tag (`1..=0x7FFF_FFFF`) using 4-lane 128-bit
/// wyhash-style `fast_hash64_seeded` (~28 GB/s vs ~0.8 GB/s byte-at-a-time FNV-1a).
#[inline]
pub fn fast_racy_hash31(bytes: &[u8]) -> u32 {
    let h = fast_hash64_seeded(0x517c_c1b7_2722_0a95, bytes);
    let folded = ((h as u32) ^ ((h >> 32) as u32)) & 0x7FFF_FFFF;
    if folded == 0 { 1 } else { folded }
}

/// Computes a collision-resistant 20-byte content fingerprint (`[nh0_le8, nh1_le8, len_le4 | 0x8000_0000]`)
/// using a single memory pass driving two independent 256-bit NH-SipHash24 accumulators, tagged in byte 19
/// to stay domain-separated from 20-byte Git SHA-1 blob OIDs.
pub fn content_fp20(bytes: &[u8]) -> [u8; 20] {
    const FP_KEY_A: [u8; 32] = [
        0x24, 0x3f, 0x6a, 0x88, 0x85, 0xa3, 0x08, 0xd3, 0x13, 0x19, 0x8a, 0x2e, 0x03, 0x70, 0x73,
        0x44, 0xa4, 0x09, 0x38, 0x22, 0x29, 0x9f, 0x31, 0xd0, 0x08, 0x2e, 0xfa, 0x98, 0xec, 0x4e,
        0x6c, 0x89,
    ];
    const FP_KEY_B: [u8; 32] = [
        0x45, 0x28, 0x21, 0xe6, 0x38, 0xd0, 0x13, 0x77, 0xbe, 0x54, 0x66, 0xcf, 0x34, 0xe9, 0x0c,
        0x6c, 0xc0, 0xac, 0x29, 0xb7, 0xc9, 0x7c, 0x50, 0xdd, 0x3f, 0x84, 0xd5, 0xb5, 0xb5, 0x47,
        0x09, 0x17,
    ];
    const DOM_A: u64 = 0x4650_3230_4100_0001;
    const DOM_B: u64 = 0x4650_3230_4200_0002;
    const KA: [u64; 8] = nh_derive_keys(&FP_KEY_A, DOM_A);
    const KB: [u64; 8] = nh_derive_keys(&FP_KEY_B, DOM_B);

    let len64 = bytes.len() as u64;
    let (mut a0, mut a1, mut a2, mut a3) =
        (KA[0] ^ len64, KA[1].rotate_left(17), KA[2].rotate_left(33), KA[3].rotate_left(49));
    let (mut b0, mut b1, mut b2, mut b3) =
        (KB[0] ^ len64, KB[1].rotate_left(17), KB[2].rotate_left(33), KB[3].rotate_left(49));

    let (blocks, rest) = bytes.as_chunks::<64>();
    for b in blocks {
        let (w0, w1, w2, w3) = (le_u64(b, 0), le_u64(b, 8), le_u64(b, 16), le_u64(b, 24));
        let (w4, w5, w6, w7) = (le_u64(b, 32), le_u64(b, 40), le_u64(b, 48), le_u64(b, 56));
        a0 = nh_acc(a0, 29, w0, KA[0], w1, KA[4]);
        a1 = nh_acc(a1, 31, w2, KA[1], w3, KA[5]);
        a2 = nh_acc(a2, 37, w4, KA[2], w5, KA[6]);
        a3 = nh_acc(a3, 43, w6, KA[3], w7, KA[7]);
        b0 = nh_acc(b0, 29, w0, KB[0], w1, KB[4]);
        b1 = nh_acc(b1, 31, w2, KB[1], w3, KB[5]);
        b2 = nh_acc(b2, 37, w4, KB[2], w5, KB[6]);
        b3 = nh_acc(b3, 43, w6, KB[3], w7, KB[7]);
    }
    let (chunks, rem) = rest.as_chunks::<8>();
    for (i, ch) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(*ch);
        let idx = 4 + (i & 3);
        a0 = a0.rotate_left(23).wrapping_add(fold_mul128(w.wrapping_add(a0 ^ KA[0]), KA[idx]));
        b0 = b0.rotate_left(23).wrapping_add(fold_mul128(w.wrapping_add(b0 ^ KB[0]), KB[idx]));
    }
    if !rem.is_empty() {
        let tw = tail_u64(rem);
        let rlen_hi = (rem.len() as u64) << 56;
        a1 = a1
            .rotate_left(19)
            .wrapping_add(fold_mul128(tw.wrapping_add(a1 ^ KA[1]), KA[7] ^ rlen_hi));
        b1 = b1
            .rotate_left(19)
            .wrapping_add(fold_mul128(tw.wrapping_add(b1 ^ KB[1]), KB[7] ^ rlen_hi));
    }
    let h0 = nh_finalize(&FP_KEY_A, [a0, a1, a2, a3, DOM_A, len64]);
    let h1 = nh_finalize(&FP_KEY_B, [b0, b1, b2, b3, DOM_B, len64]);
    let mut out = [0u8; 20];
    out[0..8].copy_from_slice(&h0.to_le_bytes());
    out[8..16].copy_from_slice(&h1.to_le_bytes());
    let tag_len = (bytes.len() as u32) | 0x8000_0000;
    out[16..20].copy_from_slice(&tag_len.to_le_bytes());
    out
}

/// Generates a unique 64-bit per-build nonce from OS CSPRNG mixed with a monotonic atomic counter.
pub fn random_build_tag(seed_bytes: &[u8]) -> u64 {
    static NONCE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = NONCE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut raw = [0u8; 32];
    let csprng_val = if fill_os_csprng(&mut raw) {
        u64::from_le_bytes(raw[0..8].try_into().unwrap())
            ^ u64::from_le_bytes(raw[8..16].try_into().unwrap())
    } else {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        mix64((ns as u64) ^ ((ns >> 64) as u64) ^ (std::process::id() as u64))
    };
    let tag = mix64(csprng_val ^ fnv1a_64(seed_bytes) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    if tag == 0 { 1 } else { tag }
}

#[inline(always)]
const fn const_le_u64(b: &[u8; 32], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[inline(always)]
const fn nh_derive_keys(secret: &[u8; 32], domain: u64) -> [u64; 8] {
    let k0 = const_le_u64(secret, 0) ^ 0xa076_1d64_78bd_642f ^ domain;
    let k1 = const_le_u64(secret, 8) ^ 0xe703_7ed1_a0b4_28db;
    let k2 = const_le_u64(secret, 16) ^ 0x8ebc_6af0_9c88_c6e3 ^ domain.rotate_left(32);
    let k3 = const_le_u64(secret, 24) ^ 0x5899_65cc_7537_4cc3;
    [
        k0,
        k1,
        k2,
        k3,
        k0.rotate_left(29).wrapping_add(0x1d8e_4e27_c47d_124f),
        k1.rotate_left(31).wrapping_add(0x9e37_79b9_7f4a_7c15),
        k2.rotate_left(37).wrapping_add(0xbf58_476d_1ce4_e5b9),
        k3.rotate_left(43).wrapping_add(0x94d0_49bb_1331_11eb),
    ]
}

#[inline(always)]
fn nh_finalize(secret: &[u8; 32], words: [u64; 6]) -> u64 {
    let mut out = [0u8; 48];
    for (i, v) in words.into_iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    siphash24_keyed(secret, &out)
}

#[inline(always)]
fn nh_acc(s: u64, rot: u32, w0: u64, k_lo: u64, w1: u64, k_hi: u64) -> u64 {
    s.rotate_left(rot).wrapping_add(fold_mul128(w0.wrapping_add(s ^ k_lo), w1.wrapping_add(k_hi)))
}

/// 8-lane 64-byte superscalar NH-style multiply-fold hash keyed from 256-bit `secret` and
/// finalized through `siphash24_keyed`.
pub fn keyed_fast_hash64(secret: &[u8; 32], domain: u64, bytes: &[u8]) -> u64 {
    let k = nh_derive_keys(secret, domain);
    let mut s0 = k[0] ^ (bytes.len() as u64);
    let (mut s1, mut s2, mut s3) =
        (k[1].rotate_left(17), k[2].rotate_left(33), k[3].rotate_left(49));

    let (blocks, rest) = bytes.as_chunks::<64>();
    for b in blocks {
        s0 = nh_acc(s0, 29, le_u64(b, 0), k[0], le_u64(b, 8), k[4]);
        s1 = nh_acc(s1, 31, le_u64(b, 16), k[1], le_u64(b, 24), k[5]);
        s2 = nh_acc(s2, 37, le_u64(b, 32), k[2], le_u64(b, 40), k[6]);
        s3 = nh_acc(s3, 43, le_u64(b, 48), k[3], le_u64(b, 56), k[7]);
    }
    let (chunks, rem) = rest.as_chunks::<8>();
    for (i, ch) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(*ch);
        s0 =
            s0.rotate_left(23).wrapping_add(fold_mul128(w.wrapping_add(s0 ^ k[0]), k[4 + (i & 3)]));
    }
    if !rem.is_empty() {
        s1 = s1.rotate_left(19).wrapping_add(fold_mul128(
            tail_u64(rem).wrapping_add(s1 ^ k[1]),
            k[7] ^ ((rem.len() as u64) << 56),
        ));
    }
    nh_finalize(secret, [s0, s1, s2, s3, domain, bytes.len() as u64])
}

pub fn siphash24_keyed(secret: &[u8; 32], data: &[u8]) -> u64 {
    let k0 = le_u64(secret, 0) ^ le_u64(secret, 16).rotate_left(17);
    let k1 = le_u64(secret, 8) ^ le_u64(secret, 24).rotate_left(31);
    let mut v0 = 0x736f6d6570736575u64 ^ k0;
    let mut v1 = 0x646f72616e646f6du64 ^ k1;
    let mut v2 = 0x6c7967656e657261u64 ^ k0;
    let mut v3 = 0x7465646279746573u64 ^ k1;

    macro_rules! sipround {
        ($n:literal) => {
            for _ in 0..$n {
                v0 = v0.wrapping_add(v1);
                v1 = v1.rotate_left(13) ^ v0;
                v0 = v0.rotate_left(32);
                v2 = v2.wrapping_add(v3);
                v3 = v3.rotate_left(16) ^ v2;
                v0 = v0.wrapping_add(v3);
                v3 = v3.rotate_left(21) ^ v0;
                v2 = v2.wrapping_add(v1);
                v1 = v1.rotate_left(17) ^ v2;
                v2 = v2.rotate_left(32);
            }
        };
    }

    let (chunks, rem) = data.as_chunks::<8>();
    for ch in chunks {
        let m = u64::from_le_bytes(*ch);
        v3 ^= m;
        sipround!(2);
        v0 ^= m;
    }
    let last = rem
        .iter()
        .enumerate()
        .fold(((data.len() & 0xff) as u64) << 56, |acc, (i, &b)| acc | ((b as u64) << (i * 8)));
    v3 ^= last;
    sipround!(2);
    v0 ^= last;
    v2 ^= 0xff;
    sipround!(4);
    v0 ^ v1 ^ v2 ^ v3
}

#[inline]
pub fn page_mac_tag(secret: &[u8; 32], file_id_tag: u64, page_idx: u32, page_bytes: &[u8]) -> u64 {
    keyed_fast_hash64(
        secret,
        file_id_tag ^ ((page_idx as u64) << 16) ^ 0x5a4d_5047_0000_0001u64,
        page_bytes,
    )
}

pub fn load_or_create_auth_key(dir: &Path) -> std::io::Result<AuthKey> {
    cache_secret_for_dir(dir).ok_or_else(|| {
        std::io::Error::new(ErrorKind::PermissionDenied, "unable to load or create 0600 zmap.key")
    })
}

static SECRET_CACHE: Mutex<Option<(PathBuf, [u8; 32])>> = Mutex::new(None);

fn fill_os_csprng(fresh: &mut [u8; 32]) -> bool {
    #[cfg(unix)]
    {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "dragonfly"
        ))]
        {
            let mut off = 0usize;
            while off < fresh.len() {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let n = unsafe {
                    libc::syscall(
                        libc::SYS_getrandom,
                        fresh.as_mut_ptr().add(off) as *mut libc::c_void,
                        fresh.len() - off,
                        0 as libc::c_uint,
                    ) as isize
                };
                #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
                let n = unsafe {
                    libc::getrandom(
                        fresh.as_mut_ptr().add(off) as *mut libc::c_void,
                        fresh.len() - off,
                        0,
                    )
                };
                if n > 0 {
                    off += n as usize;
                } else if n < 0 && std::io::Error::last_os_error().kind() == ErrorKind::Interrupted
                {
                    continue;
                } else {
                    break;
                }
            }
            if off == fresh.len() && *fresh != [0u8; 32] {
                return true;
            }
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        {
            let rc =
                unsafe { libc::getentropy(fresh.as_mut_ptr() as *mut libc::c_void, fresh.len()) };
            if rc == 0 && *fresh != [0u8; 32] {
                return true;
            }
        }
        OpenOptions::new()
            .read(true)
            .open("/dev/urandom")
            .is_ok_and(|mut u| u.read_exact(fresh).is_ok() && *fresh != [0u8; 32])
    }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(h: *mut core::ffi::c_void, p: *mut u8, n: u32, f: u32) -> i32;
        }
        let st = unsafe { BCryptGenRandom(std::ptr::null_mut(), fresh.as_mut_ptr(), 32, 2) };
        st == 0 && *fresh != [0u8; 32]
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = fresh;
        false
    }
}

pub fn cache_secret_for_dir(dir: &Path) -> Option<[u8; 32]> {
    enum State {
        Valid([u8; 32]),
        Missing,
        Invalid,
        Transient,
    }
    if let Ok(g) = SECRET_CACHE.lock()
        && let Some((ref d, k)) = *g
        && d == dir
    {
        return Some(k);
    }
    let key_path = dir.join("zmap.key");
    let read_existing = |kp: &Path| -> State {
        #[cfg(windows)]
        match fs::symlink_metadata(kp) {
            Ok(sm) if sm.file_type().is_symlink() || !sm.is_file() => return State::Invalid,
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return State::Missing,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => return State::Invalid,
            Err(_) => return State::Transient,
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
        let mut f = match opts.open(kp) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return State::Missing,
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return State::Invalid,
            #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
            Err(e) if e.raw_os_error() == Some(libc::EMLINK) => return State::Invalid,
            #[cfg(target_os = "netbsd")]
            Err(e) if e.raw_os_error() == Some(libc::EFTYPE) => return State::Invalid,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => return State::Invalid,
            Err(_) => return State::Transient,
        };
        #[cfg(unix)]
        {
            let Ok(m) = f.metadata() else { return State::Transient };
            if !m.is_file()
                || m.len() != 32
                || m.uid() != crate::sys::euid()
                || (m.permissions().mode() & 0o077) != 0
            {
                return State::Invalid;
            }
        }
        #[cfg(not(unix))]
        {
            let Ok(m) = f.metadata() else { return State::Transient };
            if !m.is_file() || m.file_type().is_symlink() || m.len() != 32 {
                return State::Invalid;
            }
        }
        let mut k = [0u8; 32];
        match f.read_exact(&mut k) {
            Ok(()) if k != [0u8; 32] => State::Valid(k),
            Ok(()) => State::Invalid,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => State::Invalid,
            Err(_) => State::Transient,
        }
    };
    let valid_opt = |s| if let State::Valid(v) = s { Some(v) } else { None };
    let k = match read_existing(&key_path) {
        State::Valid(existing) => existing,
        State::Transient => return None,
        State::Missing | State::Invalid => {
            create_private_dir_all(dir).ok()?;
            let lock_file = open_private_rw(&dir.join("zmap.key.lock"), false).ok()?;
            let dl = Instant::now() + Duration::from_secs(2);
            while try_lock_exclusive(&lock_file).is_err() {
                if Instant::now() >= dl {
                    return valid_opt(read_existing(&key_path));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            let rechecked = match read_existing(&key_path) {
                State::Valid(v) => Some(v),
                State::Transient => return None,
                state @ (State::Missing | State::Invalid) => {
                    let mut fresh = [0u8; 32];
                    if !fill_os_csprng(&mut fresh) {
                        return None;
                    }
                    let (mut f, tmp) = open_private_temp(&key_path, "key").ok()?;
                    if f.write_all(&fresh).is_err() || f.sync_data().is_err() {
                        drop(f);
                        let _ = fs::remove_file(&tmp);
                        return None;
                    }
                    drop(f);
                    if matches!(state, State::Invalid) {
                        let _ = atomic_replace_file(&tmp, &key_path);
                    } else if let Err(e) = fs::hard_link(&tmp, &key_path)
                        && e.kind() != ErrorKind::AlreadyExists
                        && !key_path.exists()
                    {
                        let _ = atomic_replace_file(&tmp, &key_path);
                    }
                    let _ = fs::remove_file(&tmp);
                    valid_opt(read_existing(&key_path))
                }
            };
            drop(lock_file);
            rechecked?
        }
    };
    if let Ok(mut g) = SECRET_CACHE.lock() {
        *g = Some((dir.to_path_buf(), k));
    }
    Some(k)
}

/// Computes the exact 20-byte Git SHA-1 blob OID (`SHA1("blob <len>\0" || content)`) in pure
/// allocation-free Rust so racy same-jiffy `.git/index` entries (`git worktree add`, `git commit`)
/// verify cleanly against `.git/index` without spawning `git` or reparsing!
pub fn git_blob_sha1(content: &[u8]) -> [u8; 20] {
    #[inline(always)]
    fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for (i, &chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) =
            (state[0], state[1], state[2], state[3], state[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp =
                a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }

    let mut state: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut buf = [0u8; 64];
    let mut buf_len: usize;
    let mut hdr = [0u8; 32];
    hdr[..5].copy_from_slice(b"blob ");
    let mut n = content.len();
    let mut digits = [0u8; 20];
    let mut dlen = 0usize;
    if n == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while n > 0 {
            digits[dlen] = b'0' + (n % 10) as u8;
            n /= 10;
            dlen += 1;
        }
    }
    for j in 0..dlen {
        hdr[5 + j] = digits[dlen - 1 - j];
    }
    hdr[5 + dlen] = 0;
    let hdr_len = 6 + dlen;
    buf[..hdr_len].copy_from_slice(&hdr[..hdr_len]);
    buf_len = hdr_len;

    let total_bytes = (hdr_len as u64).wrapping_add(content.len() as u64);
    let mut rem = content;
    if buf_len + rem.len() >= 64 {
        let take = 64 - buf_len;
        buf[buf_len..64].copy_from_slice(&rem[..take]);
        compress(&mut state, &buf);
        rem = &rem[take..];
        buf_len = 0;
        while rem.len() >= 64 {
            let blk: &[u8; 64] = rem[..64].try_into().unwrap();
            compress(&mut state, blk);
            rem = &rem[64..];
        }
    }
    buf[buf_len..buf_len + rem.len()].copy_from_slice(rem);
    buf_len += rem.len();

    buf[buf_len] = 0x80;
    buf_len += 1;
    if buf_len > 56 {
        buf[buf_len..64].fill(0);
        compress(&mut state, &buf);
        buf_len = 0;
    }
    buf[buf_len..56].fill(0);
    buf[56..64].copy_from_slice(&(total_bytes.wrapping_mul(8)).to_be_bytes());
    compress(&mut state, &buf);

    let mut out = [0u8; 20];
    for (i, &word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Verifies `content` against a 20-byte Git SHA-1 blob OID, falling back to CRLF->LF normalization
/// when `content` contains `\r\n` (`core.autocrlf = true` on Windows).
#[inline]
pub fn git_blob_matches(content: &[u8], expected: &[u8; 20]) -> bool {
    if &git_blob_sha1(content) == expected {
        return true;
    }
    if !content.contains(&b'\r') {
        return false;
    }
    let mut lf = Vec::with_capacity(content.len());
    for (i, &b) in content.iter().enumerate() {
        if b == b'\r' && content.get(i + 1) == Some(&b'\n') {
            continue;
        }
        lf.push(b);
    }
    &git_blob_sha1(&lf) == expected
}

/// Pure-Rust FIPS 180-4 streaming SHA-256 hex digest (`64` lowercase hex chars).
pub(crate) fn sha256_hex(mut src: impl std::io::Read) -> std::io::Result<String> {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    #[inline(always)]
    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, &chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (st, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *st = st.wrapping_add(add);
        }
    }

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut blk = [0u8; 64];
    let mut blk_len = 0usize;
    let mut total_bytes = 0u64;
    let mut io_buf = [0u8; 16 * 1024];

    loop {
        let n = match src.read(&mut io_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        total_bytes = total_bytes.wrapping_add(n as u64);
        let mut rem = &io_buf[..n];
        if blk_len > 0 && blk_len + rem.len() >= 64 {
            let take = 64 - blk_len;
            blk[blk_len..64].copy_from_slice(&rem[..take]);
            compress(&mut state, &blk);
            rem = &rem[take..];
            blk_len = 0;
        }
        if blk_len == 0 {
            let (full, tail) = rem.as_chunks::<64>();
            for b in full {
                compress(&mut state, b);
            }
            rem = tail;
        }
        blk[blk_len..blk_len + rem.len()].copy_from_slice(rem);
        blk_len += rem.len();
    }

    blk[blk_len] = 0x80;
    blk_len += 1;
    if blk_len > 56 {
        blk[blk_len..64].fill(0);
        compress(&mut state, &blk);
        blk_len = 0;
    }
    blk[blk_len..56].fill(0);
    blk[56..64].copy_from_slice(&(total_bytes.wrapping_mul(8)).to_be_bytes());
    compress(&mut state, &blk);

    let mut hex = String::with_capacity(64);
    for word in state {
        let _ = write!(hex, "{word:08x}");
    }
    Ok(hex)
}

pub(crate) fn sha256_file_hex(path: &Path) -> std::io::Result<String> {
    sha256_hex(open_nosym_ro(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_fp20_and_fast_hash64_resist_msb_xor_differential() {
        let a = [0u8; 256];
        let mut b = [0u8; 256];
        b[7] = 0x80; // 1u64 << 63 in word 0
        b[15] = 0x80; // 1u64 << 63 in word 1
        assert_ne!(fast_hash64_seeded(0, &a), fast_hash64_seeded(0, &b));
        assert_ne!(content_fp20(&a), content_fp20(&b));
    }

    #[test]
    fn sha256_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(&b"abc"[..]).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(&b""[..]).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(&b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"[..]).unwrap(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
}
