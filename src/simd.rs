//! Runtime-dispatched SIMD kernels (`AVX-512 F+BW`, `AVX2`, `SSE2` across `x86_64` & `x86`,
//! `ARM64 NEON`, and endian-clean 64-bit SWAR `8 B/iter` fallback) for newline indexing,
//! comment/string interior skipping, identifier runs, and binary detection.

use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SimdTier {
    Avx512,
    Avx2,
    Sse2,
    Neon,
    Scalar,
}

impl SimdTier {
    /// Clamps any caller-provided `SimdTier` to the CPU features actually supported at runtime,
    /// keeping every public SIMD function 100% sound even if called with an arbitrary enum value.
    #[inline(always)]
    pub fn clamp_supported(self) -> Self {
        let sup = active_tier();
        match (self, sup) {
            (Self::Avx512, Self::Avx512) => Self::Avx512,
            (Self::Avx512, Self::Avx2) | (Self::Avx2, Self::Avx512 | Self::Avx2) => Self::Avx2,
            (Self::Avx512 | Self::Avx2, Self::Sse2)
            | (Self::Sse2, Self::Avx512 | Self::Avx2 | Self::Sse2) => Self::Sse2,
            (Self::Neon, Self::Neon) => Self::Neon,
            _ => Self::Scalar,
        }
    }
}

#[inline]
pub fn active_tier() -> SimdTier {
    static TIER: OnceLock<SimdTier> = OnceLock::new();
    *TIER.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx512f")
                && std::arch::is_x86_feature_detected!("avx512bw")
                && std::arch::is_x86_feature_detected!("avx2")
            {
                return SimdTier::Avx512;
            }
            if std::arch::is_x86_feature_detected!("avx2") {
                return SimdTier::Avx2;
            }
            // Baseline AMD64 ABI guarantees SSE2 on 100% of x86_64 processors (including
            // older Debian Xeon/Westmere/Sandy Bridge servers and QEMU `kvm64` VMs).
            if std::arch::is_x86_feature_detected!("sse2") {
                return SimdTier::Sse2;
            }
        }
        #[cfg(target_arch = "x86")]
        {
            if std::arch::is_x86_feature_detected!("avx2") {
                return SimdTier::Avx2;
            }
            if std::arch::is_x86_feature_detected!("sse2") {
                return SimdTier::Sse2;
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            if std::arch::is_aarch64_feature_detected!("neon") {
                return SimdTier::Neon;
            }
        }
        SimdTier::Scalar
    })
}

pub fn active_simd_label() -> &'static str {
    match active_tier() {
        SimdTier::Avx512 => "AVX-512 (64 B/iter)",
        SimdTier::Avx2 => "AVX2 (32 B/iter)",
        SimdTier::Sse2 => "SSE2 (16 B/iter)",
        SimdTier::Neon => "ARM64 NEON (16 B/iter)",
        SimdTier::Scalar => "64-bit SWAR (8 B/iter)",
    }
}

const IDENT_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 {
            t[b] |= 1;
        }
        if c.is_ascii_digit() {
            t[b] |= 2;
        }
        if c == b'$' {
            t[b] |= 4;
        }
        b += 1;
    }
    t
};

#[inline(always)]
pub fn is_ident_start(b: u8) -> bool {
    (IDENT_LUT[b as usize] & 5) != 0
}

#[inline(always)]
pub fn is_ident_cont(b: u8) -> bool {
    (IDENT_LUT[b as usize] & 7) != 0
}

#[inline(always)]
pub fn is_ident_start_no_dollar(b: u8) -> bool {
    (IDENT_LUT[b as usize] & 1) != 0
}

#[inline(always)]
pub fn is_ident_cont_no_dollar(b: u8) -> bool {
    (IDENT_LUT[b as usize] & 3) != 0
}

// ==================== 64-BIT SWAR (8 B/ITER, ENDIAN-CLEAN) ====================
const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;

#[inline(always)]
const fn swar_splat(b: u8) -> u64 {
    (b as u64) * SWAR_LO
}

/// Fast Mycroft mask for first-match (`trailing_zeros() >> 3`) detection.
#[inline(always)]
const fn swar_has_zero_mask(w: u64) -> u64 {
    w.wrapping_sub(SWAR_LO) & !w & SWAR_HI
}

/// Lane-isolated carry-free multi-match zero-byte mask: clearing bit 7 (`w & 0x7F7F...`) ensures
/// adding `0x7F` (`<= 0xFE`) NEVER carries across byte boundaries, making multi-match `m &= m - 1`
/// iteration 100% immune to `\n\x0b` borrow propagation!
#[inline(always)]
const fn swar_exact_zero_mask(w: u64) -> u64 {
    (!(((w & SWAR_7F).wrapping_add(SWAR_7F)) | w)) & SWAR_HI
}

#[inline]
fn build_lines_swar(src: &[u8], out: &mut Vec<u32>) {
    let vnl = swar_splat(b'\n');
    let (mut i, len) = (0usize, src.len());
    while i + 8 <= len {
        let w = u64::from_le_bytes(src[i..i + 8].try_into().unwrap());
        let mut m = swar_exact_zero_mask(w ^ vnl);
        while m != 0 {
            let k = (m.trailing_zeros() >> 3) as usize;
            out.push((i + k + 1) as u32);
            m &= m - 1;
        }
        i += 8;
    }
    while i < len {
        if src[i] == b'\n' {
            out.push((i + 1) as u32);
        }
        i += 1;
    }
}

#[inline]
fn find_byte1_swar(hay: &[u8], b1: u8) -> usize {
    let v1 = swar_splat(b1);
    let (mut i, len) = (0usize, hay.len());
    while i + 8 <= len {
        let w = u64::from_le_bytes(hay[i..i + 8].try_into().unwrap());
        let m = swar_has_zero_mask(w ^ v1);
        if m != 0 {
            return i + (m.trailing_zeros() >> 3) as usize;
        }
        i += 8;
    }
    while i < len {
        if hay[i] == b1 {
            return i;
        }
        i += 1;
    }
    len
}

#[inline]
fn find_byte3_swar(hay: &[u8], b1: u8, b2: u8, b3: u8) -> usize {
    let (v1, v2, v3) = (swar_splat(b1), swar_splat(b2), swar_splat(b3));
    let (mut i, len) = (0usize, hay.len());
    while i + 8 <= len {
        let w = u64::from_le_bytes(hay[i..i + 8].try_into().unwrap());
        let m =
            swar_has_zero_mask(w ^ v1) | swar_has_zero_mask(w ^ v2) | swar_has_zero_mask(w ^ v3);
        if m != 0 {
            return i + (m.trailing_zeros() >> 3) as usize;
        }
        i += 8;
    }
    while i < len {
        let c = hay[i];
        if c == b1 || c == b2 || c == b3 {
            return i;
        }
        i += 1;
    }
    len
}

// ==================== ARM64 NEON ====================
#[inline]
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn neon_movemask_nibble(eq: core::arch::aarch64::uint8x16_t) -> u64 {
    use core::arch::aarch64::*;
    let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
    vget_lane_u64(vreinterpret_u64_u8(narrowed), 0)
}

// ==================== X86_64 & X86 (AVX-512 / AVX2 / SSE2) ====================
#[cfg(target_arch = "x86")]
use core::arch::x86 as x86_intr;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64 as x86_intr;

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn build_lines_avx512(src: &[u8], out: &mut Vec<u32>) {
    use x86_intr::*;
    let vnl = _mm512_set1_epi8(b'\n' as i8);
    let (mut i, len) = (0usize, src.len());
    while i + 64 <= len {
        let chunk = unsafe { _mm512_loadu_si512(src.as_ptr().add(i) as *const _) };
        let mut m = _mm512_cmpeq_epi8_mask(chunk, vnl);
        while m != 0 {
            let bit = m.trailing_zeros() as usize;
            out.push((i + bit + 1) as u32);
            m &= m - 1;
        }
        i += 64;
    }
    if i < len {
        unsafe { build_lines_sse2_from(src, i, out) };
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "avx2")]
unsafe fn build_lines_avx2(src: &[u8], out: &mut Vec<u32>) {
    use x86_intr::*;
    let vnl = _mm256_set1_epi8(b'\n' as i8);
    let (mut i, len) = (0usize, src.len());
    while i + 32 <= len {
        let chunk = unsafe { _mm256_loadu_si256(src.as_ptr().add(i) as *const __m256i) };
        let mut m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, vnl)) as u32;
        while m != 0 {
            let bit = m.trailing_zeros() as usize;
            out.push((i + bit + 1) as u32);
            m &= m - 1;
        }
        i += 32;
    }
    if i < len {
        unsafe { build_lines_sse2_from(src, i, out) };
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "sse2")]
unsafe fn build_lines_sse2_from(src: &[u8], mut i: usize, out: &mut Vec<u32>) {
    use x86_intr::*;
    let vnl = _mm_set1_epi8(b'\n' as i8);
    let len = src.len();
    while i + 16 <= len {
        let chunk = unsafe { _mm_loadu_si128(src.as_ptr().add(i) as *const __m128i) };
        let mut m = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vnl)) as u32;
        while m != 0 {
            let bit = m.trailing_zeros() as usize;
            out.push((i + bit + 1) as u32);
            m &= m - 1;
        }
        i += 16;
    }
    while i < len {
        if src[i] == b'\n' {
            out.push((i + 1) as u32);
        }
        i += 1;
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn build_lines_neon(src: &[u8], out: &mut Vec<u32>) {
    use core::arch::aarch64::*;
    let vnl = vdupq_n_u8(b'\n');
    let (mut i, len) = (0usize, src.len());
    while i + 16 <= len {
        let chunk = unsafe { vld1q_u8(src.as_ptr().add(i)) };
        let mut m = unsafe { neon_movemask_nibble(vceqq_u8(chunk, vnl)) };
        while m != 0 {
            let k = (m.trailing_zeros() >> 2) as usize;
            out.push((i + k + 1) as u32);
            m &= !(0xFu64 << (k * 4));
        }
        i += 16;
    }
    while i < len {
        if src[i] == b'\n' {
            out.push((i + 1) as u32);
        }
        i += 1;
    }
}

/// Populates `out` with 0-based starting byte offsets of every 1-based line (`out[0] == 0` is line 1).
pub fn build_line_offsets(src: &[u8], tier: SimdTier, out: &mut Vec<u32>) {
    // Clamp to `u32::MAX - 1` so direct callers passing slices >= 4 GiB never wrap `u32` offsets.
    let src = &src[..src.len().min((u32::MAX as usize) - 1)];
    let tier = tier.clamp_supported();
    out.clear();
    out.reserve((src.len() / 36).saturating_add(4));
    out.push(0);
    #[cfg(target_arch = "x86_64")]
    if tier == SimdTier::Avx512 {
        unsafe { return build_lines_avx512(src, out) };
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    unsafe {
        match tier {
            SimdTier::Avx2 => return build_lines_avx2(src, out),
            SimdTier::Sse2 => return build_lines_sse2_from(src, 0, out),
            _ => {}
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if tier == SimdTier::Neon {
        unsafe { return build_lines_neon(src, out) };
    }
    let _ = tier;
    build_lines_swar(src, out);
}

/// Returns 1-based line number for `byte_off` using monotonic `hint` + binary-search fallback.
#[inline]
pub fn line_for_offset(line_offs: &[u32], byte_off: u32, hint: &mut usize) -> u32 {
    if line_offs.is_empty() {
        return 1;
    }
    let h = (*hint).min(line_offs.len().saturating_sub(1));
    if line_offs[h] <= byte_off {
        if h + 1 == line_offs.len() || byte_off < line_offs[h + 1] {
            return (h + 1) as u32;
        }
        if h + 2 < line_offs.len() && byte_off < line_offs[h + 2] {
            *hint = h + 1;
            return (h + 2) as u32;
        }
        let rel = line_offs[h..].partition_point(|&x| x <= byte_off).saturating_sub(1);
        *hint = h + rel;
        return (*hint + 1) as u32;
    }
    let pos = line_offs[..=h].partition_point(|&x| x <= byte_off).saturating_sub(1);
    *hint = pos;
    (pos + 1) as u32
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "sse2")]
unsafe fn find_byte3_sse2_from(hay: &[u8], mut i: usize, b1: u8, b2: u8, b3: u8) -> usize {
    use x86_intr::*;
    let (v1, v2, v3) = (_mm_set1_epi8(b1 as i8), _mm_set1_epi8(b2 as i8), _mm_set1_epi8(b3 as i8));
    let len = hay.len();
    while i + 16 <= len {
        let chunk = unsafe { _mm_loadu_si128(hay.as_ptr().add(i) as *const __m128i) };
        let any = _mm_or_si128(
            _mm_or_si128(_mm_cmpeq_epi8(chunk, v1), _mm_cmpeq_epi8(chunk, v2)),
            _mm_cmpeq_epi8(chunk, v3),
        );
        let m = _mm_movemask_epi8(any) as u32;
        if m != 0 {
            return i + m.trailing_zeros() as usize;
        }
        i += 16;
    }
    while i < len {
        let c = hay[i];
        if c == b1 || c == b2 || c == b3 {
            return i;
        }
        i += 1;
    }
    len
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "avx2")]
unsafe fn find_byte3_avx2_from(hay: &[u8], mut i: usize, b1: u8, b2: u8, b3: u8) -> Option<usize> {
    use x86_intr::*;
    let (v1, v2, v3) =
        (_mm256_set1_epi8(b1 as i8), _mm256_set1_epi8(b2 as i8), _mm256_set1_epi8(b3 as i8));
    let len = hay.len();
    while i + 32 <= len {
        let chunk = unsafe { _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i) };
        let any = _mm256_or_si256(
            _mm256_or_si256(_mm256_cmpeq_epi8(chunk, v1), _mm256_cmpeq_epi8(chunk, v2)),
            _mm256_cmpeq_epi8(chunk, v3),
        );
        let m = _mm256_movemask_epi8(any) as u32;
        if m != 0 {
            return Some(i + m.trailing_zeros() as usize);
        }
        i += 32;
    }
    let pos = unsafe { find_byte3_sse2_from(hay, i, b1, b2, b3) };
    (pos < len).then_some(pos)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx2")]
unsafe fn find_byte3_avx512(hay: &[u8], b1: u8, b2: u8, b3: u8) -> usize {
    use x86_intr::*;
    let (v1, v2, v3) =
        (_mm512_set1_epi8(b1 as i8), _mm512_set1_epi8(b2 as i8), _mm512_set1_epi8(b3 as i8));
    let (mut i, len) = (0usize, hay.len());
    while i + 64 <= len {
        let chunk = unsafe { _mm512_loadu_si512(hay.as_ptr().add(i) as *const _) };
        let m = _mm512_cmpeq_epi8_mask(chunk, v1)
            | _mm512_cmpeq_epi8_mask(chunk, v2)
            | _mm512_cmpeq_epi8_mask(chunk, v3);
        if m != 0 {
            return i + m.trailing_zeros() as usize;
        }
        i += 64;
    }
    unsafe { find_byte3_avx2_from(hay, i, b1, b2, b3) }.unwrap_or(len)
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "avx2")]
unsafe fn find_byte3_avx2(hay: &[u8], b1: u8, b2: u8, b3: u8) -> usize {
    unsafe { find_byte3_avx2_from(hay, 0, b1, b2, b3) }.unwrap_or(hay.len())
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "sse2")]
unsafe fn find_byte1_sse2_from(hay: &[u8], mut i: usize, b1: u8) -> usize {
    use x86_intr::*;
    let v1 = _mm_set1_epi8(b1 as i8);
    let len = hay.len();
    while i + 16 <= len {
        let chunk = unsafe { _mm_loadu_si128(hay.as_ptr().add(i) as *const __m128i) };
        let m = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, v1)) as u32;
        if m != 0 {
            return i + m.trailing_zeros() as usize;
        }
        i += 16;
    }
    while i < len {
        if hay[i] == b1 {
            return i;
        }
        i += 1;
    }
    len
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "avx2")]
unsafe fn find_byte1_avx2_from(hay: &[u8], mut i: usize, b0: u8) -> Option<usize> {
    use x86_intr::*;
    let v0 = _mm256_set1_epi8(b0 as i8);
    let len = hay.len();
    while i + 32 <= len {
        let chunk = unsafe { _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i) };
        let m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v0)) as u32;
        if m != 0 {
            return Some(i + m.trailing_zeros() as usize);
        }
        i += 32;
    }
    let pos = unsafe { find_byte1_sse2_from(hay, i, b0) };
    (pos < len).then_some(pos)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx2")]
unsafe fn find_byte1_avx512(hay: &[u8], b1: u8) -> usize {
    use x86_intr::*;
    let v1 = _mm512_set1_epi8(b1 as i8);
    let (mut i, len) = (0usize, hay.len());
    while i + 64 <= len {
        let chunk = unsafe { _mm512_loadu_si512(hay.as_ptr().add(i) as *const _) };
        let m = _mm512_cmpeq_epi8_mask(chunk, v1);
        if m != 0 {
            return i + m.trailing_zeros() as usize;
        }
        i += 64;
    }
    unsafe { find_byte1_avx2_from(hay, i, b1) }.unwrap_or(len)
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "avx2")]
unsafe fn find_byte1_avx2(hay: &[u8], b1: u8) -> usize {
    unsafe { find_byte1_avx2_from(hay, 0, b1) }.unwrap_or(hay.len())
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn find_byte3_neon(hay: &[u8], b1: u8, b2: u8, b3: u8) -> usize {
    use core::arch::aarch64::*;
    let (v1, v2, v3) = (vdupq_n_u8(b1), vdupq_n_u8(b2), vdupq_n_u8(b3));
    let (mut i, len) = (0usize, hay.len());
    while i + 16 <= len {
        let chunk = unsafe { vld1q_u8(hay.as_ptr().add(i)) };
        let eq = vorrq_u8(vorrq_u8(vceqq_u8(chunk, v1), vceqq_u8(chunk, v2)), vceqq_u8(chunk, v3));
        let m = unsafe { neon_movemask_nibble(eq) };
        if m != 0 {
            return i + (m.trailing_zeros() >> 2) as usize;
        }
        i += 16;
    }
    while i < len {
        let c = hay[i];
        if c == b1 || c == b2 || c == b3 {
            return i;
        }
        i += 1;
    }
    len
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn find_byte1_neon(hay: &[u8], b1: u8) -> usize {
    use core::arch::aarch64::*;
    let v1 = vdupq_n_u8(b1);
    let (mut i, len) = (0usize, hay.len());
    while i + 16 <= len {
        let chunk = unsafe { vld1q_u8(hay.as_ptr().add(i)) };
        let m = unsafe { neon_movemask_nibble(vceqq_u8(chunk, v1)) };
        if m != 0 {
            return i + (m.trailing_zeros() >> 2) as usize;
        }
        i += 16;
    }
    while i < len {
        if hay[i] == b1 {
            return i;
        }
        i += 1;
    }
    len
}

#[inline(always)]
pub fn find_byte3(hay: &[u8], b1: u8, b2: u8, b3: u8, tier: SimdTier) -> usize {
    if hay.len() >= 16 {
        let tier = tier.clamp_supported();
        #[cfg(target_arch = "x86_64")]
        if tier == SimdTier::Avx512 {
            return unsafe { find_byte3_avx512(hay, b1, b2, b3) };
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        unsafe {
            match tier {
                SimdTier::Avx2 => return find_byte3_avx2(hay, b1, b2, b3),
                SimdTier::Sse2 => return find_byte3_sse2_from(hay, 0, b1, b2, b3),
                _ => {}
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if tier == SimdTier::Neon {
            return unsafe { find_byte3_neon(hay, b1, b2, b3) };
        }
        let _ = tier;
    }
    let _ = tier;
    find_byte3_swar(hay, b1, b2, b3)
}

#[inline(always)]
pub fn find_byte1(hay: &[u8], b1: u8, tier: SimdTier) -> usize {
    if hay.len() >= 16 {
        let tier = tier.clamp_supported();
        #[cfg(target_arch = "x86_64")]
        if tier == SimdTier::Avx512 {
            return unsafe { find_byte1_avx512(hay, b1) };
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        unsafe {
            match tier {
                SimdTier::Avx2 => return find_byte1_avx2(hay, b1),
                SimdTier::Sse2 => return find_byte1_sse2_from(hay, 0, b1),
                _ => {}
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if tier == SimdTier::Neon {
            return unsafe { find_byte1_neon(hay, b1) };
        }
        let _ = tier;
    }
    let _ = tier;
    find_byte1_swar(hay, b1)
}

#[inline(always)]
pub fn find_byte2(hay: &[u8], b1: u8, b2: u8, tier: SimdTier) -> usize {
    find_byte3(hay, b1, b2, b2, tier)
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "sse2")]
unsafe fn skip_ident_sse2<const ALLOW_DOLLAR: bool>(hay: &[u8]) -> usize {
    use x86_intr::*;
    let (mut i, len) = (0usize, hay.len());
    while i + 16 <= len {
        let v = unsafe { _mm_loadu_si128(hay.as_ptr().add(i) as *const __m128i) };
        let lower = _mm_or_si128(v, _mm_set1_epi8(0x20));
        let is_alpha = _mm_and_si128(
            _mm_cmpgt_epi8(lower, _mm_set1_epi8(b'a' as i8 - 1)),
            _mm_cmpgt_epi8(_mm_set1_epi8(b'z' as i8 + 1), lower),
        );
        let is_digit = _mm_and_si128(
            _mm_cmpgt_epi8(v, _mm_set1_epi8(b'0' as i8 - 1)),
            _mm_cmpgt_epi8(_mm_set1_epi8(b'9' as i8 + 1), v),
        );
        let is_under = if ALLOW_DOLLAR {
            _mm_or_si128(
                _mm_cmpeq_epi8(v, _mm_set1_epi8(b'_' as i8)),
                _mm_cmpeq_epi8(v, _mm_set1_epi8(b'$' as i8)),
            )
        } else {
            _mm_cmpeq_epi8(v, _mm_set1_epi8(b'_' as i8))
        };
        let non_ascii = _mm_cmpgt_epi8(_mm_setzero_si128(), v);
        let ok = _mm_or_si128(_mm_or_si128(is_alpha, is_digit), _mm_or_si128(is_under, non_ascii));
        let mask = _mm_movemask_epi8(ok) as u32;
        if mask != 0xffff {
            return i + (!mask).trailing_zeros() as usize;
        }
        i += 16;
    }
    while i < len
        && if ALLOW_DOLLAR { is_ident_cont(hay[i]) } else { is_ident_cont_no_dollar(hay[i]) }
    {
        i += 1;
    }
    i
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "avx2")]
unsafe fn skip_ident_avx2<const ALLOW_DOLLAR: bool>(hay: &[u8]) -> usize {
    use x86_intr::*;
    let (mut i, len) = (0usize, hay.len());
    while i + 32 <= len {
        let v = unsafe { _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i) };
        let lower = _mm256_or_si256(v, _mm256_set1_epi8(0x20));
        let is_alpha = _mm256_and_si256(
            _mm256_cmpgt_epi8(lower, _mm256_set1_epi8(b'a' as i8 - 1)),
            _mm256_cmpgt_epi8(_mm256_set1_epi8(b'z' as i8 + 1), lower),
        );
        let is_digit = _mm256_and_si256(
            _mm256_cmpgt_epi8(v, _mm256_set1_epi8(b'0' as i8 - 1)),
            _mm256_cmpgt_epi8(_mm256_set1_epi8(b'9' as i8 + 1), v),
        );
        let is_under = if ALLOW_DOLLAR {
            _mm256_or_si256(
                _mm256_cmpeq_epi8(v, _mm256_set1_epi8(b'_' as i8)),
                _mm256_cmpeq_epi8(v, _mm256_set1_epi8(b'$' as i8)),
            )
        } else {
            _mm256_cmpeq_epi8(v, _mm256_set1_epi8(b'_' as i8))
        };
        let non_ascii = _mm256_cmpgt_epi8(_mm256_setzero_si256(), v);
        let ok = _mm256_or_si256(
            _mm256_or_si256(is_alpha, is_digit),
            _mm256_or_si256(is_under, non_ascii),
        );
        let mask = _mm256_movemask_epi8(ok) as u32;
        if mask != 0xffff_ffff {
            return i + (!mask).trailing_zeros() as usize;
        }
        i += 32;
    }
    i + unsafe { skip_ident_sse2::<ALLOW_DOLLAR>(&hay[i..]) }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn skip_ident_neon<const ALLOW_DOLLAR: bool>(hay: &[u8]) -> usize {
    use core::arch::aarch64::*;
    let (mut i, len) = (0usize, hay.len());
    while i + 16 <= len {
        let v = unsafe { vld1q_u8(hay.as_ptr().add(i)) };
        let lower = vorrq_u8(v, vdupq_n_u8(0x20));
        let is_alpha =
            vandq_u8(vcgeq_u8(lower, vdupq_n_u8(b'a')), vcleq_u8(lower, vdupq_n_u8(b'z')));
        let is_digit = vandq_u8(vcgeq_u8(v, vdupq_n_u8(b'0')), vcleq_u8(v, vdupq_n_u8(b'9')));
        let is_under = if ALLOW_DOLLAR {
            vorrq_u8(vceqq_u8(v, vdupq_n_u8(b'_')), vceqq_u8(v, vdupq_n_u8(b'$')))
        } else {
            vceqq_u8(v, vdupq_n_u8(b'_'))
        };
        let non_ascii = vcgeq_u8(v, vdupq_n_u8(0x80));
        let ok = vorrq_u8(vorrq_u8(is_alpha, is_digit), vorrq_u8(is_under, non_ascii));
        let not_ok = vmvnq_u8(ok);
        let m = unsafe { neon_movemask_nibble(not_ok) };
        if m != 0 {
            return i + (m.trailing_zeros() >> 2) as usize;
        }
        i += 16;
    }
    while i < len
        && if ALLOW_DOLLAR { is_ident_cont(hay[i]) } else { is_ident_cont_no_dollar(hay[i]) }
    {
        i += 1;
    }
    i
}

#[inline]
fn skip_ident<const ALLOW_DOLLAR: bool>(hay: &[u8], tier: SimdTier) -> usize {
    let mut i = 0usize;
    let lim = hay.len().min(16);
    while i < lim
        && if ALLOW_DOLLAR { is_ident_cont(hay[i]) } else { is_ident_cont_no_dollar(hay[i]) }
    {
        i += 1;
    }
    if i < lim || i == hay.len() {
        return i;
    }
    let tier = tier.clamp_supported();
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    unsafe {
        match tier {
            SimdTier::Avx512 | SimdTier::Avx2 => {
                return i + skip_ident_avx2::<ALLOW_DOLLAR>(&hay[i..]);
            }
            SimdTier::Sse2 => return i + skip_ident_sse2::<ALLOW_DOLLAR>(&hay[i..]),
            _ => {}
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if tier == SimdTier::Neon {
        return i + unsafe { skip_ident_neon::<ALLOW_DOLLAR>(&hay[i..]) };
    }
    let _ = tier;
    while i < hay.len()
        && if ALLOW_DOLLAR { is_ident_cont(hay[i]) } else { is_ident_cont_no_dollar(hay[i]) }
    {
        i += 1;
    }
    i
}

#[inline(always)]
pub fn skip_ident_cont(hay: &[u8], tier: SimdTier) -> usize {
    skip_ident::<true>(hay, tier)
}

#[inline(always)]
pub fn skip_ident_cont_no_dollar(hay: &[u8], tier: SimdTier) -> usize {
    skip_ident::<false>(hay, tier)
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "sse2")]
unsafe fn skip_ascii_ws_sse2(hay: &[u8]) -> usize {
    use x86_intr::*;
    let (mut i, len) = (0usize, hay.len());
    let sp = _mm_set1_epi8(b' ' as i8);
    let tb = _mm_set1_epi8(b'\t' as i8);
    let cr = _mm_set1_epi8(b'\r' as i8);
    let nl = _mm_set1_epi8(b'\n' as i8);
    while i + 16 <= len {
        let v = unsafe { _mm_loadu_si128(hay.as_ptr().add(i) as *const __m128i) };
        let ok = _mm_or_si128(
            _mm_or_si128(_mm_cmpeq_epi8(v, sp), _mm_cmpeq_epi8(v, tb)),
            _mm_or_si128(_mm_cmpeq_epi8(v, cr), _mm_cmpeq_epi8(v, nl)),
        );
        let mask = _mm_movemask_epi8(ok) as u32;
        if mask != 0xffff {
            return i + (!mask).trailing_zeros() as usize;
        }
        i += 16;
    }
    while i < len && matches!(hay[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "avx2")]
unsafe fn skip_ascii_ws_avx2(hay: &[u8]) -> usize {
    use x86_intr::*;
    let (mut i, len) = (0usize, hay.len());
    let sp = _mm256_set1_epi8(b' ' as i8);
    let tb = _mm256_set1_epi8(b'\t' as i8);
    let cr = _mm256_set1_epi8(b'\r' as i8);
    let nl = _mm256_set1_epi8(b'\n' as i8);
    while i + 32 <= len {
        let v = unsafe { _mm256_loadu_si256(hay.as_ptr().add(i) as *const __m256i) };
        let ok = _mm256_or_si256(
            _mm256_or_si256(_mm256_cmpeq_epi8(v, sp), _mm256_cmpeq_epi8(v, tb)),
            _mm256_or_si256(_mm256_cmpeq_epi8(v, cr), _mm256_cmpeq_epi8(v, nl)),
        );
        let mask = _mm256_movemask_epi8(ok) as u32;
        if mask != 0xffff_ffff {
            return i + (!mask).trailing_zeros() as usize;
        }
        i += 32;
    }
    i + unsafe { skip_ascii_ws_sse2(&hay[i..]) }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn skip_ascii_ws_neon(hay: &[u8]) -> usize {
    use core::arch::aarch64::*;
    let (mut i, len) = (0usize, hay.len());
    let sp = vdupq_n_u8(b' ');
    let tb = vdupq_n_u8(b'\t');
    let cr = vdupq_n_u8(b'\r');
    let nl = vdupq_n_u8(b'\n');
    while i + 16 <= len {
        let v = unsafe { vld1q_u8(hay.as_ptr().add(i)) };
        let ok = vorrq_u8(
            vorrq_u8(vceqq_u8(v, sp), vceqq_u8(v, tb)),
            vorrq_u8(vceqq_u8(v, cr), vceqq_u8(v, nl)),
        );
        let not_ok = vmvnq_u8(ok);
        let m = unsafe { neon_movemask_nibble(not_ok) };
        if m != 0 {
            return i + (m.trailing_zeros() >> 2) as usize;
        }
        i += 16;
    }
    while i < len && matches!(hay[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

/// Skips all ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`) when newlines are NOT syntactically significant.
#[inline(always)]
pub fn skip_all_ws(hay: &[u8], tier: SimdTier) -> usize {
    let mut i = 0usize;
    let lim = hay.len().min(8);
    while i < lim && matches!(hay[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    if i < lim || i == hay.len() {
        return i;
    }
    let tier = tier.clamp_supported();
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    unsafe {
        match tier {
            SimdTier::Avx512 | SimdTier::Avx2 => return i + skip_ascii_ws_avx2(&hay[i..]),
            SimdTier::Sse2 => return i + skip_ascii_ws_sse2(&hay[i..]),
            _ => {}
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if tier == SimdTier::Neon {
        return i + unsafe { skip_ascii_ws_neon(&hay[i..]) };
    }
    let _ = tier;
    while i < hay.len() && matches!(hay[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

/// Checks the first `8 KiB` for a NUL byte to skip binary files with zero false negatives on UTF-8.
#[inline]
pub fn is_likely_binary(src: &[u8], tier: SimdTier) -> bool {
    let probe = &src[..src.len().min(8192)];
    find_byte1(probe, 0, tier) < probe.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_simd_and_swar_tiers_agree_across_lengths_and_alignments() {
        let tiers =
            [SimdTier::Scalar, SimdTier::Sse2, SimdTier::Avx2, SimdTier::Avx512, SimdTier::Neon];
        let mut buf = vec![b'a'; 220];
        for k in [0usize, 1, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 199] {
            buf[k] = if k % 3 == 0 { b'\n' } else { b'"' };
        }
        // Inject `\n` followed immediately by `\x0b`, `\x8a`, `\x80`, and `0xff` to stress SWAR carry/borrow isolation!
        buf[2..10].copy_from_slice(b"\n\x0b\x0b\x0b\x8a\n\x0b\xff");
        for start in 0..19 {
            for end in start..buf.len() {
                let sl = &buf[start..end];
                let mut ref_lines = vec![0u32];
                for (idx, &c) in sl.iter().enumerate() {
                    if c == b'\n' {
                        ref_lines.push((idx + 1) as u32);
                    }
                }
                let ref_b1 = sl.iter().position(|&c| c == b'"').unwrap_or(sl.len());
                let ref_b3 = sl
                    .iter()
                    .position(|&c| c == b'"' || c == b'\n' || c == b'\\')
                    .unwrap_or(sl.len());
                let ref_id = sl.iter().take_while(|&&c| is_ident_cont(c)).count();
                for &t in &tiers {
                    let mut got_lines = Vec::new();
                    build_line_offsets(sl, t, &mut got_lines);
                    assert_eq!(got_lines, ref_lines, "lines mismatch for tier {t:?}");
                    assert_eq!(find_byte1(sl, b'"', t), ref_b1);
                    assert_eq!(find_byte3(sl, b'"', b'\n', b'\\', t), ref_b3);
                    assert_eq!(skip_ident_cont(sl, t), ref_id);
                }
            }
        }
    }

    #[test]
    fn sse2_and_swar_whitespace_and_dollar_ident_match_exact() {
        let mut ws = vec![b' '; 95];
        ws[11] = b'\t';
        ws[29] = b'\r';
        ws[47] = b'\n';
        ws[73] = b'X';
        for t in
            [SimdTier::Scalar, SimdTier::Sse2, SimdTier::Avx2, SimdTier::Avx512, SimdTier::Neon]
        {
            assert_eq!(skip_all_ws(&ws, t), 73);
        }

        let mut id = vec![b'z'; 90];
        id[22] = b'$';
        id[55] = b'_';
        id[77] = b'(';
        for t in
            [SimdTier::Scalar, SimdTier::Sse2, SimdTier::Avx2, SimdTier::Avx512, SimdTier::Neon]
        {
            assert_eq!(skip_ident_cont(&id, t), 77);
            assert_eq!(skip_ident_cont_no_dollar(&id, t), 22);
        }
    }
}
