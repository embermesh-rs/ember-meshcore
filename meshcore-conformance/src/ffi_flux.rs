//! FluxCore crypto v2 (AES-SIV) additions to the oracle C ABI (`oracle/include/mcx.h`, `mcx_fx_*`) and safe
//! wrappers. The C++ is FluxCore's own `AesSiv.cpp` and `CryptoV2.cpp`, compiled unmodified.

unsafe extern "C" {
    fn mcx_fx_consts(out: *mut i32);
    fn mcx_fx_derive_key(secret: *const u8, key: *mut u8);
    fn mcx_fx_policy_id(secret: *const u8, id: *mut u8);
    fn mcx_fx_is_legacy_len(n: i32) -> i32;
    fn mcx_fx_seal(
        secret: *const u8,
        dest: *mut u8,
        src: *const u8,
        n: i32,
        ctx: *const u8,
        ctx_len: i32,
    ) -> i32;
    fn mcx_fx_open(
        secret: *const u8,
        dest: *mut u8,
        src: *const u8,
        n: i32,
        ctx: *const u8,
        ctx_len: i32,
    ) -> i32;
    fn mcx_fx_siv_seal(
        key: *const u8,
        ad_flat: *const u8,
        ad_lens: *const usize,
        n_ad: i32,
        p: *const u8,
        p_len: usize,
        out: *mut u8,
    ) -> i32;
    fn mcx_fx_siv_open(
        key: *const u8,
        ad_flat: *const u8,
        ad_lens: *const usize,
        n_ad: i32,
        inp: *const u8,
        in_len: usize,
        out: *mut u8,
    ) -> i32;
    fn mcx_fx_cmac(key: *const u8, msg: *const u8, len: usize, mac: *mut u8);
    fn mcx_fx_hw_aes() -> i32;
}

/// Compile-time constants of the FluxCore classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FxConsts {
    /// `AesSiv::KEY_SIZE`.
    pub key_size: i32,
    /// `AesSiv::TAG_SIZE`.
    pub tag_size: i32,
    /// `AesSiv::MAX_AD`.
    pub max_ad: i32,
    /// `CryptoV2::OVERHEAD_MAX`.
    pub overhead_max: i32,
    /// `CryptoV2::CTX_MAX`.
    pub ctx_max: i32,
    /// `MAX_PACKET_PAYLOAD`.
    pub max_payload: i32,
}

/// Reads the constants.
pub fn fx_consts() -> FxConsts {
    let mut o = [0i32; 6];
    // SAFETY: the oracle writes exactly six ints.
    unsafe { mcx_fx_consts(o.as_mut_ptr()) };
    FxConsts {
        key_size: o[0],
        tag_size: o[1],
        max_ad: o[2],
        overhead_max: o[3],
        ctx_max: o[4],
        max_payload: o[5],
    }
}

/// `CryptoV2::deriveKey`.
pub fn fx_derive_key(secret: &[u8; 32]) -> [u8; 32] {
    let mut k = [0u8; 32];
    // SAFETY: 32-byte input and output.
    unsafe { mcx_fx_derive_key(secret.as_ptr(), k.as_mut_ptr()) };
    k
}

/// `CryptoV2::policyId`.
pub fn fx_policy_id(secret: &[u8; 32]) -> [u8; 8] {
    let mut k = [0u8; 8];
    // SAFETY: 32-byte input, 8-byte output.
    unsafe { mcx_fx_policy_id(secret.as_ptr(), k.as_mut_ptr()) };
    k
}

/// `CryptoV2::isLegacyEnvelope`.
pub fn fx_is_legacy_len(n: i32) -> bool {
    // SAFETY: plain integer call.
    unsafe { mcx_fx_is_legacy_len(n) != 0 }
}

/// `CryptoV2::seal`. `None` when it returns 0.
pub fn fx_seal(secret: &[u8; 32], src: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    let mut dest = vec![0u8; src.len() + 64];
    // SAFETY: dest has room for src.len() + OVERHEAD_MAX; pointers are valid for the lengths.
    let n = unsafe {
        mcx_fx_seal(
            secret.as_ptr(),
            dest.as_mut_ptr(),
            src.as_ptr(),
            src.len() as i32,
            ctx.as_ptr(),
            ctx.len() as i32,
        )
    };
    (n > 0).then(|| {
        dest.truncate(n as usize);
        dest
    })
}

/// `CryptoV2::open`. `None` when it returns 0; also asserts that the destination is untouched on failure
/// (the header documents that) and that no byte beyond the returned length is written on success.
pub fn fx_open(secret: &[u8; 32], env: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    let mut dest = vec![0xA5u8; 256];
    // SAFETY: dest is 256 bytes (the oracle writes at most 184); pointers valid for the lengths.
    let n = unsafe {
        mcx_fx_open(
            secret.as_ptr(),
            dest.as_mut_ptr(),
            env.as_ptr(),
            env.len() as i32,
            ctx.as_ptr(),
            ctx.len() as i32,
        )
    };
    if n <= 0 {
        assert!(
            dest.iter().all(|&b| b == 0xA5),
            "CryptoV2::open wrote dest on failure"
        );
        return None;
    }
    let n = n as usize;
    assert!(
        dest[n..].iter().all(|&b| b == 0xA5),
        "CryptoV2::open wrote past its result"
    );
    dest.truncate(n);
    Some(dest)
}

fn flat(ads: &[&[u8]]) -> (Vec<u8>, Vec<usize>) {
    (
        ads.iter().flat_map(|a| a.iter().copied()).collect(),
        ads.iter().map(|a| a.len()).collect(),
    )
}

/// `AesSiv::seal` with up to four ADs: `V || C`. `None` when it returns -1.
pub fn fx_siv_seal(key: &[u8; 32], ads: &[&[u8]], p: &[u8]) -> Option<Vec<u8>> {
    let (f, l) = flat(ads);
    let mut out = vec![0u8; p.len() + 16];
    // SAFETY: out has room for the tag and the ciphertext; f holds the ADs back to back.
    let n = unsafe {
        mcx_fx_siv_seal(
            key.as_ptr(),
            f.as_ptr(),
            l.as_ptr(),
            ads.len() as i32,
            p.as_ptr(),
            p.len(),
            out.as_mut_ptr(),
        )
    };
    (n >= 0).then(|| {
        out.truncate(n as usize);
        out
    })
}

/// `AesSiv::open`. `None` when it returns -1.
pub fn fx_siv_open(key: &[u8; 32], ads: &[&[u8]], env: &[u8]) -> Option<Vec<u8>> {
    let (f, l) = flat(ads);
    let mut out = vec![0u8; env.len().saturating_sub(16).max(1)];
    // SAFETY: out has room for in_len - 16 bytes.
    let n = unsafe {
        mcx_fx_siv_open(
            key.as_ptr(),
            f.as_ptr(),
            l.as_ptr(),
            ads.len() as i32,
            env.as_ptr(),
            env.len(),
            out.as_mut_ptr(),
        )
    };
    (n >= 0).then(|| {
        out.truncate(n as usize);
        out
    })
}

/// `AesSiv::cmac` (RFC 4493 AES-CMAC).
pub fn fx_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let mut m = [0u8; 16];
    // SAFETY: 16-byte key and output.
    unsafe { mcx_fx_cmac(key.as_ptr(), msg.as_ptr(), msg.len(), m.as_mut_ptr()) };
    m
}

/// `AesSiv::usingHardwareAes` (false on the host).
pub fn fx_hw_aes() -> bool {
    // SAFETY: plain call.
    unsafe { mcx_fx_hw_aes() != 0 }
}
