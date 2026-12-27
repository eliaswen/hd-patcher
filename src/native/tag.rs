//! Client tag embedded in the nonce-derivation key copy.
//!
//! The server public key is embedded three times in `libg.so`: two copies
//! feed the X25519 curve (Login encryption and first-response decryption) and
//! must stay exactly the real key, and one copy feeds only the BLAKE2b nonce
//! derivation (`login.md`: "hidden server-public-key input to hash updates").
//! Changing that third copy to a known-derived value shifts only the login
//! nonce, so a tag-aware server recovers which patch produced the client while
//! an untagged server (and the curve path) are unaffected.
//!
//! The value XORed in is a small tag identifying the patcher scheme revision,
//! the ABI, and which redirection flags were used. Tag 0 is the identity
//! transform, i.e. an untagged build (byte-for-byte the old key-only output).
//!
//! hd-server carries the matching scheme in `src/protocol/client_tag.rs`; keep
//! the layout, revision, and transform in sync across the two repositories.

use super::Abi;

/// Tag scheme revision. Bump when the layout or transform below changes so a
/// server can tell which encoding a client used.
pub const REVISION: u32 = 1;

fn abi_code(abi: Abi) -> u32 {
    match abi {
        Abi::X86 => 0,
        Abi::Arm64 => 1,
        Abi::ArmV7 => 2,
    }
}

/// This patcher's version packed into bits 16-31: patch (16-21, 6 bits),
/// minor (22-27, 6 bits), major (28-31, 4 bits), read statically from Cargo.
/// hd-server brute-forces a bounded version window, so keep the real version
/// within major 0-1 / minor 0-15 / patch 0-15 (see `client_tag.rs`) or bump
/// `REVISION` and widen the server sweep, else new clients fail to log in.
fn version_bits() -> u32 {
    let field = |s: &str| s.parse::<u32>().unwrap_or(0);
    let major = field(env!("CARGO_PKG_VERSION_MAJOR"));
    let minor = field(env!("CARGO_PKG_VERSION_MINOR"));
    let patch = field(env!("CARGO_PKG_VERSION_PATCH"));
    ((major & 0xf) << 28) | ((minor & 0x3f) << 22) | ((patch & 0x3f) << 16)
}

/// Pack the tag: bits 0-3 flags, bits 4-5 ABI, bits 8-15 scheme revision,
/// bits 16-31 this patcher's version.
pub fn compute(
    abi: Abi,
    allow_local_ranges: bool,
    bootstrap_url: bool,
    side_by_side: bool,
    keep_login_on_kick: bool,
) -> u32 {
    let mut flags = 0u32;
    if allow_local_ranges {
        flags |= 1;
    }
    if bootstrap_url {
        flags |= 2;
    }
    if side_by_side {
        flags |= 4;
    }
    if keep_login_on_kick {
        flags |= 8;
    }
    version_bits() | (REVISION << 8) | (abi_code(abi) << 4) | flags
}

/// The nonce-copy value for a server public key and tag. Tag 0 is the
/// identity, so an untagged build embeds the real key unchanged.
pub fn transform(public: &[u8; 32], tag: u32) -> [u8; 32] {
    let mut out = *public;
    let mask = tag.to_le_bytes();
    for i in 0..4 {
        out[i] ^= mask[i];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_zero_is_identity() {
        let key = [0x5a; 32];
        assert_eq!(transform(&key, 0), key);
    }

    #[test]
    fn distinct_tags_give_distinct_values() {
        let key = [0x5a; 32];
        let a = transform(&key, compute(Abi::X86, true, false, false, false));
        let b = transform(&key, compute(Abi::X86, false, true, false, false));
        let c = transform(&key, compute(Abi::Arm64, true, false, false, false));
        assert_ne!(a, key);
        assert_ne!(a, b);
        assert_ne!(a, c);
        // Only the first four bytes carry the tag.
        assert_eq!(a[4..], key[4..]);
    }

    #[test]
    fn layout_matches_documented_bits() {
        // revision 1, arm64 (code 1), local ranges + side by side (flags 0b0101),
        // plus this patcher's version in the high half.
        let tag = compute(Abi::Arm64, true, false, true, false);
        assert_eq!(tag & 0xffff, (1 << 8) | (1 << 4) | 0b0101);
        assert_eq!(tag & 0xffff_0000, version_bits());
    }

    #[test]
    fn version_bits_track_cargo() {
        let major: u32 = env!("CARGO_PKG_VERSION_MAJOR").parse().unwrap();
        let minor: u32 = env!("CARGO_PKG_VERSION_MINOR").parse().unwrap();
        let patch: u32 = env!("CARGO_PKG_VERSION_PATCH").parse().unwrap();
        let v = version_bits();
        assert_eq!((v >> 28) & 0xf, major);
        assert_eq!((v >> 22) & 0x3f, minor);
        assert_eq!((v >> 16) & 0x3f, patch);
    }
}
