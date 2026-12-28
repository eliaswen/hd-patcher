//! Patching of the native game library (`libg.so`, Hay Day 1.43.150 build 1598).
//!
//! - [`key`]: replaces the embedded server public key (all ABIs).
//! - [`arm64`]: the extra work arm64-v8a needs (integrity-check handling,
//!   local-range filter bypass, bootstrap URL rewrite).
//! - [`armv7`]: the same work for armeabi-v7a (Thumb-2 build; four integrity
//!   tables with two record-address bases; the walks pass natively, no verdict
//!   edits — see `native::armv7`).
//! - [`x86`]: x86 local-range resolver wrapper and bootstrap URL rewrite.
//! - [`regions`]: the delta-form code-range tables the integrity walks read.
//!
//! [`patch_library`] is the single entry point used by the APK repackager.

mod arm64;
mod armv7;
mod key;
mod regions;
mod tag;
mod x86;

use anyhow::Result;

pub use key::parse_key;
#[cfg(test)]
pub(crate) use key::find_sites;

/// SHA-256 of the **key-only, untagged** ARMv7 patch with the reference
/// server key: the output of `key::patch(Abi::ArmV7, .., tag = 0)` alone, with
/// no harden/filter/URL edits and no client tag. Guards against an accidental
/// change to the key-swap encoding. `patch_library` additionally tags the
/// nonce copy (see `Abi::nonce_copy`), so a full default build differs from
/// this; the `armv7.rs` golden test pins this value via a direct tag-0 call.
///
/// ARMv7 is fully solved (R107): with the correct per-table record-address base
/// (T1/T2 resolve against `table.va - 12`, T3/T4 against `table.va`) the
/// integrity walks read the retargeted pristine copies and pass on their own,
/// so no verdict NOPs are shipped. Device-verified on an A33 (SM-A336B): the
/// full `harden` + key-swap + filter + URL build completes the entire login
/// flow (`ClientHello -> ServerHello -> Login -> LoginOk -> PostLoginReady ->
/// OwnHomeData -> EndClientTurn`) and stays running. See `native::armv7`.
#[cfg(test)]
pub(crate) const ARMV7_GOLDEN_KEY_ONLY: &str =
    "8852deac7c433c98096d1d15d9f9c34b7a338f391b50e5d867ac6e010e3a00ed";

/// CPU architecture of a bundled `libg.so`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abi {
    X86,
    Arm64,
    ArmV7,
}

impl Abi {
    /// ABI of an APK entry such as `lib/arm64-v8a/libg.so`.
    pub fn from_entry(name: &str) -> Option<Self> {
        match name {
            "lib/x86/libg.so" => Some(Self::X86),
            "lib/arm64-v8a/libg.so" => Some(Self::Arm64),
            "lib/armeabi-v7a/libg.so" => Some(Self::ArmV7),
            _ => None,
        }
    }

    /// SHA-256 (hex) of the one `libg.so` build this ABI's edits are verified
    /// against; any other library is rejected before anything is written.
    pub fn verified_sha256(self) -> &'static str {
        self.build().0
    }

    /// Index, among the three embedded key copies sorted by address, of the
    /// copy that feeds only nonce derivation (not the X25519 curve). Tagging
    /// writes the derived value there; `None` means the copy is not confirmed
    /// for this ABI and the build is left untagged.
    ///
    /// x86: copies are [recv, hash, send] by address, so the hash copy is 1.
    /// arm64: clusters are [C1 encrypt, C2 hash, C3 decrypt] by address, so 1.
    /// armv7: clusters are [A hash, B, C] by address, so 0 (R113: A alone owns
    /// the nonce global and BLAKE2b path; B and C are the curve copies).
    fn nonce_copy(self) -> Option<usize> {
        match self {
            Self::X86 => Some(1),
            Self::Arm64 => Some(1),
            Self::ArmV7 => Some(0),
        }
    }
}

/// True for any `lib/<abi>/libg.so` entry, supported ABI or not.
pub fn is_libg(name: &str) -> bool {
    name.starts_with("lib/") && name.ends_with("/libg.so")
}

/// Native edits to apply to every supported `libg.so`.
///
/// Login preservation is enabled by default. Always set `key`: its default is all zeros,
/// which is not a usable server key.
#[derive(Debug, Clone)]
pub struct Options {
    /// Replacement server public key (X25519, 32 bytes).
    pub key: [u8; 32],
    pub allow_local_ranges: bool,
    /// Replacement base (`scheme://host[:port]`) for the native bootstrap URL.
    pub bootstrap_url: Option<String>,
    /// Keep the saved login when the server kicks with a kind-9/14 StatusNotice
    /// (all ABIs; on ARM the covering integrity region is copied + retargeted).
    pub keep_login_on_kick: bool,
    #[doc(hidden)]
    pub disable_tagging: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            key: [0; 32],
            allow_local_ranges: false,
            bootstrap_url: None,
            keep_login_on_kick: true,
            disable_tagging: false,
        }
    }
}

/// Patch one library in place and return a human-readable note per edit.
pub fn patch_library(
    abi: Abi,
    name: &str,
    data: &mut Vec<u8>,
    options: &Options,
    side_by_side: bool,
    port: u16,
) -> Result<Vec<String>> {
    let mut notes = Vec::new();

    // Tag the nonce-derivation key copy so a tag-aware server can recover which
    // patch produced this client. ABIs whose hash copy is not yet confirmed
    // (see `Abi::nonce_copy`) stay untagged (tag 0 = the plain key).
    let tag = if !options.disable_tagging && abi.nonce_copy().is_some() {
        tag::compute(
            abi,
            options.allow_local_ranges,
            options.bootstrap_url.is_some(),
            side_by_side,
            options.keep_login_on_kick,
        )
    } else {
        0
    };
    key::patch(abi, data, &options.key, tag)?;
    let extra = match abi {
        Abi::Arm64 => " + C3 decode constant + integrity neutralisation",
        Abi::ArmV7 => " + integrity-table relocation",
        Abi::X86 => "",
    };
    notes.push(format!(
        "{name}: replaced server public key in send, receive and nonce derivation ({abi:?}){extra}"
    ));

    if options.allow_local_ranges {
        match abi {
            Abi::Arm64 => {
                arm64::allow_local_ranges(data)?;
                notes.push(format!(
                    "{name}: bypassed both native private-IPv4 connect filters (0x612448/0x58bc6c)"
                ));
            }
            Abi::ArmV7 => {
                armv7::allow_local_ranges(data)?;
                notes.push(format!(
                    "{name}: bypassed both native private-IPv4 connect filters (0x128700/0x2ffe6a)"
                ));
            }
            Abi::X86 => {
                x86::allow_local_ranges(data)?;
                notes.push(format!(
                    "{name}: wrapped getaddrinfo (0x74e70) to map filtered private-IPv4 \
                     results to IPv6; both integrity-checked connect routines remain pristine"
                ));
            }
        }
    }

    if let Some(base) = &options.bootstrap_url {
        match abi {
            Abi::X86 => {
                x86::patch_bootstrap_url(data, base)?;
                notes.push(format!(
                    "{name}: rewrote the native /env_settings bootstrap URL to {base}"
                ));
            }
            Abi::ArmV7 => {
                armv7::patch_bootstrap_url(data, base)?;
                notes.push(format!(
                    "{name}: rewrote the native /env_settings bootstrap URL to {base} \
                     (plaintext copy in the RX gap; no integrity-region data changed)"
                ));
            }
            Abi::Arm64 => {
                arm64::patch_bootstrap_url(data, base)?;
                notes.push(format!(
                    "{name}: rewrote the native /env_settings bootstrap URL to {base} \
                     (input-derived region copy + checker safe exit; no bundled runtime data)"
                ));
            }
        }
    }

    if options.keep_login_on_kick {
        match abi {
            Abi::X86 => {
                x86::keep_login_on_kick(data)?;
                notes.push(format!(
                    "{name}: kept the saved login on a kind-9/14 kick \
                     (flipped the type-9 dismiss je at 0x500f97; not integrity-checked)"
                ));
            }
            Abi::Arm64 => {
                arm64::keep_login_on_kick(data)?;
                notes.push(format!(
                    "{name}: kept the saved login on a kind-9/14 kick (retargeted the \
                     dismiss-handler region and flipped the type-9 branch at 0x61cae0)"
                ));
            }
            Abi::ArmV7 => {
                armv7::keep_login_on_kick(data)?;
                notes.push(format!(
                    "{name}: kept the saved login on a kind-9/14 kick (retargeted the \
                     dismiss-handler region and flipped the type-9 branch at 0xe6b78)"
                ));
            }
        }
    }

    // The arm64 client ignores the CSV port; rewrite the native port string so
    // --port takes effect (R113). No-op at the native default (9339).
    if abi == Abi::Arm64 && port != 9339 {
        arm64::patch_port(data, port)?;
        notes.push(format!(
            "{name}: rewrote the native game port to {port} \
             (arm64 ignores the CSV port; input-derived region copy + retarget)"
        ));
    }
    Ok(notes)
}

// Little-endian helpers shared by the ABI modules.

fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap())
}

fn put_u16(data: &mut [u8], offset: usize, value: u16) {
    data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn put_u32(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

fn put_u64(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
