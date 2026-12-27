//! Server public-key substitution in `libg.so` (Hay Day 1.43.150 build 1598).
//!
//! The 32-byte X25519 key is embedded three times (client Login encryption,
//! first-response decryption, nonce-hash input) as 16 obfuscated 16-bit limbs:
//! `encoded[i] = rotr16(limb[i], ROTATIONS[i]) ^ limb[i-1]`. The encoded limbs
//! are compile-time constants, so every ABI carries the same 16 values, only
//! in different instructions:
//!
//! - x86: 32-bit immediate operands (`xor r32, imm32` and friends);
//! - arm64-v8a: `MOVZ Wd, #imm16`;
//! - armeabi-v7a: Thumb-2 `MOVW Rd, #imm16` (T3 encoding, 4 bytes, halfword
//!   aligned; the whole library is Thumb code).
//!
//! Sites are located by pattern: each limb's candidates are collected, then
//! grouped into address clusters, and exactly three clusters must each hold
//! every limb exactly once. Any ambiguity aborts before writing. The SHA-256
//! allow-list keeps patching to the build this was verified against.

use std::ops::Range;

use anyhow::{bail, ensure, Result};
use sha2::{Digest, Sha256};

use super::{armv7, arm64, tag, u16_at, Abi};

const ROTATIONS: [u32; 16] = [0, 1, 2, 3, 4, 2, 6, 2, 2, 2, 0, 2, 5, 3, 2, 1];
/// Encoded limbs of Supercell's original server key.
const ORIGINAL: [u16; 16] = [
    0xb0b5, 0x971f, 0x3073, 0x505b, 0x09a3, 0xd02b, 0x27ce, 0x8829, 0x8b70, 0x751e, 0x2685, 0xf6d7,
    0x236e, 0x9cba, 0xef95, 0xd03e,
];
/// Maximum gap between consecutive sites of one key copy.
const CLUSTER_GAP: usize = 0x4000;

impl Abi {
    /// (SHA-256 of the original library, executable segment file range).
    pub(super) fn build(self) -> (&'static str, Range<usize>) {
        match self {
            Self::X86 => (
                "00146c7fbad5a9ba97ee401a29a4d87d045bcebae7ab0f9123ff11e2a80ccd8a",
                0..0xb0d1e8,
            ),
            Self::Arm64 => (
                "cf8d193c080fc21bb1dbfc97d7bbef8f161a1ce6608c06e4ef616d4e00c6175b",
                0..0xa1ac5c,
            ),
            Self::ArmV7 => (
                "eef33e5b0fb6b515befba94fe5e630644e6bfeea85f80e84a5506f23877ac632",
                0..0x61_3340,
            ),
        }
    }

    /// Offsets in `text` whose instruction carries `value`.
    fn candidates(self, text: &[u8], value: u16) -> Vec<usize> {
        match self {
            Self::X86 => {
                // Only `xor r32, imm32`: `35 id` (eax) or `81 /6 id` with a
                // register operand (ModRM 0xf0..=0xf7). Plain value matches
                // elsewhere in .text are data or unrelated immediates.
                let pattern = (value as u32).to_le_bytes();
                text.windows(4)
                    .enumerate()
                    .filter(|(i, w)| {
                        *w == pattern
                            && *i >= 2
                            && (text[i - 1] == 0x35
                                || (text[i - 2] == 0x81 && (0xf0..=0xf7).contains(&text[i - 1])))
                    })
                    .map(|(i, _)| i)
                    .collect()
            }
            Self::Arm64 => text
                .as_chunks::<4>()
                .0
                .iter()
                .enumerate()
                .filter(|(_, w)| {
                    let insn = u32::from_le_bytes(**w);
                    is_movz_w(insn) && (insn >> 5) & 0xffff == value as u32
                })
                .map(|(i, _)| i * 4)
                .collect(),
            // Thumb code: instructions start at even offsets.
            Self::ArmV7 => (0..text.len().saturating_sub(3))
                .step_by(2)
                .filter(|&o| movw_imm16(u16_at(text, o), u16_at(text, o + 2)) == Some(value))
                .collect(),
        }
    }

    fn write(self, data: &mut [u8], offset: usize, value: u16) {
        match self {
            Self::X86 => data[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes()),
            Self::Arm64 => {
                let insn = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
                let patched = (insn & !(0xffff << 5)) | ((value as u32) << 5);
                data[offset..offset + 4].copy_from_slice(&patched.to_le_bytes());
            }
            // Only the imm4, i, imm3 and imm8 fields change; Rd and the
            // opcode bits stay as they are.
            Self::ArmV7 => {
                let hw1 = u16_at(data, offset);
                let hw2 = u16_at(data, offset + 2);
                let hw1 = (hw1 & !0x040f) | (((value >> 11) & 1) << 10) | (value >> 12);
                let hw2 = (hw2 & !0x70ff) | (((value >> 8) & 7) << 12) | (value & 0xff);
                data[offset..offset + 2].copy_from_slice(&hw1.to_le_bytes());
                data[offset + 2..offset + 4].copy_from_slice(&hw2.to_le_bytes());
            }
        }
    }
}

/// `MOVZ Wd, #imm16` with no shift (sf=0, opc=10, hw=00).
fn is_movz_w(insn: u32) -> bool {
    insn & 0xffe0_0000 == 0x5280_0000
}

/// The immediate of a Thumb-2 `MOVW Rd, #imm16` (T3), or `None` for any other
/// halfword pair. Encoding: `hw1 = 0xF240 | i<<10 | imm4`,
/// `hw2 = imm3<<12 | Rd<<8 | imm8` with bit 15 clear.
fn movw_imm16(hw1: u16, hw2: u16) -> Option<u16> {
    if hw1 & 0xFBF0 != 0xF240 || hw2 & 0x8000 != 0 {
        return None;
    }
    Some((hw1 & 0xF) << 12 | ((hw1 >> 10) & 1) << 11 | ((hw2 >> 12) & 7) << 8 | (hw2 & 0xFF))
}

pub fn parse_key(hex: &str) -> Result<[u8; 32]> {
    if hex.len() != 64 || !hex.is_ascii() {
        bail!("server public key must be 64 hexadecimal characters");
    }
    let mut key = [0; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)?;
    }
    // The native field decoder does not mask bit 255 as standard X25519 does.
    if key[31] & 0x80 != 0 {
        bail!("X25519 public key must have its high bit clear");
    }
    Ok(key)
}

fn encode(key: &[u8; 32]) -> [u16; 16] {
    let mut previous = 0u16;
    std::array::from_fn(|i| {
        let limb = u16::from_le_bytes([key[2 * i], key[2 * i + 1]]);
        let encoded = limb.rotate_right(ROTATIONS[i]) ^ previous;
        previous = limb;
        encoded
    })
}

/// The three key copies: `sites[copy][limb]` file offsets.
pub fn find_sites(abi: Abi, data: &[u8]) -> Result<[[usize; 16]; 3]> {
    let (_, text) = abi.build();
    ensure!(
        data.len() >= text.end,
        "library shorter than its text segment"
    );
    let text = &data[text];
    let mut all: Vec<(usize, usize)> = Vec::new();
    for (limb, value) in ORIGINAL.into_iter().enumerate() {
        all.extend(abi.candidates(text, value).into_iter().map(|o| (o, limb)));
    }
    all.sort_unstable();
    let mut clusters: Vec<Vec<(usize, usize)>> = Vec::new();
    for hit in all {
        match clusters.last_mut() {
            Some(c) if hit.0 - c.last().unwrap().0 <= CLUSTER_GAP => c.push(hit),
            _ => clusters.push(vec![hit]),
        }
    }
    let mut copies = Vec::new();
    for cluster in clusters {
        let mut sites = [None; 16];
        for &(offset, limb) in &cluster {
            sites[limb] = Some(match sites[limb] {
                None => offset,
                Some(_) => bail!("ambiguous key limb {limb} near {offset:#x}"),
            });
        }
        if sites.iter().all(Option::is_some) {
            ensure!(
                cluster.len() == 16,
                "extra key-like constants near {:#x}",
                cluster[0].0
            );
            copies.push(sites.map(Option::unwrap));
        }
    }
    ensure!(
        copies.len() == 3,
        "expected 3 embedded key copies, found {}",
        copies.len()
    );
    Ok([copies[0], copies[1], copies[2]])
}

/// C3 decodes slot 2 of the peer public key as
/// `rol16(0xffff - (previous ^ C), 2)` rather than `rol16(previous ^ encoded, 2)`
/// (its `MOVZ` there is a decoy that a following `orr` cancels).  The plain
/// limb patch leaves `C` at the complement of the *original* limb, so C3 would
/// decode a different peer key than C1/C2.  Solving the expression for the
/// wanted limb shows the constant must be `!encoded[2]`.
const C3_DECODE_CONSTANT: usize = 0x69_3adc;
const C3_DECODE_PRISTINE: u32 = 0x5299_f18a; // mov w10, #0xcf8c

pub fn patch(abi: Abi, data: &mut Vec<u8>, key: &[u8; 32], tag: u32) -> Result<()> {
    let (sha, _) = abi.build();
    let digest: String = Sha256::digest(&*data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if digest != sha {
        bail!("unsupported {abi:?} libg.so SHA-256 {digest}; only the original 1.43.150 build 1598 is supported");
    }
    let sites = find_sites(abi, data)?;
    let encoded = encode(key);
    // The nonce-derivation copy (not the curve copies) carries the tag. With
    // tag 0, `tagged == key`, so the output is byte-identical to the untagged
    // key swap. The arm64 C3 decode constant below uses `encoded` (the plain
    // key), and C3 is a curve copy, so tagging the hash copy leaves it correct.
    let nonce_idx = abi.nonce_copy();
    let encoded_nonce = encode(&tag::transform(key, tag));
    // The arm64 and ARMv7 clients hash the patched regions at login; make the
    // checker read pristine copies instead.  This must see the original bytes,
    // so it runs before any write below.
    if abi == Abi::ArmV7 {
        armv7::harden(data)?;
    }
    if abi == Abi::Arm64 {
        arm64::harden(data)?;
        ensure!(
            u32::from_le_bytes(
                data[C3_DECODE_CONSTANT..C3_DECODE_CONSTANT + 4]
                    .try_into()
                    .unwrap()
            ) == C3_DECODE_PRISTINE,
            "unexpected C3 decode constant at {C3_DECODE_CONSTANT:#x}"
        );
    }
    for (copy_index, copy) in sites.into_iter().enumerate() {
        let limbs = if Some(copy_index) == nonce_idx {
            &encoded_nonce
        } else {
            &encoded
        };
        for (limb, offset) in copy.into_iter().enumerate() {
            abi.write(data, offset, limbs[limb]);
        }
    }
    // ARMv7 needs no complement constant: its slot 2 is consumed plainly (the
    // `MOVW #0x3073` feeds `eors` and then a rotate-left-by-2), and no `0xcf8c`
    // decoy exists in the library (analysis/r94-armv7-key-sites.md, "idx2").
    if abi == Abi::Arm64 {
        abi.write(data, C3_DECODE_CONSTANT, !encoded[2]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGINAL_KEY: &str = "b5b0544f9dfc356666f934a5a0be24da51453cc1b9e7b845ccdab2339f704341";

    #[test]
    fn key_encoding_recovers_original_immediates() {
        assert_eq!(encode(&parse_key(ORIGINAL_KEY).unwrap()), ORIGINAL);
    }

    #[test]
    fn rejects_unsupported_binary_without_writing() {
        for abi in [Abi::X86, Abi::Arm64, Abi::ArmV7] {
            let mut data = vec![0x42; 64];
            let before = data.clone();
            assert!(patch(abi, &mut data, &[1; 32], 0).is_err());
            assert_eq!(data, before);
        }
        assert!(parse_key("bad").is_err());
        assert!(parse_key(&"ff".repeat(32)).is_err());
        assert_eq!(Abi::from_entry("lib/armeabi-v7a/libg.so"), Some(Abi::ArmV7));
    }

    /// Synthetic Thumb text: three copies of 16 MOVW instructions plus noise.
    /// Only the MOVW form is a candidate; MOVT and a MOVW with bit 15 of the
    /// second halfword set are not.
    #[test]
    fn thumb_movw_pattern_finds_and_rewrites_three_copies() {
        let mut text = vec![0u8; 0x30000];
        let mut put = |offset: usize, hw1: u16, hw2: u16| {
            text[offset..offset + 2].copy_from_slice(&hw1.to_le_bytes());
            text[offset + 2..offset + 4].copy_from_slice(&hw2.to_le_bytes());
        };
        // MOVW Rd, #imm16: hw1 = 0xF240 | i<<10 | imm4; hw2 = imm3<<12 | Rd<<8 | imm8.
        let movw = |value: u16, rd: u16| {
            let hw1 = 0xF240 | ((value >> 11) & 1) << 10 | (value >> 12);
            let hw2 = ((value >> 8) & 7) << 12 | rd << 8 | (value & 0xff);
            (hw1, hw2)
        };
        for (copy, base) in [0x1000usize, 0x10000, 0x20000].into_iter().enumerate() {
            for (limb, value) in ORIGINAL.into_iter().enumerate() {
                let (hw1, hw2) = movw(value, (copy as u16 + limb as u16) % 13);
                put(base + limb * 0x40, hw1, hw2);
            }
        }
        // A MOVT carrying a limb value, and a MOVW-shaped pair with bit 15 set.
        let (hw1, hw2) = movw(ORIGINAL[0], 3);
        put(0x8000, hw1 | 0x0010, hw2);
        put(0x8010, hw1, hw2 | 0x8000);
        let abi = Abi::ArmV7;
        let mut sites = Vec::new();
        for (limb, v) in ORIGINAL.into_iter().enumerate() {
            sites.extend(abi.candidates(&text, v).into_iter().map(|o| (o, limb)));
        }
        assert_eq!(sites.len(), 48);
        let mut data = text.clone();
        let encoded = encode(&[0x11; 32]);
        for &(offset, limb) in &sites {
            abi.write(&mut data, offset, encoded[limb]);
            let hw1 = u16_at(&data, offset);
            let hw2 = u16_at(&data, offset + 2);
            assert_eq!(movw_imm16(hw1, hw2), Some(encoded[limb]));
            // Rd and the MOVW opcode are preserved.
            let (old1, old2) = (u16_at(&text, offset), u16_at(&text, offset + 2));
            assert_eq!(hw1 & 0xFBF0, old1 & 0xFBF0);
            assert_eq!(hw2 & 0x0F00, old2 & 0x0F00);
        }
    }

    /// Every immediate survives a write: only the four MOVW immediate fields
    /// change, and Rd and the opcode bits are kept.
    #[test]
    fn movw_write_round_trips_every_immediate() {
        for value in 0..=u16::MAX {
            let mut data = vec![0u8; 4];
            data[0..2].copy_from_slice(&(0xF240u16 | 0x0400 | 0x000f).to_le_bytes());
            data[2..4].copy_from_slice(&(0x7000u16 | 0x0500 | 0x00ff).to_le_bytes());
            Abi::ArmV7.write(&mut data, 0, value);
            assert_eq!(movw_imm16(u16_at(&data, 0), u16_at(&data, 2)), Some(value));
            assert_eq!(u16_at(&data, 2) & 0x0f00, 0x0500, "Rd must be kept");
            assert_eq!(u16_at(&data, 0) & 0xFBF0, 0xF240);
        }
    }

    /// Synthetic arm64 text: three copies of 16 MOVZ instructions plus noise.
    #[test]
    fn arm64_pattern_finds_and_rewrites_three_copies() {
        let mut text = vec![0u8; 0x30000];
        let mut put = |offset: usize, insn: u32| {
            text[offset..offset + 4].copy_from_slice(&insn.to_le_bytes())
        };
        for (copy, base) in [0x1000usize, 0x10000, 0x20000].into_iter().enumerate() {
            for (limb, value) in ORIGINAL.into_iter().enumerate() {
                put(
                    base + limb * 0x40,
                    0x5280_0000 | (value as u32) << 5 | ((copy as u32 + limb as u32) % 31),
                );
            }
        }
        // A MOVK carrying a limb value is not a candidate.
        put(0x8000, 0x7280_0000 | (ORIGINAL[0] as u32) << 5);
        let mut data = text.clone();
        let abi = Abi::Arm64;
        let sites = {
            // find_sites uses the real build's text range; exercise the core.
            let mut all = Vec::new();
            for (limb, v) in ORIGINAL.into_iter().enumerate() {
                all.extend(abi.candidates(&text, v).into_iter().map(|o| (o, limb)));
            }
            all
        };
        assert_eq!(sites.len(), 48);
        let key = [0x11; 32];
        let encoded = encode(&key);
        for &(offset, limb) in &sites {
            abi.write(&mut data, offset, encoded[limb]);
            let insn = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
            assert!(is_movz_w(insn));
            assert_eq!((insn >> 5) & 0xffff, encoded[limb] as u32);
            // Destination register preserved.
            let before = u32::from_le_bytes(text[offset..offset + 4].try_into().unwrap());
            assert_eq!(insn & 0x1f, before & 0x1f);
        }
    }

    /// Tagging writes the derived nonce value to the hash copy only; the two
    /// curve copies keep the plain key. Needs the real x86 library.
    #[test]
    fn tagging_writes_derived_value_to_hash_copy_only() {
        let Some(mut data) = std::env::var_os("HD_X86_LIBG").and_then(|p| std::fs::read(p).ok())
        else {
            return;
        };
        let abi = Abi::X86;
        let sites = find_sites(abi, &data).unwrap();
        let hash_copy = abi.nonce_copy().unwrap();
        let key = parse_key(ORIGINAL_KEY).unwrap();
        let tag = tag::compute(abi, true, true, true, true);
        assert_ne!(tag, 0);
        patch(abi, &mut data, &key, tag).unwrap();

        let plain = encode(&key);
        let tagged = encode(&tag::transform(&key, tag));
        assert_ne!(plain, tagged);
        for (copy_index, copy) in sites.iter().enumerate() {
            let expected = if copy_index == hash_copy { &tagged } else { &plain };
            for (limb, &offset) in copy.iter().enumerate() {
                // x86 writes the limb as a 32-bit immediate (low 16 bits used).
                assert_eq!(
                    u16_at(&data, offset),
                    expected[limb],
                    "copy {copy_index} limb {limb}"
                );
            }
        }
    }

    /// Against the real libraries when present (set HD_X86_LIBG / HD_ARM64_LIBG).
    #[test]
    fn real_libraries_match_known_sites() {
        let x86 = std::env::var_os("HD_X86_LIBG");
        if let Some(data) = x86.and_then(|p| std::fs::read(p).ok()) {
            let sites = find_sites(Abi::X86, &data).unwrap();
            // Hand-verified operand table from the original x86 patch.
            let recv = [
                0x24c0e8, 0x24c531, 0x24df7b, 0x24efb0, 0x24bbfe, 0x24ec69, 0x24f60d, 0x24e83a,
                0x24b6ec, 0x24f42c, 0x24bf19, 0x24e462, 0x24dd12, 0x24eb3f, 0x24bd70, 0x24ebd9,
            ];
            let hash = [
                0x383c7f, 0x384004, 0x382106, 0x3852a3, 0x3861c8, 0x381cd6, 0x382dc8, 0x383443,
                0x3865e8, 0x383ba8, 0x384b41, 0x38573a, 0x384cef, 0x386aac, 0x38379c, 0x386e87,
            ];
            let send = [
                0x4d983f, 0x4d8946, 0x4dac4f, 0x4dd9db, 0x4dd0a0, 0x4dd56e, 0x4d8ef4, 0x4dd3bf,
                0x4dc1c7, 0x4dcb82, 0x4dc872, 0x4d94c9, 0x4db4a5, 0x4db176, 0x4db418, 0x4deb64,
            ];
            assert_eq!(sites, [recv, hash, send]);
        }
        if let Ok(path) = std::env::var("HD_ARM64_LIBG") {
            let mut data = std::fs::read(path).unwrap();
            let sites = find_sites(Abi::Arm64, &data).unwrap();
            assert_eq!(sites.iter().flatten().count(), 48);
            patch(Abi::Arm64, &mut data, &[0x22; 32], 0).unwrap();
            assert!(
                find_sites(Abi::Arm64, &data).is_err(),
                "original limbs must be gone"
            );
        }
        if let Ok(path) = std::env::var("HD_ARMV7_LIBG") {
            let mut data = std::fs::read(path).unwrap();
            let sites = find_sites(Abi::ArmV7, &data).unwrap();
            // Hand-verified MOVW table (analysis/r94-armv7-key-sites.md).
            // Copy order is ascending address: clusters A, B, C; limb order 0..15.
            let expected = [
                [
                    0x25f6d6, 0x25f3e2, 0x25f2be, 0x25e808, 0x25f24e, 0x25f8de, 0x25f1d0, 0x25f548,
                    0x25f086, 0x25ef46, 0x25f790, 0x25eef6, 0x25ee70, 0x25edc0, 0x25ecae, 0x25eafe,
                ],
                [
                    0x2837ba, 0x280866, 0x28349e, 0x2831c2, 0x282eea, 0x282e7c, 0x282e16, 0x280f0a,
                    0x281130, 0x282b0a, 0x27feac, 0x282a9c, 0x282a3c, 0x28276a, 0x282494, 0x281890,
                ],
                [
                    0x4ba9b2, 0x4ba72a, 0x4b93a2, 0x4bb7ac, 0x4bb5c4, 0x4ba668, 0x4bb706, 0x4b8ef0,
                    0x4ba404, 0x4ba360, 0x4ba244, 0x4b8f98, 0x4b84a6, 0x4b9fd0, 0x4b82f0, 0x4b818a,
                ],
            ];
            assert_eq!(sites, expected.map(|copy| copy.map(|o| o as usize)));
            patch(Abi::ArmV7, &mut data, &[0x22; 32], 0).unwrap();
            assert!(
                find_sites(Abi::ArmV7, &data).is_err(),
                "original limbs must be gone"
            );
        }
    }
}
