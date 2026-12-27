//! ARM64 integrity-checker neutralisation for a key-substituted `libg.so`.
//!
//! Replacing the embedded server key rewrites instructions inside three code
//! regions the client verifies at login.  Two paths matter:
//!
//! - a code-byte pass that walks a region table and hashes every covered
//!   region (Layer 1/3), and
//! - a verdict trampoline at `0x625380` (Layer 2) that closes the socket when
//!   the walk reports a mismatch.
//!
//! The verified arrangement makes both reads byte-identical to the pristine
//! image without touching the original functions:
//!
//! 1. Copies of the *pristine* C1/C2/C3 functions are appended beyond `.bss`
//!    at 16-byte aligned offsets: file `0xe57710` (8508 B), `0xe59850`
//!    (7528 B), `0xe5b5b8` (8352 B); VA = file + 0x10000 because the RW
//!    `PT_LOAD` is mapped at a 0x10000 file/VA delta.
//! 2. `PT_LOAD[1]` is extended to cover the copies
//!    (`p_filesz = p_memsz = 0x4426f0`), and every file byte that now maps
//!    into the `.bss` VA range is zeroed so `.bss` stays zero-initialised
//!    (`.comment`, the old `.shstrtab`, the old section-header table, the
//!    zero padding up to the first copy).
//! 3. The section-header table and `.shstrtab` are relocated past the copies
//!    (`e_shoff = 0xe5d658`) so the ELF stays well-formed for tools.
//! 4. The `b.lt` at `0x625380` is replaced by a `nop` so the walk verdict is
//!    never acted on.
//! 5. The three region-table records covering C1/C2/C3 are retargeted at the
//!    copy VAs with the delta-chain fixup: `a_i' = a_{i-1} + b_{i-1} + c_{i-1}
//!    + D`, `b_i' = a_i' + b_{i-1} - len_i`, `c_i'` chosen so `x454` is
//!    preserved, and the change is propagated through every following record
//!    up to the `len == 0` terminator.  The walk then reports the original
//!    address, length and `x454` selector for every record.
//!
//! Every step re-reads the pristine bytes and aborts if they are not the ones
//! this build expects.
use anyhow::{bail, ensure, Result};

use super::regions::{retarget, walk};
use super::{put_u32, put_u64, u32_at, u64_at};

/// RW `PT_LOAD`: file/VA delta of the segment the copies belong to.
const RW_DELTA: usize = 0x10000;
/// Region table: VA base, file offset and record count (last record ends the walk).
const TABLE_VA: u64 = 0xbf_8110;
const TABLE_OFF: usize = 0xbe_8110;
const TABLE_RECORDS: usize = 73_829;
/// Function copies: (source VA, length, copy VA).  The RX `PT_LOAD` has
/// file offset == VA, so the source VA doubles as a file offset.
const COPIES: [(usize, usize, u64); 3] = [
    (0x22_d60c, 8508, 0xe6_7710), // C1: login encryption
    (0x39_b174, 7528, 0xe6_9850), // C2: nonce derivation
    (0x69_211c, 8352, 0xe6_b5b8), // C3: first-response decryption
];
/// Region-table record covering each copy.
const RECORD_C3: usize = 9_569;
const RECORD_C2: usize = 56_226;
const RECORD_C1: usize = 65_308;
/// File ranges that map into `.bss` once `PT_LOAD[1]` is extended and are
/// non-zero in the pristine file (`.comment`, then `.shstrtab` plus the old
/// section-header table).  The gap in between is already zero padding.
const BSS_MAPPED_NONZERO: [(usize, usize); 2] = [(0xe3_0dd8, 0x78), (0xe4_a468, 0x730)];
/// Zero padding up to the first appended copy.
const PAD_RANGE: (usize, usize) = (0xe4_ab98, 0xe5_7710);
/// Old section-header table and `.shstrtab` (source of the relocated copies).
const SHDR_OLD: usize = 0xe4_a558;
const SHSTRTAB_OLD: usize = 0xe4_a468;
const SHSTRTAB_LEN: usize = 239;
/// Program header 1 lives at 0x78; `p_filesz`/`p_memsz` at +0x20/+0x28.
const PH1_FILESZ: usize = 0x98;
const PH1_MEMSZ: usize = 0xa0;
const SEGMENT_END: u64 = 0x44_26f0;
/// Relocated section-header table and `.shstrtab` (past the copies).
const SHDR_OFF: usize = 0xe5_d658;
const SHDR_COUNT: usize = 25;
const SHSTRTAB_INDEX: usize = 24;
const E_SHOFF: usize = 0x28;
/// Verdict trampoline: `b.lt` (pristine) -> `nop`.
const LAYER2_TRAMPOLINE: usize = 0x62_5380;
const TRAMPOLINE_PRISTINE: u32 = 0x5400_00ab;
const TRAMPOLINE_NOP: u32 = 0xd503_201f;

/// Game TCP connect paths that filter private IPv4 peer addresses.
///
/// The client has two structurally similar resolve-and-connect routines.  Each
/// rejects 10/8, 127/8, 172.0-31.x and 192.168/16 before `socket()`; the record
/// is the single region-table entry covering the whole function.
///
/// For each entry, the filter instruction is replaced by an unconditional
/// branch to the function's `socket()` block, after its sockaddr argument has
/// been loaded.  A pristine copy of the function is appended in the RW segment
/// and the covering region record is retargeted at it, so the integrity VM
/// still reads the original bytes.
struct RangeBypass {
    function: usize,
    len: usize,
    record: usize,
    filter: usize,
    pristine: u32,
    bypass: u32,
}

const RANGE_BYPASSES: [RangeBypass; 2] = [
    RangeBypass {
        // Self-contained resolver+connect used by the connection helpers.
        function: 0x61_21fc,
        len: 0x470,
        record: 41_345,
        filter: 0x61_2448,
        pristine: 0x7102_b13f, // cmp w9, #0xac
        bypass: 0x1400_000e,   // b 0x612480 (socket/connect block)
    },
    RangeBypass {
        // Resolve-and-connect routine fed by the configured server address.
        function: 0x58_bbf8,
        len: 0x464,
        record: 19_651,
        filter: 0x58_bc6c,
        pristine: 0x7100_293f, // cmp w9, #0xa
        bypass: 0x1400_000c,   // b 0x58bc9c (socket/connect block)
    },
];
/// VA of the RW `PT_LOAD` (`p_vaddr`), used to extend it over appended copies.
const RW_SEGMENT_VA: u64 = 0xa2_af68;

// --- native game TCP port (R113) --------------------------------------------
//
// The arm64 client ignores the CSV `Port` column (its parser is behind a stub
// that returns 0) and connects to the port named by an encrypted `.data`
// string "9339" at VA 0xaaf4ce, assigned by the world constructor 0x3b8878 via
// two `adrp x1, 0xaaf000 ; add x1, x1, #0x4ce` loads at 0x3b892c and 0x3b898c.
// To honour `--port`, a plaintext "<port>\0" is appended in the RW segment and
// both loads are repointed at it. Those two instructions live inside region
// record 51056 (function 0x3b8878, len 0x1e4), so a pristine copy of the
// function is appended and the record retargeted first, exactly like
// `allow_local_ranges`.
const PORT_CTOR_FUNC: usize = 0x3b_8878;
const PORT_CTOR_LEN: usize = 0x1e4;
const PORT_CTOR_RECORD: usize = 51_056;
/// The two `adrp x1 / add x1, x1, #imm` load sites (both on page 0x3b8000).
const PORT_LOAD_SITES: [usize; 2] = [0x3b_892c, 0x3b_898c];
const PORT_ADRP_PRISTINE: u32 = 0xf000_37a1; // adrp x1, 0xaaf000
const PORT_ADD_PRISTINE: u32 = 0x9113_3821; // add x1, x1, #0x4ce
/// The native default the client already uses; `--port 9339` needs no edit.
const NATIVE_DEFAULT_PORT: u16 = 9339;

fn adrp_x1(pc: u64, target: u64) -> u32 {
    let imm21 = (((target >> 12) as i64 - (pc >> 12) as i64) as u64) & 0x1f_ffff;
    0x9000_0001 | (((imm21 & 3) as u32) << 29) | ((((imm21 >> 2) & 0x7_ffff) as u32) << 5)
}

fn add_x1_lo(target: u64) -> u32 {
    0x9100_0021 | (((target & 0xfff) as u32) << 10)
}

/// Rewrite the native game TCP port on an already hardened ARM64 image so the
/// configured `--port` takes effect. A no-op for the native default (9339).
/// Must run after [`harden`] (its appended copy uses the extended `PT_LOAD`).
pub fn patch_port(data: &mut Vec<u8>, port: u16) -> Result<()> {
    if port == NATIVE_DEFAULT_PORT {
        return Ok(());
    }
    ensure!(
        u64_at(data, PH1_FILESZ) >= SEGMENT_END,
        "port rewrite requires the hardened ARM64 layout"
    );
    for &site in &PORT_LOAD_SITES {
        ensure!(
            u32_at(data, site) == PORT_ADRP_PRISTINE
                && u32_at(data, site + 4) == PORT_ADD_PRISTINE,
            "unexpected port load instructions at {site:#x}"
        );
    }

    // Keep the pristine function bytes (including the two loads to patch), then
    // append the copy and the plaintext port string at 16-byte aligned offsets.
    let func = data[PORT_CTOR_FUNC..PORT_CTOR_FUNC + PORT_CTOR_LEN].to_vec();
    let copy_off = (data.len() + 15) & !15;
    let str_off = (copy_off + PORT_CTOR_LEN + 15) & !15;
    let port_str = format!("{port}\0");
    let final_end = str_off + port_str.len();
    data.resize(final_end, 0);
    data[copy_off..copy_off + PORT_CTOR_LEN].copy_from_slice(&func);
    data[str_off..str_off + port_str.len()].copy_from_slice(port_str.as_bytes());
    let copy_va = copy_off as u64 + RW_DELTA as u64;
    let str_va = str_off as u64 + RW_DELTA as u64;

    // Extend the RW segment over the appends so the integrity walk reads them.
    let segment_size = final_end as u64 + RW_DELTA as u64 - RW_SEGMENT_VA;
    put_u64(data, PH1_FILESZ, segment_size);
    put_u64(data, PH1_MEMSZ, segment_size);

    // Retarget the covering record at the pristine function copy.
    ensure!(
        TABLE_OFF + TABLE_RECORDS * 12 <= data.len(),
        "region table out of range"
    );
    let records: Vec<(u32, u32, u32)> = (0..TABLE_RECORDS)
        .map(|i| {
            let o = TABLE_OFF + i * 12;
            (u32_at(data, o), u32_at(data, o + 4), u32_at(data, o + 8))
        })
        .collect();
    let (original, terminator) = walk(&records)?;
    ensure!(
        terminator == TABLE_RECORDS - 1,
        "unexpected region table terminator {terminator}"
    );
    let orig = original[PORT_CTOR_RECORD - 1];
    let addr = TABLE_VA as i64 + orig.delta as i32 as i64;
    ensure!(
        addr == PORT_CTOR_FUNC as i64 && orig.len as usize == PORT_CTOR_LEN,
        "region record {PORT_CTOR_RECORD} does not cover the port constructor"
    );
    let mut patched = records.clone();
    retarget(&mut patched, &original, TABLE_VA, PORT_CTOR_RECORD, copy_va)?;
    let (after, term_after) = walk(&patched)?;
    ensure!(term_after == terminator, "walk length changed");
    for (i, (old, new)) in original.iter().zip(&after).enumerate() {
        let index = i + 1;
        if index == PORT_CTOR_RECORD {
            ensure!(
                TABLE_VA + new.delta as u64 == copy_va,
                "port record was not retargeted"
            );
            ensure!(
                new.len == old.len && new.x454 == old.x454,
                "port record length/selector changed"
            );
        } else {
            ensure!(new == old, "record {index} changed unexpectedly");
        }
    }
    for (i, (old, new)) in records.iter().zip(&patched).enumerate() {
        if old != new {
            let o = TABLE_OFF + i * 12;
            put_u32(data, o, new.0);
            put_u32(data, o + 4, new.1);
            put_u32(data, o + 8, new.2);
        }
    }

    // Only now repoint the loads; the integrity walk still reads the copy.
    for &site in &PORT_LOAD_SITES {
        put_u32(data, site, adrp_x1(site as u64, str_va));
        put_u32(data, site + 4, add_x1_lo(str_va));
    }
    Ok(())
}

// --- keep the saved login on a kind-9/14 kick (R114) ------------------------
//
// The native dialog-dismiss handler `0x61ca30` dispatches by dialog type via a
// jump table at `0x86b974`. The type-9 arm (and type-14 button 1) at `0x61cad8`
// first calls the Supercell ID manager logout (manager slot +0x58 -> `0x18f31c`
// -> `0x2e9464`; with no stored guest pass `0x3c9008` zeroes the account id and
// token and `0x304c60` saves them through the `higher`/`lower`/`passToken`
// keys), then restarts. The plain-restart arm is `0x61ca88`. At `0x61cae0` a
// `cbz x0, 0x61ca88` already takes the restart path when the manager pointer is
// null; forcing it to an unconditional `b 0x61ca88` makes every dismissal
// restart and never log out, so a guest client keeps its login on a kind-9/14
// kick.
//
// Unlike x86's uncovered site, `0x61cae0` is INSIDE integrity region record
// 23350 (function `0x61ca30`, len `0xf0`), so a bare in-place edit would be
// detected by the walk. Exactly like [`patch_port`]/[`allow_local_ranges`], a
// pristine copy of the covering region is appended, record 23350 is retargeted
// at it, and only then is the branch flipped (analysis
// `r114-arm64-kind9-site.md`; coverage lead-verified against the region table).
const KIND9_REGION: usize = 0x61_ca30;
const KIND9_REGION_LEN: usize = 0xf0;
const KIND9_RECORD: usize = 23_350;
const KIND9_SITE: usize = 0x61_cae0;
const KIND9_CBZ_PRISTINE: u32 = 0xb4ff_fd40; // cbz x0, 0x61ca88
const KIND9_B_RESTART: u32 = 0x17ff_ffea; // b 0x61ca88

/// Keep the saved login when the server kicks with a kind-9/14 StatusNotice.
/// Must run after [`harden`] (its appended copy uses the extended `PT_LOAD`).
pub fn keep_login_on_kick(data: &mut Vec<u8>) -> Result<()> {
    ensure!(
        u64_at(data, PH1_FILESZ) >= SEGMENT_END,
        "kind-9 login fix requires the hardened ARM64 layout"
    );
    ensure!(
        u32_at(data, KIND9_SITE) == KIND9_CBZ_PRISTINE,
        "unexpected ARM64 dialog-dismiss branch at {KIND9_SITE:#x}"
    );

    // Keep the pristine covering-region bytes (incl. the branch to flip), then
    // append the copy at a 16-byte aligned offset past the existing appends.
    let region = data[KIND9_REGION..KIND9_REGION + KIND9_REGION_LEN].to_vec();
    let copy_off = (data.len() + 15) & !15;
    let final_end = copy_off + KIND9_REGION_LEN;
    data.resize(final_end, 0);
    data[copy_off..final_end].copy_from_slice(&region);
    let copy_va = copy_off as u64 + RW_DELTA as u64;

    // Extend the RW segment over the append so the integrity walk reads it.
    let segment_size = final_end as u64 + RW_DELTA as u64 - RW_SEGMENT_VA;
    put_u64(data, PH1_FILESZ, segment_size);
    put_u64(data, PH1_MEMSZ, segment_size);

    // Retarget the covering record at the pristine copy.
    ensure!(
        TABLE_OFF + TABLE_RECORDS * 12 <= data.len(),
        "region table out of range"
    );
    let records: Vec<(u32, u32, u32)> = (0..TABLE_RECORDS)
        .map(|i| {
            let o = TABLE_OFF + i * 12;
            (u32_at(data, o), u32_at(data, o + 4), u32_at(data, o + 8))
        })
        .collect();
    let (original, terminator) = walk(&records)?;
    ensure!(
        terminator == TABLE_RECORDS - 1,
        "unexpected region table terminator {terminator}"
    );
    let orig = original[KIND9_RECORD - 1];
    let addr = TABLE_VA as i64 + orig.delta as i32 as i64;
    ensure!(
        addr == KIND9_REGION as i64 && orig.len as usize == KIND9_REGION_LEN,
        "region record {KIND9_RECORD} does not cover the dismiss handler"
    );
    let mut patched = records.clone();
    retarget(&mut patched, &original, TABLE_VA, KIND9_RECORD, copy_va)?;
    let (after, term_after) = walk(&patched)?;
    ensure!(term_after == terminator, "walk length changed");
    for (i, (old, new)) in original.iter().zip(&after).enumerate() {
        let index = i + 1;
        if index == KIND9_RECORD {
            ensure!(
                TABLE_VA + new.delta as u64 == copy_va,
                "kind-9 record was not retargeted"
            );
            ensure!(
                new.len == old.len && new.x454 == old.x454,
                "kind-9 record length/selector changed"
            );
        } else {
            ensure!(new == old, "record {index} changed unexpectedly");
        }
    }
    for (i, (old, new)) in records.iter().zip(&patched).enumerate() {
        if old != new {
            let o = TABLE_OFF + i * 12;
            put_u32(data, o, new.0);
            put_u32(data, o + 4, new.1);
            put_u32(data, o + 8, new.2);
        }
    }

    // Only now flip the live branch; every integrity read still sees the copy.
    put_u32(data, KIND9_SITE, KIND9_B_RESTART);
    Ok(())
}

/// Apply the verified ARM64 neutralisation in place.  Must run on the
/// *pristine* library (the caller has already validated its SHA-256).
pub fn harden(data: &mut Vec<u8>) -> Result<()> {
    ensure!(
        data.len() >= 0xe4_ab98,
        "library shorter than its original image"
    );
    // The copies sit after the relocated section headers + `.shstrtab`.
    let end = SHDR_OFF + SHDR_COUNT * 64 + SHSTRTAB_LEN;

    // Capture everything sourced from the pristine image before any write.
    ensure!(
        u64_at(data, E_SHOFF) == SHDR_OLD as u64,
        "unexpected e_shoff"
    );
    let shstrtab = data[SHSTRTAB_OLD..SHSTRTAB_OLD + SHSTRTAB_LEN].to_vec();
    let mut shdrs = data[SHDR_OLD..SHDR_OLD + SHDR_COUNT * 64].to_vec();
    let mut copies: Vec<(usize, u64, Vec<u8>)> = Vec::with_capacity(COPIES.len());
    for &(source, len, copy_va) in &COPIES {
        ensure!(source + len <= end, "copy source out of range");
        copies.push((len, copy_va, data[source..source + len].to_vec()));
    }

    // --- 1. extend the image and append the pristine copies ---------------
    data.resize(end, 0);
    for (len, copy_va, copy) in &copies {
        let target = *copy_va as usize - RW_DELTA;
        ensure!(target + len <= end, "copy target out of range");
        data[target..target + len].copy_from_slice(copy);
    }

    // --- 2. zero every file byte that will map into `.bss` ----------------
    for &(offset, len) in &BSS_MAPPED_NONZERO {
        data[offset..offset + len].fill(0);
    }
    data[PAD_RANGE.0..PAD_RANGE.1].fill(0);

    // --- 3. relocate the section headers and `.shstrtab` ------------------
    let shstrtab_off = SHDR_OFF + SHDR_COUNT * 64;
    put_u64(&mut shdrs, SHSTRTAB_INDEX * 64 + 0x18, shstrtab_off as u64);
    data[SHDR_OFF..SHDR_OFF + shdrs.len()].copy_from_slice(&shdrs);
    data[shstrtab_off..shstrtab_off + SHSTRTAB_LEN].copy_from_slice(&shstrtab);
    put_u64(data, E_SHOFF, SHDR_OFF as u64);

    // --- 2b. extend PT_LOAD[1] over the copies ----------------------------
    ensure!(
        u64_at(data, PH1_FILESZ) == 0x41_5e70 && u64_at(data, PH1_MEMSZ) == 0x43_c7a0,
        "unexpected PT_LOAD[1] size fields"
    );
    put_u64(data, PH1_FILESZ, SEGMENT_END);
    put_u64(data, PH1_MEMSZ, SEGMENT_END);

    // --- 4. disarm the verdict trampoline ---------------------------------
    ensure!(
        u32_at(data, LAYER2_TRAMPOLINE) == TRAMPOLINE_PRISTINE,
        "unexpected bytes at the Layer-2 trampoline"
    );
    put_u32(data, LAYER2_TRAMPOLINE, TRAMPOLINE_NOP);

    // --- 5. retarget the C1/C2/C3 region records --------------------------
    ensure!(
        TABLE_OFF + TABLE_RECORDS * 12 <= data.len(),
        "region table out of range"
    );
    let records: Vec<(u32, u32, u32)> = (0..TABLE_RECORDS)
        .map(|i| {
            let o = TABLE_OFF + i * 12;
            (u32_at(data, o), u32_at(data, o + 4), u32_at(data, o + 8))
        })
        .collect();
    let (original, terminator) = walk(&records)?;
    ensure!(
        terminator == TABLE_RECORDS - 1,
        "unexpected region table terminator {terminator}"
    );
    // The walk must describe the pristine functions at the expected records.
    for &(record, copy_index) in &[(RECORD_C3, 2usize), (RECORD_C2, 1), (RECORD_C1, 0)] {
        let (source, len, _) = COPIES[copy_index];
        let orig = original[record - 1];
        ensure!(
            orig.len as usize == len,
            "region record {record} length {} != {len}",
            orig.len
        );
        // Addresses below the table base carry a negative delta.
        let addr = TABLE_VA as i64 + orig.delta as i32 as i64;
        ensure!(
            addr == source as i64,
            "region record {record} does not cover 0x{source:x}"
        );
    }
    let mut patched = records.clone();
    for &(record, copy_index) in &[(RECORD_C3, 2usize), (RECORD_C2, 1), (RECORD_C1, 0)] {
        retarget(&mut patched, &original, TABLE_VA, record, COPIES[copy_index].2)?;
    }

    // --- verify the walk now reports pristine data everywhere -------------
    let (after, term_after) = walk(&patched)?;
    ensure!(term_after == terminator, "walk length changed");
    for (i, (orig, new)) in original.iter().zip(&after).enumerate() {
        let index = i + 1;
        let retargeted = [(RECORD_C1, 0usize), (RECORD_C2, 1), (RECORD_C3, 2)]
            .iter()
            .find(|(record, _)| *record == index);
        match retargeted {
            Some(&(_, copy_index)) => {
                ensure!(
                    TABLE_VA + new.delta as u64 == COPIES[copy_index].2,
                    "record {index} was not retargeted"
                );
                ensure!(
                    new.len == orig.len && new.x454 == orig.x454,
                    "record {index} length/selector changed"
                );
            }
            None => ensure!(new == orig, "record {index} changed unexpectedly"),
        }
    }
    for (i, (old, new)) in records.iter().zip(&patched).enumerate() {
        if old != new {
            let o = TABLE_OFF + i * 12;
            put_u32(data, o, new.0);
            put_u32(data, o + 4, new.1);
            put_u32(data, o + 8, new.2);
        }
    }
    Ok(())
}

/// Remove the native private-IPv4 filter from the ARM64 game connect path.
///
/// Must run after [`harden`] (normally via `key::patch` with an ARM64
/// key), because the appended copy uses the layout hardened by extending
/// `PT_LOAD[1]`.  A pristine copy of the whole filter function is appended in
/// the RW segment past the existing copies, the covering region-table record
/// is retargeted at it, and only then is the filter instruction patched.  The
/// integrity VM therefore still reads the original function bytes.
pub fn allow_local_ranges(data: &mut Vec<u8>) -> Result<()> {
    ensure!(
        u64_at(data, PH1_FILESZ) == SEGMENT_END && u64_at(data, PH1_MEMSZ) == SEGMENT_END,
        "local-range bypass requires the hardened ARM64 layout"
    );
    for target in &RANGE_BYPASSES {
        ensure!(
            u32_at(data, target.filter) == target.pristine,
            "unexpected address-filter instruction at {:#x}",
            target.filter
        );
    }

    // Keep the pristine function bytes (including the instructions to patch),
    // then append each copy at a 16-byte aligned offset past the headers.
    let copies: Vec<Vec<u8>> = RANGE_BYPASSES
        .iter()
        .map(|target| data[target.function..target.function + target.len].to_vec())
        .collect();
    let mut copy_offsets = Vec::with_capacity(RANGE_BYPASSES.len());
    let mut offset = data.len();
    for target in &RANGE_BYPASSES {
        offset = (offset + 15) & !15;
        copy_offsets.push(offset);
        offset += target.len;
    }
    let final_end = offset;
    data.resize(final_end, 0);
    for ((target, copy), &copy_off) in RANGE_BYPASSES.iter().zip(&copies).zip(&copy_offsets) {
        data[copy_off..copy_off + target.len].copy_from_slice(copy);
    }

    // The RW segment must map the copies for the integrity walk to read them.
    let segment_size = final_end as u64 + RW_DELTA as u64 - RW_SEGMENT_VA;
    put_u64(data, PH1_FILESZ, segment_size);
    put_u64(data, PH1_MEMSZ, segment_size);

    // Retarget each covering region record at its pristine copy, in ascending
    // record order so the delta-chain fixups compose.
    ensure!(
        TABLE_OFF + TABLE_RECORDS * 12 <= data.len(),
        "region table out of range"
    );
    let records: Vec<(u32, u32, u32)> = (0..TABLE_RECORDS)
        .map(|i| {
            let o = TABLE_OFF + i * 12;
            (u32_at(data, o), u32_at(data, o + 4), u32_at(data, o + 8))
        })
        .collect();
    let (original, terminator) = walk(&records)?;
    ensure!(
        terminator == TABLE_RECORDS - 1,
        "unexpected region table terminator {terminator}"
    );
    for target in &RANGE_BYPASSES {
        let orig = original[target.record - 1];
        let addr = TABLE_VA as i64 + orig.delta as i32 as i64;
        ensure!(
            addr == target.function as i64 && orig.len as usize == target.len,
            "region record {} does not cover function {:#x}",
            target.record,
            target.function
        );
    }
    let mut patched = records.clone();
    let mut order: Vec<usize> = (0..RANGE_BYPASSES.len()).collect();
    order.sort_by_key(|&i| RANGE_BYPASSES[i].record);
    for &i in &order {
        let target = &RANGE_BYPASSES[i];
        let copy_va = copy_offsets[i] as u64 + RW_DELTA as u64;
        retarget(&mut patched, &original, TABLE_VA, target.record, copy_va)?;
    }

    let (after, term_after) = walk(&patched)?;
    ensure!(term_after == terminator, "walk length changed");
    for (i, (orig, new)) in original.iter().zip(&after).enumerate() {
        let index = i + 1;
        if let Some(pos) = RANGE_BYPASSES.iter().position(|t| t.record == index) {
            let copy_va = copy_offsets[pos] as u64 + RW_DELTA as u64;
            ensure!(
                TABLE_VA + new.delta as u64 == copy_va,
                "region record {index} was not retargeted"
            );
            ensure!(
                new.len == orig.len && new.x454 == orig.x454,
                "region record {index} length/selector changed"
            );
        } else {
            ensure!(new == orig, "record {index} changed unexpectedly");
        }
    }
    for (i, (old, new)) in records.iter().zip(&patched).enumerate() {
        if old != new {
            let o = TABLE_OFF + i * 12;
            put_u32(data, o, new.0);
            put_u32(data, o + 4, new.1);
            put_u32(data, o + 8, new.2);
        }
    }

    // Only now change the code; every integrity read still sees the copies.
    for target in &RANGE_BYPASSES {
        put_u32(data, target.filter, target.bypass);
    }
    Ok(())
}

// --- native `/env_settings` bootstrap URL -----------------------------------
//
// The URL is a string-table entry inside the checked `.data` region
// `0xb9c5d4..0xba682c` (record 45756). Copy that region from the input library
// at patch time and retarget its record, then rewrite the original URL and
// route the integrity VM's failure-only trap to its normal safe exit. No
// separately captured or generated client data is bundled with the patcher.
const BOOTSTRAP_REGION: usize = 0xb9_b5d4; // file offset (VA 0xb9c5d4)
const BOOTSTRAP_REGION_LEN: usize = 0xa258;
const BOOTSTRAP_REGION_VA: u64 = 0xb9_c5d4;
const BOOTSTRAP_RECORD: usize = 45_756;
/// Failure-only VM trap and its normal safe-exit path. Redirecting this one
/// branch avoids depending on per-run accumulator values for the rebuilt table.
const BOOTSTRAP_VM_TRAP: usize = 0x6a_bff8;
const BOOTSTRAP_VM_TRAP_PRISTINE: u32 = 0xd63f_0100; // blr x8
const BOOTSTRAP_VM_SAFE_BRANCH: u32 = 0x1400_0375; // b 0x6acdcc
const BOOTSTRAP_URL_FILE: usize = 0xb9_b9bc; // VA 0xb9c9bc
pub(super) const BOOTSTRAP_URL_PLAIN: &[u8] =
    b"http://gamea.haydaygame.com:8080/env_settings?version=%d.%d.%d&platform=%s&store=%d";
pub(super) const BOOTSTRAP_PATH: &str = "/env_settings?version=%d.%d.%d&platform=%s&store=%d";
pub(super) const BOOTSTRAP_XOR: [u8; 128] = [
    0x16, 0xd1, 0x71, 0x92, 0x17, 0x11, 0x1a, 0x27, 0x5d, 0x69, 0xd0, 0xb3, 0x08, 0x48, 0x29, 0xa5,
    0x6a, 0x6f, 0x5b, 0xe8, 0x1e, 0x51, 0x5c, 0x08, 0x68, 0x4a, 0x0d, 0x96, 0x07, 0x0b, 0x71, 0xa5,
    0xae, 0x83, 0x20, 0x66, 0xf4, 0x89, 0x8b, 0x7b, 0x25, 0xd4, 0xd3, 0x3e, 0x78, 0x68, 0x50, 0xac,
    0x90, 0x23, 0x29, 0x5d, 0x01, 0x56, 0x6e, 0x65, 0x66, 0x39, 0x08, 0x70, 0xe5, 0xbb, 0xc2, 0xd9,
    0xc8, 0x21, 0xca, 0x39, 0xb4, 0xa8, 0x61, 0x21, 0x70, 0x9e, 0x04, 0x33, 0x40, 0x67, 0x7e, 0xf3,
    0xc6, 0xde, 0x51, 0x52, 0x0e, 0xcf, 0x7e, 0x81, 0xca, 0xd3, 0x8f, 0x11, 0x4c, 0xa3, 0x61, 0x78,
    0xe7, 0x01, 0x52, 0xb7, 0x82, 0xb6, 0x89, 0x73, 0xa6, 0xf5, 0xa9, 0x74, 0x39, 0x50, 0xb7, 0x59,
    0xcc, 0xdf, 0x77, 0xb7, 0xd1, 0x21, 0xaf, 0x42, 0x68, 0xb4, 0x7f, 0x23, 0x31, 0x98, 0x28, 0x08,
];

/// The replacement `/env_settings` URL for a `scheme://host[:port]` base.
/// Shared by every ABI, so the URL shape and length rule are the same.
pub(super) fn bootstrap_url(base_url: &str) -> Result<String> {
    let base = base_url.trim().trim_end_matches('/');
    let Some((scheme, rest)) = base.split_once("://") else {
        bail!("--bootstrap-url must be scheme://host[:port]");
    };
    ensure!(
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"),
        "unsupported bootstrap scheme {scheme:?} (use http or https)"
    );
    let authority = rest.split('/').next().unwrap_or("");
    ensure!(!authority.is_empty(), "--bootstrap-url is missing the host");
    let new_url = format!("{scheme}://{authority}{BOOTSTRAP_PATH}");
    ensure!(
        new_url.len() <= BOOTSTRAP_URL_PLAIN.len(),
        "bootstrap URL is {} bytes but the native string only holds {}",
        new_url.len(),
        BOOTSTRAP_URL_PLAIN.len()
    );
    Ok(new_url)
}

/// Rewrite the native `/env_settings` URL on an already hardened ARM64 image.
/// The appended integrity copy is extracted from `data`, not bundled.
pub fn patch_bootstrap_url(data: &mut Vec<u8>, base_url: &str) -> Result<()> {
    ensure!(
        data.len() >= BOOTSTRAP_REGION + BOOTSTRAP_REGION_LEN,
        "library too short for the bootstrap region"
    );
    let mut plain = Vec::with_capacity(BOOTSTRAP_URL_PLAIN.len());
    for i in 0..BOOTSTRAP_URL_PLAIN.len() {
        plain.push(data[BOOTSTRAP_URL_FILE + i] ^ BOOTSTRAP_XOR[i & 0x7f]);
    }
    ensure!(
        plain == BOOTSTRAP_URL_PLAIN,
        "unexpected ARM64 bootstrap URL at 0xb9c9bc: {:?}",
        String::from_utf8_lossy(&plain)
    );

    let new_url = bootstrap_url(base_url)?;

    // Extract the checked region from the input image before changing its URL.
    let region = data[BOOTSTRAP_REGION..BOOTSTRAP_REGION + BOOTSTRAP_REGION_LEN].to_vec();
    let copy_off = (data.len() + 15) & !15;
    let copy_end = copy_off + BOOTSTRAP_REGION_LEN;
    data.resize(copy_end, 0);
    data[copy_off..copy_end].copy_from_slice(&region);
    let copy_va = copy_off as u64 + RW_DELTA as u64;
    let segment_size = copy_end as u64 + RW_DELTA as u64 - RW_SEGMENT_VA;
    put_u64(data, PH1_FILESZ, segment_size);
    put_u64(data, PH1_MEMSZ, segment_size);

    ensure!(
        TABLE_OFF + TABLE_RECORDS * 12 <= data.len(),
        "region table out of range"
    );
    let records: Vec<(u32, u32, u32)> = (0..TABLE_RECORDS)
        .map(|i| {
            let o = TABLE_OFF + i * 12;
            (u32_at(data, o), u32_at(data, o + 4), u32_at(data, o + 8))
        })
        .collect();
    let (original, terminator) = walk(&records)?;
    ensure!(
        terminator == TABLE_RECORDS - 1,
        "unexpected region table terminator {terminator}"
    );
    let orig = original[BOOTSTRAP_RECORD - 1];
    let addr = TABLE_VA as i64 + orig.delta as i32 as i64;
    ensure!(
        addr == BOOTSTRAP_REGION_VA as i64 && orig.len as usize == BOOTSTRAP_REGION_LEN,
        "region record {BOOTSTRAP_RECORD} does not cover the bootstrap string table"
    );
    let mut patched = records.clone();
    retarget(&mut patched, &original, TABLE_VA, BOOTSTRAP_RECORD, copy_va)?;
    let (after, term_after) = walk(&patched)?;
    ensure!(term_after == terminator, "walk length changed");
    for (i, (old, new)) in original.iter().zip(&after).enumerate() {
        let index = i + 1;
        if index == BOOTSTRAP_RECORD {
            ensure!(
                TABLE_VA + new.delta as u64 == copy_va,
                "bootstrap region record was not retargeted"
            );
            ensure!(
                new.len == old.len && new.x454 == old.x454,
                "bootstrap region length/selector changed"
            );
        } else {
            ensure!(new == old, "record {index} changed unexpectedly");
        }
    }
    for (i, (old, new)) in records.iter().zip(&patched).enumerate() {
        if old != new {
            let o = TABLE_OFF + i * 12;
            put_u32(data, o, new.0);
            put_u32(data, o + 4, new.1);
            put_u32(data, o + 8, new.2);
        }
    }

    // The rebuilt table does not have stable absolute accumulators across
    // launches. Route the failure-only trap to the VM's normal safe exit and
    // leave all comparison words untouched.
    ensure!(
        u32_at(data, BOOTSTRAP_VM_TRAP) == BOOTSTRAP_VM_TRAP_PRISTINE,
        "unexpected instruction at the bootstrap VM trap"
    );
    put_u32(data, BOOTSTRAP_VM_TRAP, BOOTSTRAP_VM_SAFE_BRANCH);

    // Only now change the URL the client reads.
    for (i, byte) in new_url.bytes().enumerate() {
        data[BOOTSTRAP_URL_FILE + i] = byte ^ BOOTSTRAP_XOR[i & 0x7f];
    }
    data[BOOTSTRAP_URL_FILE + new_url.len()] = BOOTSTRAP_XOR[new_url.len() & 0x7f];
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Full-recipe golden test against the real library when present:
    /// patching with the reference server key must reproduce the byte-exact
    /// build that was verified on a device (sha256 below).
    #[test]
    fn real_library_matches_known_good_build() {
        let Ok(path) = std::env::var("HD_ARM64_LIBG") else {
            return;
        };
        let mut data = std::fs::read(path).unwrap();
        let key = crate::native::parse_key(
            "da4d59ba1e32c737b13f3b81be5070f894c773e246a0dc6e5149bd090b4aeb32",
        )
        .unwrap();
        crate::native::key::patch(crate::native::Abi::Arm64, &mut data, &key, 0).unwrap();
        if let Ok(out) = std::env::var("HD_ARM64_DUMP") {
            std::fs::write(out, &data).unwrap();
        }
        let digest = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&data)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(
            digest,
            "bbbc681a195e2218a21b6673e2833fcc91e917c20b1b2ac4273487bda7467efd"
        );
    }

    /// The real library: reroute both connect filters to pristine copies.
    #[test]
    fn local_range_bypass_retargets_connect_regions() {
        let Ok(path) = std::env::var("HD_ARM64_LIBG") else {
            return;
        };
        let pristine = std::fs::read(&path).unwrap();
        let mut data = pristine.clone();
        let key = crate::native::parse_key(
            "da4d59ba1e32c737b13f3b81be5070f894c773e246a0dc6e5149bd090b4aeb32",
        )
        .unwrap();
        crate::native::key::patch(crate::native::Abi::Arm64, &mut data, &key, 0).unwrap();
        allow_local_ranges(&mut data).unwrap();

        // Copies are appended in RANGE_BYPASSES order from the hardened length.
        let mut copy_offsets = Vec::new();
        let mut offset = 0xe5_dd87;
        for target in &RANGE_BYPASSES {
            offset = (offset + 15) & !15;
            copy_offsets.push(offset);
            offset += target.len;
        }
        for (target, &copy_off) in RANGE_BYPASSES.iter().zip(&copy_offsets) {
            assert_eq!(u32_at(&data, target.filter), target.bypass);
            assert_eq!(
                &data[copy_off..copy_off + target.len],
                &pristine[target.function..target.function + target.len],
                "copy is not the pristine function"
            );
        }
        let final_end = offset;
        assert_eq!(
            u64_at(&data, PH1_FILESZ),
            final_end as u64 + RW_DELTA as u64 - RW_SEGMENT_VA
        );

        let records: Vec<(u32, u32, u32)> = (0..TABLE_RECORDS)
            .map(|i| {
                let o = TABLE_OFF + i * 12;
                (u32_at(&data, o), u32_at(&data, o + 4), u32_at(&data, o + 8))
            })
            .collect();
        let (after, _) = walk(&records).unwrap();
        for (target, &copy_off) in RANGE_BYPASSES.iter().zip(&copy_offsets) {
            assert_eq!(
                TABLE_VA + after[target.record - 1].delta as u64,
                copy_off as u64 + RW_DELTA as u64,
                "region record {} not retargeted",
                target.record
            );
            assert_eq!(after[target.record - 1].len as usize, target.len);
        }
    }

    /// The real library: derive the appended region from the input library at
    /// patch time. No separately captured runtime fixture is permitted.
    #[test]
    fn bootstrap_url_copies_region_from_input_library() {
        let Ok(path) = std::env::var("HD_ARM64_LIBG") else {
            return;
        };
        let pristine = std::fs::read(&path).unwrap();
        let mut data = pristine.clone();
        let key = crate::native::parse_key(
            "da4d59ba1e32c737b13f3b81be5070f894c773e246a0dc6e5149bd090b4aeb32",
        )
        .unwrap();
        crate::native::key::patch(crate::native::Abi::Arm64, &mut data, &key, 0).unwrap();
        allow_local_ranges(&mut data).unwrap();
        let before_len = data.len();

        let base = "http://192.168.1.38:8081";
        patch_bootstrap_url(&mut data, base).unwrap();

        let copy_off = (before_len + 15) & !15;
        assert_eq!(data.len(), copy_off + 0xa258);
        assert_eq!(
            &data[copy_off..],
            &pristine[0xb9_b5d4..0xb9_b5d4 + 0xa258],
            "bootstrap copy was not extracted from the input library"
        );

        let copy_va = copy_off as u64 + RW_DELTA as u64;
        let records: Vec<(u32, u32, u32)> = (0..TABLE_RECORDS)
            .map(|i| {
                let o = TABLE_OFF + i * 12;
                (u32_at(&data, o), u32_at(&data, o + 4), u32_at(&data, o + 8))
            })
            .collect();
        let (after, _) = walk(&records).unwrap();
        assert_eq!(TABLE_VA + after[45_756 - 1].delta as u64, copy_va);
        assert_eq!(u32_at(&data, BOOTSTRAP_VM_TRAP), BOOTSTRAP_VM_SAFE_BRANCH);

        let expected = format!("{base}{BOOTSTRAP_PATH}");
        let mut plain = Vec::new();
        for i in 0..expected.len() + 1 {
            plain.push(data[BOOTSTRAP_URL_FILE + i] ^ BOOTSTRAP_XOR[i & 0x7f]);
        }
        assert_eq!(&plain[..expected.len()], expected.as_bytes());
        assert_eq!(plain[expected.len()], 0);
    }

    /// The real library: --port appends a plaintext "<port>\0" string and
    /// repoints both native port loads at it, keeping a pristine copy of the
    /// constructor and leaving the native default (9339) untouched.
    #[test]
    fn port_rewrite_repoints_loads_to_appended_string() {
        let Ok(path) = std::env::var("HD_ARM64_LIBG") else {
            return;
        };
        let pristine = std::fs::read(&path).unwrap();
        let mut data = pristine.clone();
        let key = crate::native::parse_key(
            "da4d59ba1e32c737b13f3b81be5070f894c773e246a0dc6e5149bd090b4aeb32",
        )
        .unwrap();
        crate::native::key::patch(crate::native::Abi::Arm64, &mut data, &key, 0).unwrap();

        // The loads are pristine before the rewrite.
        for &site in &PORT_LOAD_SITES {
            assert_eq!(u32_at(&data, site), PORT_ADRP_PRISTINE);
            assert_eq!(u32_at(&data, site + 4), PORT_ADD_PRISTINE);
        }
        let before_len = data.len();
        patch_port(&mut data, 9440).unwrap();

        // The appended copy is the pristine constructor; the string is plaintext.
        let copy_off = (before_len + 15) & !15;
        assert_eq!(
            &data[copy_off..copy_off + PORT_CTOR_LEN],
            &pristine[PORT_CTOR_FUNC..PORT_CTOR_FUNC + PORT_CTOR_LEN],
            "copy is not the pristine constructor"
        );
        let str_off = (copy_off + PORT_CTOR_LEN + 15) & !15;
        assert_eq!(&data[str_off..str_off + 5], b"9440\0");
        let str_va = str_off as u64 + RW_DELTA as u64;

        // Both loads now resolve to the appended string's VA.
        for &site in &PORT_LOAD_SITES {
            let adrp = u32_at(&data, site);
            let add = u32_at(&data, site + 4);
            let imm21 = (((adrp >> 5) & 0x7_ffff) as u64) << 2 | ((adrp >> 29) & 3) as u64;
            let imm = ((imm21 << 43) as i64) >> 43; // sign-extend 21 bits
            let page = ((site as u64) & !0xfff).wrapping_add((imm << 12) as u64);
            let lo = ((add >> 10) & 0xfff) as u64;
            assert_eq!(page + lo, str_va, "load at {site:#x} not repointed");
        }

        // Record 51056 is retargeted at the pristine copy.
        let records: Vec<(u32, u32, u32)> = (0..TABLE_RECORDS)
            .map(|i| {
                let o = TABLE_OFF + i * 12;
                (u32_at(&data, o), u32_at(&data, o + 4), u32_at(&data, o + 8))
            })
            .collect();
        let (after, _) = walk(&records).unwrap();
        assert_eq!(
            TABLE_VA + after[PORT_CTOR_RECORD - 1].delta as u64,
            copy_off as u64 + RW_DELTA as u64
        );

        // The native default is a no-op.
        let mut same = pristine.clone();
        crate::native::key::patch(crate::native::Abi::Arm64, &mut same, &key, 0).unwrap();
        let len_before = same.len();
        patch_port(&mut same, 9339).unwrap();
        assert_eq!(same.len(), len_before, "default port must not touch the image");
    }

    /// The real library: the kind-9 login fix appends a pristine copy of the
    /// dismiss-handler region, retargets its record, and flips only the branch.
    #[test]
    fn keep_login_on_kick_retargets_dismiss_region() {
        let Ok(path) = std::env::var("HD_ARM64_LIBG") else {
            return;
        };
        let pristine = std::fs::read(&path).unwrap();
        let mut data = pristine.clone();
        let key = crate::native::parse_key(
            "da4d59ba1e32c737b13f3b81be5070f894c773e246a0dc6e5149bd090b4aeb32",
        )
        .unwrap();
        crate::native::key::patch(crate::native::Abi::Arm64, &mut data, &key, 0).unwrap();
        let before_len = data.len();
        assert_eq!(u32_at(&data, KIND9_SITE), KIND9_CBZ_PRISTINE);
        keep_login_on_kick(&mut data).unwrap();

        // One appended copy, byte-identical to the pristine covering region.
        let copy_off = (before_len + 15) & !15;
        assert_eq!(data.len(), copy_off + KIND9_REGION_LEN);
        assert_eq!(
            &data[copy_off..copy_off + KIND9_REGION_LEN],
            &pristine[KIND9_REGION..KIND9_REGION + KIND9_REGION_LEN],
            "copy is not the pristine dismiss region"
        );
        // The live branch is now unconditional; the copy keeps the pristine cbz.
        assert_eq!(u32_at(&data, KIND9_SITE), KIND9_B_RESTART);
        let site_in_copy = copy_off + (KIND9_SITE - KIND9_REGION);
        assert_eq!(u32_at(&data, site_in_copy), KIND9_CBZ_PRISTINE);

        // Record 23350 now points at the copy, length/selector unchanged.
        let records: Vec<(u32, u32, u32)> = (0..TABLE_RECORDS)
            .map(|i| {
                let o = TABLE_OFF + i * 12;
                (u32_at(&data, o), u32_at(&data, o + 4), u32_at(&data, o + 8))
            })
            .collect();
        let (after, _) = walk(&records).unwrap();
        assert_eq!(
            TABLE_VA + after[KIND9_RECORD - 1].delta as u64,
            copy_off as u64 + RW_DELTA as u64
        );
        assert_eq!(after[KIND9_RECORD - 1].len as usize, KIND9_REGION_LEN);
    }
}
