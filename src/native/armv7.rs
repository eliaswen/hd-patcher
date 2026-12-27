//! ARMv7 (`armeabi-v7a`) integrity-table handling for a key-substituted `libg.so`.
//!
//! # What the client checks, and how we stay invisible to it
//!
//! At login `libg.so` runs a family of "region walkers" (flattened state
//! machines of one template) that hash ranges of its own code and compare the
//! result against constants baked into the image. If any hashed byte differs
//! from the original, a walker takes a fail edge into a state machine that
//! ultimately makes a deliberate bad syscall (SIGSYS) or a wild computed
//! branch (SIGILL/SIGBUS). We must change the server key (and a couple of
//! connect/URL bytes) WITHOUT changing any byte that a walker hashes.
//!
//! The technique (shared with `arm64.rs`): append a pristine COPY of every
//! edited code range past the end of the image, then rewrite the region
//! record that covers that range so the walker hashes the pristine copy
//! instead of the live (edited) bytes. The live code runs with the swapped
//! key; every integrity read sees the original bytes.
//!
//! Steps, in order (see [`harden`], [`allow_local_ranges`], [`patch_bootstrap_url`]):
//!
//! 1. Append pristine copies of the three key clusters past the image end at
//!    16-byte-aligned offsets; extend the RW `PT_LOAD` over them
//!    (VA = file offset + `RW_DELTA`).
//! 2. Move the non-loaded tail (`.comment` through the section-header table,
//!    file `0x9e6fa4..0x9f384c`) behind the copies, rewriting section
//!    `sh_offset`s, and zero every file byte that now maps into `.bss`.
//! 3. Retarget the covering record of each edited range at its copy, in every
//!    table that has one, with the delta-chain fixup through the terminator.
//! 4. `allow_local_ranges`: turn the two private-IPv4 connect filters into
//!    unconditional branches (their function bodies get copies + retargets).
//! 5. `patch_bootstrap_url`: write the plaintext `/env_settings` URL into the
//!    zero gap at file `0x613340` (identity-mapped, before the RW segment) and
//!    extend the RX `PT_LOAD` over it; the loader function gets a copy + retarget
//!    before its literal-pool word is re-pointed. `.data` is not touched.
//!
//! # The record-address base (R107 — the fix that made ARMv7 log in)
//!
//! Each table is an array of 12-byte `(a, b, c)` records in delta form (see
//! [`regions`]); a record's covered address is `base + decoded_delta`. The
//! base is NOT uniform across tables, and getting it wrong was the entire
//! ARMv7 blocker for months:
//!
//! - **T1 and T2 resolve addresses against `table.va - 12`**, not `table.va`.
//!   Verified three ways: the T2 walker's own base literal is `0x6ccd6c`
//!   (= `0x6ccd78 - 12`); under `va - 12`, 33,980 of 73,444 record addresses
//!   land on `.ARM.exidx` function starts versus 1,108 under `va`; and a device
//!   test (below) only logs in with this base.
//! - **T3 and T4 resolve against `table.va`** (their records align under `va`,
//!   not `va - 12`).
//!
//! The earlier code used `table.va` for all four. Because T1/T2 cover the key
//! clusters, the connect filters and the URL loader, the walker read every one
//! of those copies 12 bytes too early — hashing 12 stale bytes — so the walk
//! always mismatched. That failure was previously masked by NOP-ing machine 1's
//! three verdict edges, which only hid the symptom: machine 2 (a sibling walker
//! reached after ClientHello, at `0x3d36f0`) has no NOP-able single verdict and
//! kept crashing at its computed dispatch / session vtable call (`0x3d41e6`).
//!
//! With the correct `va - 12` base for T1/T2 (and the span `source`s set to the
//! real covered starts), both machines read pristine copies and pass on their
//! own. **No verdict NOPs are shipped.** The `source` values below are the real
//! covered starts; [`retarget_records`] applies the per-table base.
//!
//! # Validation
//!
//! Device-verified on an A33 (SM-A336B, armeabi-v7a, non-rooted) against a local
//! `hd-server`: a build with the corrected base and no verdict NOPs completes the
//! full login flow — `ClientHello -> ServerHello -> Login(10101) ->
//! LoginOkMessage(29501) -> PostLoginReady -> OwnHomeDataMessage(26017) ->
//! EndClientTurn` (gameplay) — and stays running, where every prior build died
//! after `ServerHello`.
//!
//! Every step re-reads the pristine bytes and aborts if they are not the ones
//! this build expects.
use anyhow::{Result, ensure};

use super::regions::{Raw, Record, retarget, walk};
use super::{arm64, put_u16, put_u32, u16_at, u32_at};

/// RX `PT_LOAD`: file offset == VA, `0..RX_END`.
const RX_END: usize = 0x61_3340;
/// RW `PT_LOAD`: file range `RW_FILE_START..RW_FILE_END` (the loaded image),
/// VA = file offset + `RW_DELTA`.
const RW_DELTA: usize = 0x1000;
const RW_FILE_START: usize = 0x61_40a0;
const RW_FILE_END: usize = 0x9e_6fa4;
/// File-equivalent end of the RW memory image (`.bss` included).
const BSS_FILE_END: usize = 0xa0_5d08;
/// Size of the verified file (the section header table ends it).
const IMAGE_LEN: usize = 0x9f_384c;
/// Program headers (`e_phoff` 0x34, 32 bytes each): RX is index 2, RW index 3.
const PH_RX: usize = 0x74;
const PH_RW: usize = 0x94;
const PH_FILESZ: usize = 0x10;
const PH_MEMSZ: usize = 0x14;
const RX_FILESZ: u32 = RX_END as u32;
const RW_FILESZ: u32 = 0x3d_2f04;
const RW_MEMSZ: u32 = 0x3f_1c68;
/// Section header table (ELF32: `e_shoff` at 0x20, 30 entries of 40 bytes).
const E_SHOFF: usize = 0x20;
const SHDR_OFF: usize = 0x9f_339c;
const SHDR_COUNT: usize = 30;
const SHDR_SIZE: usize = 40;
const SHT_NOBITS: u32 = 8;
const _: () = assert!(SHDR_OFF + SHDR_COUNT * SHDR_SIZE == IMAGE_LEN);

/// Region tables: VA base, file offset and entry count, including the base
/// record 0 and the terminator (the last entry, index `entries - 1`).
///
/// The client has several walker instances of one template, each pointed at
/// its own table.  `[0]`/`[1]` are the two big tables (walked every tick by
/// `0x1f0b48` and by `0x15d568`/`0x2ca3c4`).  `[2]` is read by the walker at
/// `0x2e3574` on the native login path: it covers the compare sites of the
/// login-path walker `0x3d36f0` (a checker of the checker).  `[3]` is read by
/// the walker at `0x339420`: it covers key clusters B and C with a slightly
/// wider extent.  Every edited byte must be hidden from every table whose
/// records cover it, so all four are retargeted.
struct Table {
    va: u64,
    off: usize,
    entries: usize,
    /// Index of the terminator in the raw table.
    terminator: usize,
}
/// Indexed like [`Span::records`]; `0` means "no record in this table".
const TABLES: [Table; 4] = [
    Table {
        va: 0x80_4ce4,
        off: 0x80_3ce4,
        entries: 73_445,
        terminator: 73_444,
    },
    Table {
        va: 0x6c_cd78,
        off: 0x6c_bd78,
        entries: 73_445,
        terminator: 73_444,
    },
    Table {
        va: 0x7b_f514,
        off: 0x7b_e514,
        entries: 5_611,
        terminator: 5_610,
    },
    Table {
        va: 0x99_22ac,
        off: 0x99_12ac,
        entries: 28,
        terminator: 27,
    },
];

/// A code range and the record covering it in each table.
#[derive(Clone, Copy, Debug)]
struct Span {
    source: usize,
    len: usize,
    /// Record index in `TABLES[0..4]`; `0` = not covered by that table.
    records: [usize; 4],
}

/// The three copies of the embedded server key (the sites `key::patch` writes).
///
/// NOTE (R107): T1 and T2 walkers resolve a record's covered address as
/// `(table.va - 12) + delta`, not `table.va + delta` (verified: under va-12,
/// 33,980/73,444 record addresses land on exidx function starts vs 1,108 under
/// va; the T2 walker's base literal is 0x6ccd6c = T2.va-12).  So a record in T1
/// or T2 covers the region starting 12 bytes BELOW `table.va + delta`.  These
/// `source` values are therefore the real covered starts (the exidx function
/// starts), and `retarget_records` uses `table.va - 12` as the base for T1/T2.
/// T3/T4 use `table.va` unchanged (their wide spans already start here).
const CLUSTER_A: Span = Span {
    source: 0x25_dc2c,
    len: 0x2088,
    records: [18_098, 36_156, 0, 0],
};
const CLUSTER_B: Span = Span {
    source: 0x27_fe54,
    len: 0x40b8,
    records: [40_669, 9_755, 0, 0],
};
const CLUSTER_C: Span = Span {
    source: 0x4b_8118,
    len: 0x3afa,
    records: [22_090, 57_323, 0, 0],
};
/// Table T4 (base `table.va`) records clusters B and C at the same extent the
/// T1/T2 records now cover (`CLUSTER_B`/`CLUSTER_C` above), so these are
/// separate copies with their own T4 records. Kept distinct because each copy
/// is placed and retargeted independently, per table.
const CLUSTER_B_WIDE: Span = Span {
    source: 0x27_fe54,
    len: 0x40b8,
    records: [0, 0, 0, 21],
};
const CLUSTER_C_WIDE: Span = Span {
    source: 0x4b_8118,
    len: 0x3afa,
    records: [0, 0, 0, 17],
};

/// Everything [`harden`] copies and retargets, unconditionally.
const HARDEN_SPANS: [&Span; 5] = [
    &CLUSTER_A,
    &CLUSTER_B,
    &CLUSTER_C,
    &CLUSTER_B_WIDE,
    &CLUSTER_C_WIDE,
];

/// Connect-filter function bodies (`allow_local_ranges`). T1/T2 sources are the
/// real covered starts (table.va-12 base; see the key-cluster note).
const FILTER_A: Span = Span {
    source: 0x12_8550,
    len: 0x360,
    records: [14_668, 60_932, 0, 0],
};
const FILTER_B: Span = Span {
    source: 0x2f_fe38,
    len: 0x34c,
    records: [41_208, 35_534, 0, 0],
};

/// One private-IPv4 compare that becomes an unconditional branch.
struct RangeBypass {
    /// The covering function (its region record is retargeted).
    span: Span,
    /// File offset of the 16-bit `cmp rN, #imm` instruction.
    filter: usize,
    pristine: u16,
    /// `b` (T2, unconditional) to the function's connect/socket block.
    bypass: u16,
}

const RANGE_BYPASSES: [RangeBypass; 2] = [
    // cmp r2,#0xac -> b 0x128726 (the connect block).
    RangeBypass {
        span: FILTER_A,
        filter: 0x12_8700,
        pristine: 0x2aac,
        bypass: 0xe011,
    },
    // cmp r2,#0xa -> b 0x2ffe8c (the socket block).
    RangeBypass {
        span: FILTER_B,
        filter: 0x2f_fe6a,
        pristine: 0x2a0a,
        bypass: 0xe00f,
    },
];

/// The function that loads the bootstrap URL: its literal-pool word at
/// `URL_POOL` holds `URL_VA - URL_PC`, with `URL_PC` the PC of the `add`.
const URL_FUNC: Span = Span {
    source: 0x14_9ffc,
    len: 0x89c,
    records: [65_994, 11_470, 0, 0],
};
const URL_POOL: usize = 0x14_a830;
const URL_POOL_PRISTINE: u32 = 0x6a_361b;
const URL_PC: u64 = 0x14_a7d4;
/// XOR-obfuscated `.data` string (the arm64 table decodes it too).
const URL_FILE: usize = 0x7e_cdef;

// No verdict NOPs. Machine 1 (`0x1f0b48`, reached each game tick after the
// bootstrap reply) and machine 2 (`0x3d36f0`, reached after ClientHello) are
// sibling walkers of one flattened template; both now PASS on their own because
// `retarget_records` points their reads at pristine copies with the correct
// per-table base (T1/T2 = `va - 12`). Earlier builds NOP-ed machine 1's three
// verdict edges (`0x1f0bf0`/`0x1f0ba0`/`0x1f0be8`) to force it past a walk that
// was silently failing on the 12-byte base error; that only masked the symptom
// and left machine 2 (no NOP-able single verdict) crashing at its computed
// dispatch / session vtable call (`0x3d41e6`). With the base fixed, the crutch
// is gone: shipping NOPs would needlessly change bytes and is not done.

fn align16(n: usize) -> usize {
    (n + 15) & !15
}

/// Append `bytes` at the next 16-byte boundary and return its file offset.
fn place(data: &mut Vec<u8>, bytes: &[u8]) -> usize {
    let offset = align16(data.len());
    data.resize(offset, 0);
    data.extend_from_slice(bytes);
    offset
}

/// Make the RW `PT_LOAD` end exactly at the end of `data`.
fn extend_rw(data: &mut [u8]) {
    let size = (data.len() - RW_FILE_START) as u32;
    put_u32(data, PH_RW + PH_FILESZ, size);
    put_u32(data, PH_RW + PH_MEMSZ, size);
}

fn rw_ends_at_eof(data: &[u8]) -> bool {
    let size = (data.len() - RW_FILE_START) as u32;
    u32_at(data, PH_RW + PH_FILESZ) == size && u32_at(data, PH_RW + PH_MEMSZ) == size
}

/// Raw records of one table.
fn read_table(data: &[u8], table: &Table) -> Result<Vec<Raw>> {
    ensure!(
        table.off + table.entries * 12 <= data.len(),
        "region table out of range"
    );
    Ok((0..table.entries)
        .map(|i| {
            let o = table.off + i * 12;
            (u32_at(data, o), u32_at(data, o + 4), u32_at(data, o + 8))
        })
        .collect())
}

/// Point the covering record of each `(range, copy VA)` at its copy, in both
/// tables, and verify the walk afterwards: every other record unchanged, the
/// edited ones carrying the copy VA and their original length and selector.
fn retarget_records(data: &mut [u8], edits: &[(Span, u64)]) -> Result<()> {
    for (which, table) in TABLES.iter().enumerate() {
        // T1/T2 walkers resolve covered addresses against `table.va - 12`
        // (see the key-cluster note); T3/T4 against `table.va`.
        let base = if which < 2 { table.va - 12 } else { table.va };
        let raw = read_table(data, table)?;
        let (original, terminator) = walk(&raw)?;
        ensure!(
            terminator == table.terminator,
            "unexpected region table terminator {terminator}"
        );
        let mut targets: Vec<(usize, u64, usize)> = Vec::with_capacity(edits.len());
        for (span, copy_va) in edits {
            let index = span.records[which];
            if index == 0 {
                continue; // not covered by this table
            }
            let orig = original[index - 1];
            // Addresses below the table base carry a negative delta.
            let addr = base as i64 + orig.delta as i32 as i64;
            ensure!(
                addr == span.source as i64 && orig.len as usize == span.len,
                "region record {index} does not cover {:#x}",
                span.source
            );
            targets.push((index, *copy_va, span.len));
        }
        targets.sort_unstable();

        let mut patched = raw.clone();
        for &(index, copy_va, _) in &targets {
            retarget(&mut patched, &original, base, index, copy_va)?;
        }
        verify_retarget(base, &original, &raw, &patched, terminator, &targets)?;
        for (i, (old, new)) in raw.iter().zip(&patched).enumerate() {
            if old != new {
                let o = table.off + i * 12;
                put_u32(data, o, new.0);
                put_u32(data, o + 4, new.1);
                put_u32(data, o + 8, new.2);
            }
        }
    }
    Ok(())
}

fn verify_retarget(
    base: u64,
    original: &[Record],
    raw: &[Raw],
    patched: &[Raw],
    terminator: usize,
    targets: &[(usize, u64, usize)],
) -> Result<()> {
    let (after, term_after) = walk(patched)?;
    ensure!(term_after == terminator, "walk length changed");
    ensure!(raw.len() == patched.len(), "table size changed");
    for (i, (orig, new)) in original.iter().zip(&after).enumerate() {
        let index = i + 1;
        match targets.iter().find(|t| t.0 == index) {
            Some(&(_, copy_va, _)) => {
                ensure!(
                    base.wrapping_add(new.delta as i32 as i64 as u64) == copy_va,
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
    Ok(())
}

/// Apply the ARMv7 integrity-table arrangement. Must run on the *pristine*
/// library (the caller has already validated its SHA-256), before any key
/// write: the copies are taken from the bytes as they are here.
pub fn harden(data: &mut Vec<u8>) -> Result<()> {
    ensure!(
        data.len() == IMAGE_LEN,
        "unexpected ARMv7 library length {:#x}",
        data.len()
    );
    ensure!(
        u32_at(data, PH_RX + PH_FILESZ) == RX_FILESZ && u32_at(data, PH_RX + PH_MEMSZ) == RX_FILESZ,
        "unexpected RX PT_LOAD size fields"
    );
    ensure!(
        u32_at(data, PH_RW + PH_FILESZ) == RW_FILESZ && u32_at(data, PH_RW + PH_MEMSZ) == RW_MEMSZ,
        "unexpected RW PT_LOAD size fields"
    );
    ensure!(
        u32_at(data, E_SHOFF) == SHDR_OFF as u32,
        "unexpected e_shoff"
    );

    // Capture everything sourced from the pristine image before any write.
    let tail = data[RW_FILE_END..IMAGE_LEN].to_vec();
    let copies: Vec<Vec<u8>> = HARDEN_SPANS
        .iter()
        .map(|span| data[span.source..span.source + span.len].to_vec())
        .collect();
    ensure!(
        RANGE_BYPASSES
            .iter()
            .all(|b| u16_at(data, b.filter) == b.pristine),
        "unexpected connect-filter bytes"
    );

    // --- 1. zero the old tail, then append the pristine copies ------------
    data.resize(BSS_FILE_END, 0);
    data[RW_FILE_END..BSS_FILE_END].fill(0);
    let copy_offsets: Vec<usize> = copies.iter().map(|c| place(data, c)).collect();

    // --- 2. relocate the non-loaded tail behind the copies ----------------
    let mut tail = tail;
    let tail_off = align16(data.len());
    let delta = tail_off - RW_FILE_END;
    let shdr = SHDR_OFF - RW_FILE_END;
    for i in 0..SHDR_COUNT {
        let entry = shdr + i * SHDR_SIZE;
        let kind = u32_at(&tail, entry + 4);
        let offset = u32_at(&tail, entry + 0x10) as usize;
        // Sections in the moved tail follow it. NOBITS offsets are not data.
        if kind != SHT_NOBITS && (RW_FILE_END..IMAGE_LEN).contains(&offset) {
            put_u32(&mut tail, entry + 0x10, (offset + delta) as u32);
        }
    }
    let placed = place(data, &tail);
    ensure!(placed == tail_off, "tail placed at an unexpected offset");
    put_u32(data, E_SHOFF, (SHDR_OFF + delta) as u32);

    // --- 3. extend the RW PT_LOAD over the copies and the tail ------------
    extend_rw(data);

    // --- 4. retarget every record that covers an edited region, in every --
    // -------- table that has one --------------------------------------------
    // No machine-1 verdict NOPs: with the correct per-table base the walk reads
    // the pristine copies and passes on its own (see the note above `align16`).
    let edits: Vec<(Span, u64)> = HARDEN_SPANS
        .iter()
        .zip(&copy_offsets)
        .map(|(span, &offset)| (**span, offset as u64 + RW_DELTA as u64))
        .collect();
    retarget_records(data, &edits)
}

/// Remove the two private-IPv4 compares from the ARMv7 connect paths.
///
/// Must run after [`harden`] (via `key::patch`).  Each filter function gets a
/// pristine copy appended in the RW segment, its covering records are
/// retargeted at the copy, and only then are the compares replaced.
pub fn allow_local_ranges(data: &mut Vec<u8>) -> Result<()> {
    ensure!(
        rw_ends_at_eof(data),
        "local-range bypass requires the hardened ARMv7 layout"
    );
    for bypass in &RANGE_BYPASSES {
        ensure!(
            u16_at(data, bypass.filter) == bypass.pristine,
            "unexpected address-filter instruction at {:#x}",
            bypass.filter
        );
    }

    let copies: Vec<Vec<u8>> = RANGE_BYPASSES
        .iter()
        .map(|b| data[b.span.source..b.span.source + b.span.len].to_vec())
        .collect();
    let copy_offsets: Vec<usize> = copies.iter().map(|c| place(data, c)).collect();
    extend_rw(data);

    let edits: Vec<(Span, u64)> = RANGE_BYPASSES
        .iter()
        .zip(&copy_offsets)
        .map(|(b, &offset)| (b.span, offset as u64 + RW_DELTA as u64))
        .collect();
    retarget_records(data, &edits)?;

    // Only now change the code; every integrity read still sees the copies.
    for bypass in &RANGE_BYPASSES {
        put_u16(data, bypass.filter, bypass.bypass);
    }
    Ok(())
}

// --- keep the saved login on a kind-9/14 kick (R114) ------------------------
//
// The native dialog-dismiss handler `0xe6b00` dispatches by dialog type via a
// `tbb` at `0xe6b28` (table at `0xe6b2c`). The type-9 arm (and type-14 button
// 1) at `0xe6b70` calls the Supercell ID manager logout (`vt+0x2c` ->
// `0x22acbc` -> `0x1e5850`; with no stored guest pass `0x1042ac` zeroes the id
// and token and `0x31f020` saves them through the `higher`/`lower`/`passToken`
// keys) before restarting. The plain-restart arm is `0xe6b40`. At `0xe6b78` a
// `beq 0xe6b40` already takes the restart arm when the manager pointer is null;
// forcing the unconditional `b 0xe6b40` makes every dismissal restart and never
// log out, so a guest client keeps its login on a kind-9/14 kick.
//
// `0xe6b78` is INSIDE integrity records T1 19453 and T2 63877 (region
// `0xe6b00`, len `0xa0`), so like [`allow_local_ranges`] a pristine copy is
// appended, both covering records are retargeted, and only then is the 16-bit
// branch flipped (analysis `r114-armv7-kind9-site.md`; coverage lead-verified).
const KIND9_SPAN: Span = Span {
    source: 0xe_6b00,
    len: 0xa0,
    records: [19_453, 63_877, 0, 0],
};
const KIND9_SITE: usize = 0xe_6b78;
const KIND9_BEQ_PRISTINE: u16 = 0xd0e2; // beq 0xe6b40  (bytes e2 d0, little-endian)
const KIND9_B_RESTART: u16 = 0xe7e2; // b 0xe6b40    (bytes e2 e7; only 0xe6b79 d0->e7)

/// Keep the saved login when the server kicks with a kind-9/14 StatusNotice.
/// Must run after [`harden`] (the appended copy uses the extended `PT_LOAD`).
pub fn keep_login_on_kick(data: &mut Vec<u8>) -> Result<()> {
    ensure!(
        rw_ends_at_eof(data),
        "kind-9 login fix requires the hardened ARMv7 layout"
    );
    ensure!(
        u16_at(data, KIND9_SITE) == KIND9_BEQ_PRISTINE,
        "unexpected ARMv7 dialog-dismiss branch at {KIND9_SITE:#x}"
    );

    let copy = data[KIND9_SPAN.source..KIND9_SPAN.source + KIND9_SPAN.len].to_vec();
    let copy_off = place(data, &copy);
    extend_rw(data);

    retarget_records(data, &[(KIND9_SPAN, copy_off as u64 + RW_DELTA as u64)])?;

    // Only now flip the live branch; every integrity read still sees the copy.
    put_u16(data, KIND9_SITE, KIND9_B_RESTART);
    Ok(())
}

/// Rewrite the native `/env_settings` URL on an already hardened ARMv7 image.
pub fn patch_bootstrap_url(data: &mut Vec<u8>, base_url: &str) -> Result<()> {
    ensure!(
        rw_ends_at_eof(data),
        "bootstrap URL requires the hardened ARMv7 layout"
    );
    let plain_url = arm64::BOOTSTRAP_URL_PLAIN;
    let plain: Vec<u8> = (0..plain_url.len())
        .map(|i| data[URL_FILE + i] ^ arm64::BOOTSTRAP_XOR[i & 0x7f])
        .collect();
    ensure!(
        plain == plain_url,
        "unexpected ARMv7 bootstrap URL at {URL_FILE:#x}: {:?}",
        String::from_utf8_lossy(&plain)
    );
    ensure!(
        u32_at(data, URL_POOL) == URL_POOL_PRISTINE,
        "unexpected bootstrap pool word at {URL_POOL:#x}"
    );
    ensure!(
        data[RX_END..RW_FILE_START].iter().all(|&b| b == 0),
        "RX file gap is not empty"
    );
    let new_url = arm64::bootstrap_url(base_url)?;
    let url_end = RX_END + new_url.len() + 1;

    // The loader function is integrity-checked: copy it before its pool word
    // changes, then retarget its record at the copy.
    let body = data[URL_FUNC.source..URL_FUNC.source + URL_FUNC.len].to_vec();
    let body_offset = place(data, &body);
    extend_rw(data);
    retarget_records(data, &[(URL_FUNC, body_offset as u64 + RW_DELTA as u64)])?;

    // Only now change the code and the URL. The URL sits in the RX gap, so
    // the read-only segment is extended to map it.
    put_u32(data, URL_POOL, (RX_END as u64 - URL_PC) as u32);
    data[RX_END..RX_END + new_url.len()].copy_from_slice(new_url.as_bytes());
    data[RX_END + new_url.len()] = 0;
    put_u32(data, PH_RX + PH_FILESZ, url_end as u32);
    put_u32(data, PH_RX + PH_MEMSZ, url_end as u32);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::{Abi, key, parse_key};

    const REFERENCE_KEY: &str = "da4d59ba1e32c737b13f3b81be5070f894c773e246a0dc6e5149bd090b4aeb32";

    fn real_library() -> Option<Vec<u8>> {
        let path = std::env::var_os("HD_ARMV7_LIBG")?;
        Some(std::fs::read(path).unwrap())
    }

    fn sha256_hex(data: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(data)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Decode table `which` of a (hardened) image and return its records.
    fn decode(data: &[u8], which: usize) -> (Vec<Record>, usize) {
        walk(&read_table(data, &TABLES[which]).unwrap()).unwrap()
    }

    /// The walker's covered-address base for table `which` (T1/T2 = va-12).
    fn base(which: usize) -> u64 {
        if which < 2 {
            TABLES[which].va - 12
        } else {
            TABLES[which].va
        }
    }

    /// Absolute copy VA a retargeted record points at (handles negative delta).
    fn copy_va_of(which: usize, delta: u32) -> u64 {
        base(which).wrapping_add(delta as i32 as i64 as u64)
    }

    #[test]
    fn bypass_branches_land_on_their_blocks() {
        // `b` T2: target = address + 4 + imm11 * 2 (Thumb PC rule).
        for bypass in &RANGE_BYPASSES {
            assert_eq!(bypass.bypass & 0xf800, 0xe000);
            let imm11 = (bypass.bypass & 0x7ff) as usize;
            let target = bypass.filter + 4 + imm11 * 2;
            assert!(target > bypass.filter && target < bypass.filter + 0x40);
        }
        assert_eq!(RANGE_BYPASSES[0].filter + 4 + 0x11 * 2, 0x12_8726);
        assert_eq!(RANGE_BYPASSES[1].filter + 4 + 0x0f * 2, 0x2f_fe8c);
    }

    #[test]
    fn real_library_matches_golden_build() {
        let Some(mut data) = real_library() else {
            return;
        };
        let key = parse_key(REFERENCE_KEY).unwrap();
        key::patch(Abi::ArmV7, &mut data, &key, 0).unwrap();
        assert_eq!(sha256_hex(&data), crate::native::ARMV7_GOLDEN_KEY_ONLY);
    }

    /// The region-table fixup on the real library: in every table, each record
    /// outside the hardened spans decodes unchanged; the covered records point
    /// at pristine copies with their original length and selector; every
    /// terminator stays where it was.
    #[test]
    fn harden_round_trips_all_tables() {
        let Some(pristine) = real_library() else {
            return;
        };
        let mut data = pristine.clone();
        harden(&mut data).unwrap();
        for (which, table) in TABLES.iter().enumerate() {
            let (before, term_before) = decode(&pristine, which);
            let (after, term_after) = decode(&data, which);
            assert_eq!(term_before, table.terminator, "table {which}");
            assert_eq!(term_after, table.terminator, "table {which}");
            let mut retargeted = 0;
            for (i, (old, new)) in before.iter().zip(&after).enumerate() {
                let index = i + 1;
                match HARDEN_SPANS.iter().find(|s| s.records[which] == index) {
                    Some(span) => {
                        retargeted += 1;
                        let copy_va = copy_va_of(which, new.delta);
                        let copy = copy_va as usize - RW_DELTA;
                        assert_eq!(new.len, old.len);
                        assert_eq!(new.x454, old.x454);
                        assert_eq!(
                            &data[copy..copy + span.len],
                            &pristine[span.source..span.source + span.len]
                        );
                    }
                    None => assert_eq!(new, old, "table {which} record {index} changed"),
                }
            }
            let expected = HARDEN_SPANS.iter().filter(|s| s.records[which] != 0).count();
            assert_eq!(retargeted, expected, "table {which}");
        }
        // Layout: section headers relocated, RW segment ends at EOF.
        let shoff = u32_at(&data, E_SHOFF) as usize;
        assert!(shoff > SHDR_OFF && shoff + SHDR_COUNT * SHDR_SIZE == data.len());
        assert!(rw_ends_at_eof(&data));
        // The moved tail: section contents are byte-identical; the section
        // headers match the originals except `sh_offset`, which moved with
        // the tail. The old tail region is zero (it is `.bss`-mapped now).
        let moved = shoff - (SHDR_OFF - RW_FILE_END);
        assert!(data[RW_FILE_END..BSS_FILE_END].iter().all(|&b| b == 0));
        let delta = moved - RW_FILE_END;
        let contents = SHDR_OFF - RW_FILE_END;
        assert_eq!(
            &data[moved..moved + contents],
            &pristine[RW_FILE_END..SHDR_OFF]
        );
        for i in 0..SHDR_COUNT {
            let old = SHDR_OFF + i * SHDR_SIZE;
            let new = shoff + i * SHDR_SIZE;
            assert_eq!(
                &data[new..new + 0x10],
                &pristine[old..old + 0x10],
                "shdr {i}"
            );
            assert_eq!(
                &data[new + 0x14..new + SHDR_SIZE],
                &pristine[old + 0x14..old + SHDR_SIZE]
            );
            let kind = u32_at(&pristine, old + 4);
            let offset = u32_at(&pristine, old + 0x10) as usize;
            let expected = if kind != SHT_NOBITS && (RW_FILE_END..IMAGE_LEN).contains(&offset) {
                (offset + delta) as u32
            } else {
                offset as u32
            };
            assert_eq!(
                u32_at(&data, new + 0x10),
                expected,
                "sh_offset of section {i}"
            );
        }
    }

    /// Key write + connect filters on the real library: the filter compares
    /// are branches, and their copies in both tables are pristine.
    #[test]
    fn local_range_bypass_retargets_filters() {
        let Some(pristine) = real_library() else {
            return;
        };
        let mut data = pristine.clone();
        let key = parse_key(REFERENCE_KEY).unwrap();
        key::patch(Abi::ArmV7, &mut data, &key, 0).unwrap();
        allow_local_ranges(&mut data).unwrap();
        for bypass in &RANGE_BYPASSES {
            assert_eq!(u16_at(&data, bypass.filter), bypass.bypass);
        }
        for which in 0..2 {
            let (after, _) = decode(&data, which);
            for bypass in &RANGE_BYPASSES {
                let index = bypass.span.records[which];
                let copy = copy_va_of(which, after[index - 1].delta) as usize - RW_DELTA;
                assert_eq!(after[index - 1].len as usize, bypass.span.len);
                assert_eq!(
                    &data[copy..copy + bypass.span.len],
                    &pristine[bypass.span.source..bypass.span.source + bypass.span.len],
                    "copy of the filter at {:#x} is not pristine",
                    bypass.span.source
                );
            }
        }
    }

    /// Key + connect filters + URL: the URL reads from the RX gap, the loader
    /// copy is pristine, and the pool word points at the URL.
    #[test]
    fn bootstrap_url_is_rewritten_in_the_rx_gap() {
        let Some(pristine) = real_library() else {
            return;
        };
        let mut data = pristine.clone();
        let key = parse_key(REFERENCE_KEY).unwrap();
        key::patch(Abi::ArmV7, &mut data, &key, 0).unwrap();
        allow_local_ranges(&mut data).unwrap();
        patch_bootstrap_url(&mut data, "http://192.168.1.38:8081").unwrap();

        let expected =
            "http://192.168.1.38:8081/env_settings?version=%d.%d.%d&platform=%s&store=%d";
        assert_eq!(&data[RX_END..RX_END + expected.len()], expected.as_bytes());
        assert_eq!(data[RX_END + expected.len()], 0);
        assert_eq!(u32_at(&data, URL_POOL) as u64 + URL_PC, RX_END as u64);
        assert_eq!(
            u32_at(&data, PH_RX + PH_FILESZ) as usize,
            RX_END + expected.len() + 1
        );
        assert_eq!(
            u32_at(&data, PH_RX + PH_MEMSZ) as usize,
            RX_END + expected.len() + 1
        );
        assert!(rw_ends_at_eof(&data));

        let (after, _) = decode(&data, 0);
        let copy = copy_va_of(0, after[URL_FUNC.records[0] - 1].delta) as usize - RW_DELTA;
        assert_eq!(
            &data[copy..copy + URL_FUNC.len],
            &pristine[URL_FUNC.source..URL_FUNC.source + URL_FUNC.len]
        );
    }

    /// Key write + kind-9 login fix on the real library: the 16-bit branch is
    /// now unconditional, and the covering region's copy in both T1 and T2 is
    /// byte-identical to the pristine dismiss handler (keeping the `beq`).
    #[test]
    fn keep_login_on_kick_retargets_dismiss_region() {
        let Some(pristine) = real_library() else {
            return;
        };
        let mut data = pristine.clone();
        let key = parse_key(REFERENCE_KEY).unwrap();
        key::patch(Abi::ArmV7, &mut data, &key, 0).unwrap();
        assert_eq!(u16_at(&data, KIND9_SITE), KIND9_BEQ_PRISTINE);
        let before_len = data.len();
        keep_login_on_kick(&mut data).unwrap();

        // One appended copy, byte-identical to the pristine covering region.
        let copy_off = align16(before_len);
        assert_eq!(data.len(), copy_off + KIND9_SPAN.len);
        assert_eq!(
            &data[copy_off..copy_off + KIND9_SPAN.len],
            &pristine[KIND9_SPAN.source..KIND9_SPAN.source + KIND9_SPAN.len],
            "copy is not the pristine dismiss region"
        );
        assert!(rw_ends_at_eof(&data));
        // The live branch is unconditional; the copy keeps the pristine beq.
        assert_eq!(u16_at(&data, KIND9_SITE), KIND9_B_RESTART);
        assert_eq!(
            u16_at(&data, copy_off + (KIND9_SITE - KIND9_SPAN.source)),
            KIND9_BEQ_PRISTINE
        );

        // Both covering records (T1, T2) point at the copy, extent preserved.
        for which in 0..2 {
            let index = KIND9_SPAN.records[which];
            let (after, _) = decode(&data, which);
            let copy = copy_va_of(which, after[index - 1].delta) as usize - RW_DELTA;
            assert_eq!(copy, copy_off, "table {which} record not retargeted to the copy");
            assert_eq!(after[index - 1].len as usize, KIND9_SPAN.len);
        }
    }
}
