//! The code-range region tables the client walks at login (a self-check).
//!
//! Each table is an array of 12-byte records `(a, b, c)` in delta form. The
//! walk starts from record 0 and ends at the first record whose `len` is zero:
//!
//! - `delta_i = a_i - a_{i-1} - b_{i-1} - c_{i-1}` (the address relative to
//!   the table base),
//! - `len_i = a_i - b_i + b_{i-1}`,
//! - `x454_i = c_i - b_i - c_{i-1}` (a selector the walk reads).
//!
//! Editing a region means pointing its covering record at a pristine copy,
//! which changes `a`, `b`, `c` of that record and of every record after it.
//! [`retarget`] performs that fixup so every other record decodes unchanged.
use anyhow::{Result, bail, ensure};

/// One raw record: `(a, b, c)`.
pub(super) type Raw = (u32, u32, u32);

/// One decoded record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Record {
    /// `addr - table base`, modulo 2^32.
    pub delta: u32,
    pub len: u32,
    pub x454: u32,
}

/// Decode the region walk from record 0 (the base) to the terminator.
/// Returns the decoded records (index `i` describes raw record `i + 1`) and
/// the terminator's index in the raw table.
pub(super) fn walk(records: &[Raw]) -> Result<(Vec<Record>, usize)> {
    let (mut pa, mut pb, mut pc) = records[0];
    let mut out = Vec::with_capacity(records.len());
    for (index, &(a, b, c)) in records.iter().enumerate().skip(1) {
        let delta = a.wrapping_sub(pa).wrapping_sub(pb).wrapping_sub(pc);
        let len = a.wrapping_sub(b).wrapping_add(pb);
        let x454 = c.wrapping_sub(b).wrapping_sub(pc);
        out.push(Record { delta, len, x454 });
        pa = a;
        pb = b;
        pc = c;
        if len == 0 {
            ensure!(
                index == records.len() - 1,
                "region table ends early at record {index}"
            );
            return Ok((out, index));
        }
    }
    bail!("region table has no terminator");
}

/// Retarget record `index` at `new_va` (an address in a table whose base is
/// `table_va`), preserving its length and `x454`, and propagate the fixup
/// through every following record up to the terminator.
pub(super) fn retarget(
    records: &mut [Raw],
    original: &[Record],
    table_va: u64,
    index: usize,
    new_va: u64,
) -> Result<()> {
    ensure!(index > 0 && index <= original.len(), "record out of range");
    let target = original[index - 1];
    let delta = (new_va - table_va) as u32;
    let (a_prev, b_prev, c_prev) = records[index - 1];
    let a_new = a_prev
        .wrapping_add(b_prev)
        .wrapping_add(c_prev)
        .wrapping_add(delta);
    let b_new = a_new.wrapping_add(b_prev).wrapping_sub(target.len);
    let c_new = target.x454.wrapping_add(b_new).wrapping_add(c_prev);
    records[index] = (a_new, b_new, c_new);
    for j in index + 1..=original.len() {
        let orig = original[j - 1];
        let (a_prev, b_prev, c_prev) = records[j - 1];
        let a = a_prev
            .wrapping_add(b_prev)
            .wrapping_add(c_prev)
            .wrapping_add(orig.delta);
        let b = a.wrapping_add(b_prev).wrapping_sub(orig.len);
        let c = orig.x454.wrapping_add(b).wrapping_add(c_prev);
        records[j] = (a, b, c);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The region-table fixup must leave every other record untouched.
    #[test]
    fn retarget_preserves_all_other_records() {
        const TABLE_VA: u64 = 0x80_0000;
        // Synthetic 5-record table with a terminator.
        let mut records = vec![(0u32, 1u32, 2u32)];
        for i in 0..5u32 {
            // Well-formed chain: a_i = a_{i-1}+b_{i-1}+c_{i-1}+delta.
            let (a_prev, b_prev, c_prev) = *records.last().unwrap();
            let len = if i == 4 { 0 } else { 100 + i };
            let a = a_prev
                .wrapping_add(b_prev)
                .wrapping_add(c_prev)
                .wrapping_add(0x1000);
            let b = a.wrapping_add(b_prev).wrapping_sub(len);
            records.push((a, b, 7 * i));
        }
        let (original, term) = walk(&records).unwrap();
        assert_eq!(term, 5);
        let mut patched = records.clone();
        retarget(&mut patched, &original, TABLE_VA, 2, TABLE_VA + 0x9000).unwrap();
        let (after, _) = walk(&patched).unwrap();
        assert_eq!(after[1].delta, 0x9000);
        assert_eq!(after[1].len, original[1].len);
        assert_eq!(after[1].x454, original[1].x454);
        for (i, (o, n)) in original.iter().zip(&after).enumerate() {
            if i != 1 {
                assert_eq!(o, n, "record {} changed", i + 1);
            }
        }
    }
}
