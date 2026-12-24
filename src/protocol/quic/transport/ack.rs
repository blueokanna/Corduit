//! QUIC ACK ranges, RFC 9000 §19.3.1. The wire codec represents the first
//! range with a zero gap and all lengths as inclusive high minus low.
use std::collections::BTreeSet;

/// Report the four newest contiguous runs in a single descending pass.
pub(super) fn encode(acked: &BTreeSet<u64>) -> Vec<(u64, u64)> {
    let mut packets = acked.iter().rev();
    let Some(mut low) = packets.next().copied() else {
        return Vec::new();
    };
    let mut ranges = Vec::with_capacity(4);
    let mut current = (0, 0);
    for &pn in packets {
        if low - pn == 1 {
            current.1 += 1;
        } else {
            ranges.push(current);
            if ranges.len() == 4 {
                return ranges;
            }
            current = (low - pn - 2, 0);
        }
        low = pn;
    }
    ranges.push(current);
    ranges
}

/// Validate the entire decoder output before releasing any recovery state.
/// Reuse its allocation for descending inclusive packet-number intervals.
pub(super) fn intervals(mut high: u64, mut ranges: Vec<(u64, u64)>) -> Option<Vec<(u64, u64)>> {
    let (first, rest) = ranges.split_first_mut()?;
    if first.0 != 0 {
        return None;
    }
    let mut low = high.checked_sub(first.1)?;
    *first = (low, high);
    for range in rest {
        high = low.checked_sub(range.0.checked_add(2)?)?;
        low = high.checked_sub(range.1)?;
        *range = (low, high);
    }
    Some(ranges)
}
