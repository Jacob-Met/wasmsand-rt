//! Checked Wasm32 hostcall input. Host-side parsing and dispatch consume owned bytes.
//! Writers must use the same memory guard as the batch reader.
#![forbid(unsafe_code)]

use std::ops::Range;
use std::sync::RwLock;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuestBuffer {
    pub memory: u32,
    pub ptr: u32,
    pub len: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceError {
    UnknownMemory,
    OutOfBounds,
    OverBudget,
    AllocationFailed,
    PoisonedMemory,
}

/// Return a half-open range. The exclusive end can equal 2^32, even though a
/// Wasm32 pointer cannot encode that address. Empty ranges still need a valid start.
pub fn checked_range(ptr: u32, len: u32, memory_bytes: u64) -> Result<Range<u64>, FenceError> {
    let start = u64::from(ptr);
    let end = start
        .checked_add(u64::from(len))
        .ok_or(FenceError::OutOfBounds)?;
    if end > memory_bytes.min(1u64 << 32) {
        return Err(FenceError::OutOfBounds);
    }
    Ok(start..end)
}

fn resolve(memories: &[Vec<u8>], buffer: GuestBuffer) -> Result<&[u8], FenceError> {
    let index = usize::try_from(buffer.memory).map_err(|_| FenceError::UnknownMemory)?;
    let memory = memories.get(index).ok_or(FenceError::UnknownMemory)?;
    let range = checked_range(buffer.ptr, buffer.len, memory.len() as u64)?;
    // Both ends are <= the usize length of the selected backing allocation.
    memory
        .get(range.start as usize..range.end as usize)
        .ok_or(FenceError::OutOfBounds)
}

/// Validate all descriptors and budgets, then copy each slice exactly once.
/// One read guard covers validation, memory selection and every copy. Returned
/// buffers retain neither aliases into guest memory nor a lock during host use.
pub fn snapshot(
    memories: &RwLock<Vec<Vec<u8>>>,
    buffers: &[GuestBuffer],
    max_buffers: usize,
    max_bytes: u64,
) -> Result<Vec<Vec<u8>>, FenceError> {
    if buffers.len() > max_buffers {
        return Err(FenceError::OverBudget);
    }
    let memories = memories.read().map_err(|_| FenceError::PoisonedMemory)?;
    let mut remaining = max_bytes;
    let mut spans = Vec::new();
    spans
        .try_reserve_exact(buffers.len())
        .map_err(|_| FenceError::AllocationFailed)?;
    for &buffer in buffers {
        let span = resolve(&memories, buffer)?;
        remaining = remaining
            .checked_sub(u64::from(buffer.len))
            .ok_or(FenceError::OverBudget)?;
        spans.push(span);
    }
    let mut copies = Vec::new();
    copies
        .try_reserve_exact(spans.len())
        .map_err(|_| FenceError::AllocationFailed)?;
    for span in spans {
        let mut copy = Vec::new();
        copy.try_reserve_exact(span.len())
            .map_err(|_| FenceError::AllocationFailed)?;
        copy.extend_from_slice(span);
        copies.push(copy);
    }
    Ok(copies)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    fn buf(memory: u32, ptr: u32, len: u32) -> GuestBuffer {
        GuestBuffer { memory, ptr, len }
    }

    #[test]
    fn wasm32_exclusive_end_and_empty_ranges_match_widened_reference() {
        let points = [0, 1, 2, 65535, 65536, 1 << 31, u32::MAX - 1, u32::MAX];
        let sizes = [0, 1, 65536, (1 << 32) - 1, 1 << 32, (1 << 32) + 1, u64::MAX];
        for ptr in points {
            for len in points {
                for bytes in sizes {
                    let end = u128::from(ptr) + u128::from(len);
                    let expected = end <= u128::from(bytes) && end <= (1u128 << 32);
                    let actual = checked_range(ptr, len, bytes);
                    assert_eq!(
                        actual.is_ok(),
                        expected,
                        "ptr={ptr} len={len} memory={bytes}"
                    );
                    if let Ok(range) = actual {
                        assert_eq!(range, u64::from(ptr)..end as u64);
                    }
                }
            }
        }
    }

    #[test]
    fn selects_memory_and_returns_detached_bytes() {
        let memories = RwLock::new(vec![vec![1, 2, 3], vec![4, 5, 6, 7]]);
        let descriptors = [buf(1, 1, 2), buf(0, 1, 2), buf(1, 4, 0), buf(1, 2, 2)];
        let result = snapshot(&memories, &descriptors, 4, 6).unwrap();
        memories.write().unwrap().clear();
        assert_eq!(result, vec![vec![5, 6], vec![2, 3], vec![], vec![6, 7]]);
    }

    #[test]
    fn rejects_missing_memory_invalid_tail_and_budget_excess() {
        let memories = RwLock::new(vec![vec![8; 4]]);
        let valid = buf(0, 1, 2);
        for (tail, expected) in [
            (buf(1, 0, 0), FenceError::UnknownMemory),
            (buf(0, 5, 0), FenceError::OutOfBounds),
            (buf(0, u32::MAX, 2), FenceError::OutOfBounds),
            (buf(0, 3, 2), FenceError::OutOfBounds),
        ] {
            assert_eq!(snapshot(&memories, &[valid, tail], 2, 8), Err(expected));
        }
        assert_eq!(
            snapshot(&memories, &[valid, valid], 2, 3),
            Err(FenceError::OverBudget)
        );
        assert_eq!(
            snapshot(&memories, &[buf(0, 4, 0)], 0, 0),
            Err(FenceError::OverBudget)
        );
        assert_eq!(snapshot(&memories, &[], 0, 0), Ok(vec![]));
    }

    #[test]
    fn concurrent_replacements_preserve_one_cross_memory_generation() {
        let memories = Arc::new(RwLock::new(vec![vec![0; 128], vec![255; 128]]));
        let start = Arc::new(Barrier::new(2));
        let other = Arc::clone(&memories);
        let begin = Arc::clone(&start);
        let writer = std::thread::spawn(move || {
            begin.wait();
            for value in (0u8..=255).cycle().take(4096) {
                let mut locked = other.write().unwrap();
                locked[0].fill(value);
                locked[1].fill(!value);
            }
        });
        let descriptors = [buf(1, 8, 80), buf(0, 16, 64), buf(1, 32, 32)];
        start.wait();
        for _ in 0..4096 {
            let copy = snapshot(&memories, &descriptors, 3, 176).unwrap();
            let generation = copy[1][0];
            assert!(copy[0].iter().chain(&copy[2]).all(|&b| b == !generation));
            assert!(copy[1].iter().all(|&b| b == generation));
        }
        writer.join().unwrap();
    }
}
