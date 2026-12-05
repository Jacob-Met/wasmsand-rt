//! A fixed-shape, copy-on-write guest image. Snapshot memory, raw global bits
//! and nullable function table entries are shared by all instances. An instance
//! exposes no mutable reference into its base, so every write passes its barrier.
use std::sync::Arc;

pub const PAGE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutOfBounds;

#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResetCounts {
    pub pages: usize,
    pub globals: usize,
    pub table_entries: usize,
}

#[derive(Clone)]
pub struct Zygote(Arc<Image>);

struct Image {
    memory: Vec<u8>,
    globals: Vec<u64>,
    table: Vec<Option<u32>>,
}

impl Zygote {
    pub fn new(memory: Vec<u8>, globals: Vec<u64>, table: Vec<Option<u32>>) -> Self {
        Self(Arc::new(Image {
            memory,
            globals,
            table,
        }))
    }

    pub fn instantiate(&self) -> Instance {
        let pages = self.0.memory.len().div_ceil(PAGE_BYTES);
        Instance {
            base: self.clone(),
            pages: Overlay::new(pages),
            globals: Overlay::new(self.0.globals.len()),
            table: Overlay::new(self.0.table.len()),
        }
    }
}

/// Level zero marks changed slots. Each higher level marks nonempty words in
/// its child level. Draining starts at the root and only visits marked edges.
struct DirtyBits {
    levels: Vec<Vec<u64>>,
}

impl DirtyBits {
    fn new(mut slots: usize) -> Self {
        let mut levels = Vec::new();
        while slots > 0 {
            slots = slots.div_ceil(64);
            levels.push(vec![0; slots]);
            if slots == 1 {
                break;
            }
        }
        Self { levels }
    }

    fn mark(&mut self, mut index: usize) {
        for level in &mut self.levels {
            let word = index / 64;
            let bits = &mut level[word];
            let was_empty = *bits == 0;
            *bits |= 1u64 << (index % 64);
            if !was_empty {
                break;
            }
            index = word;
        }
    }

    fn drain(&mut self, mut visit: impl FnMut(usize)) {
        if !self.levels.is_empty() {
            self.drain_word(self.levels.len() - 1, 0, &mut visit);
        }
    }

    fn drain_word(&mut self, level: usize, word: usize, visit: &mut impl FnMut(usize)) {
        let mut bits = std::mem::take(&mut self.levels[level][word]);
        while bits != 0 {
            let index = word * 64 + bits.trailing_zeros() as usize;
            bits &= bits - 1;
            if level == 0 {
                visit(index);
            } else {
                self.drain_word(level - 1, index, visit);
            }
        }
    }
}

struct Overlay<T> {
    slots: Vec<Option<T>>,
    dirty: DirtyBits,
}

impl<T> Overlay<T> {
    fn new(size: usize) -> Self {
        Self {
            slots: (0..size).map(|_| None).collect(),
            dirty: DirtyBits::new(size),
        }
    }

    fn set(&mut self, index: usize, value: T) -> Result<(), OutOfBounds> {
        let slot = self.slots.get_mut(index).ok_or(OutOfBounds)?;
        if slot.is_none() {
            self.dirty.mark(index);
        }
        *slot = Some(value);
        Ok(())
    }

    fn reset(&mut self) -> usize {
        let mut count = 0;
        let slots = &mut self.slots;
        self.dirty.drain(|i| {
            slots[i] = None;
            count += 1;
        });
        count
    }
}

pub struct Instance {
    base: Zygote,
    pages: Overlay<Box<[u8; PAGE_BYTES]>>,
    globals: Overlay<u64>,
    table: Overlay<Option<u32>>,
}

impl Instance {
    pub fn memory_len(&self) -> usize {
        self.base.0.memory.len()
    }

    fn check_range(&self, offset: usize, len: usize) -> Result<(), OutOfBounds> {
        let remaining = self.memory_len().checked_sub(offset).ok_or(OutOfBounds)?;
        if len > remaining {
            return Err(OutOfBounds);
        }
        Ok(())
    }

    pub fn read(&self, mut offset: usize, mut dst: &mut [u8]) -> Result<(), OutOfBounds> {
        self.check_range(offset, dst.len())?;
        while !dst.is_empty() {
            let pos = offset % PAGE_BYTES;
            let n = dst.len().min(PAGE_BYTES - pos);
            if let Some(page) = &self.pages.slots[offset / PAGE_BYTES] {
                dst[..n].copy_from_slice(&page[pos..pos + n]);
            } else {
                dst[..n].copy_from_slice(&self.base.0.memory[offset..offset + n]);
            }
            offset += n;
            dst = &mut dst[n..];
        }
        Ok(())
    }

    pub fn write(&mut self, mut offset: usize, mut src: &[u8]) -> Result<(), OutOfBounds> {
        self.check_range(offset, src.len())?;
        while !src.is_empty() {
            let index = offset / PAGE_BYTES;
            let pos = offset % PAGE_BYTES;
            let n = src.len().min(PAGE_BYTES - pos);
            let slot = &mut self.pages.slots[index];
            let page = slot.get_or_insert_with(|| {
                let start = offset - pos;
                let len = (self.base.0.memory.len() - start).min(PAGE_BYTES);
                let mut page = Box::new([0; PAGE_BYTES]);
                page[..len].copy_from_slice(&self.base.0.memory[start..start + len]);
                self.pages.dirty.mark(index);
                page
            });
            page[pos..pos + n].copy_from_slice(&src[..n]);
            offset += n;
            src = &src[n..];
        }
        Ok(())
    }

    pub fn global(&self, index: usize) -> Result<u64, OutOfBounds> {
        self.globals
            .slots
            .get(index)
            .map(|slot| slot.unwrap_or(self.base.0.globals[index]))
            .ok_or(OutOfBounds)
    }

    pub fn set_global(&mut self, index: usize, bits: u64) -> Result<(), OutOfBounds> {
        self.globals.set(index, bits)
    }

    pub fn table(&self, index: usize) -> Result<Option<u32>, OutOfBounds> {
        self.table
            .slots
            .get(index)
            .map(|slot| slot.unwrap_or(self.base.0.table[index]))
            .ok_or(OutOfBounds)
    }

    pub fn set_table(&mut self, index: usize, fun: Option<u32>) -> Result<(), OutOfBounds> {
        self.table.set(index, fun)
    }

    pub fn reset(&mut self) -> ResetCounts {
        ResetCounts {
            pages: self.pages.reset(),
            globals: self.globals.reset(),
            table_entries: self.table.reset(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{hint::black_box, time::Instant};

    #[test]
    fn hierarchical_boundaries_and_repeated_marks() {
        let mut bits = DirtyBits::new(262146);
        let indices = [0, 63, 64, 4095, 4096, 262143, 262144, 262145];
        for i in indices.into_iter().rev() {
            bits.mark(i);
            bits.mark(i);
        }
        let mut seen = Vec::new();
        bits.drain(|i| seen.push(i));
        assert_eq!(seen, indices);
        bits.drain(|_| panic!("dirty bit survived reset"));
        bits.mark(262145);
        bits.drain(|i| assert_eq!(i, 262145));
    }

    #[test]
    fn checked_writes_are_atomic_and_instances_are_isolated() {
        let orig: Vec<u8> = (0..PAGE_BYTES + 7).map(|i| (i % 251) as u8).collect();
        let z = Zygote::new(
            orig.clone(),
            vec![0x7ff8_0000_0000_1035],
            vec![Some(17), None],
        );
        let (mut a, b) = (z.instantiate(), z.instantiate());
        a.write(PAGE_BYTES - 1, &[1, 2, 3]).unwrap();
        a.set_global(0, u64::MAX).unwrap();
        a.set_table(0, None).unwrap();
        a.set_table(1, Some(8)).unwrap();
        assert_eq!(a.write(orig.len() - 1, &[3, 4]), Err(OutOfBounds));
        assert_eq!(a.write(usize::MAX, &[8]), Err(OutOfBounds));
        assert_eq!(a.write(orig.len(), &[]), Ok(()));
        assert_eq!(a.set_table(2, None), Err(OutOfBounds));
        assert_eq!(a.set_global(1, 0), Err(OutOfBounds));
        let mut bytes = vec![0; orig.len()];
        b.read(0, &mut bytes).unwrap();
        assert_eq!(bytes, orig);
        a.read(0, &mut bytes).unwrap();
        let mut changed = orig.clone();
        changed[PAGE_BYTES - 1..PAGE_BYTES + 2].copy_from_slice(&[1, 2, 3]);
        assert_eq!(bytes, changed);
        assert_eq!((b.table(0), b.table(1)), (Ok(Some(17)), Ok(None)));
        assert_eq!(b.global(0), Ok(0x7ff8_0000_0000_1035));
        assert_eq!(
            a.reset(),
            ResetCounts {
                pages: 2,
                globals: 1,
                table_entries: 2
            }
        );
        a.read(0, &mut bytes).unwrap();
        assert_eq!(bytes, orig);
        assert_eq!((a.table(0), a.table(1)), (Ok(Some(17)), Ok(None)));
        assert_eq!(a.global(0), b.global(0));
        assert_eq!(a.reset(), ResetCounts::default());
        let mut empty = Zygote::new(vec![], vec![], vec![]).instantiate();
        assert_eq!(empty.reset(), ResetCounts::default());
        assert_eq!(empty.read(0, &mut []), Ok(()));
        assert_eq!(empty.write(0, &[0]), Err(OutOfBounds));
    }

    fn next(seed: &mut u64) -> usize {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed as usize
    }

    #[test]
    fn tenant_reuse_2000_trials() {
        const SIZE: usize = 64 * 1024 * 1024;
        let z = Zygote::new(
            (0..SIZE).map(|i| (i % 251) as u8).collect(),
            (0..257).collect(),
            (0..257).map(Some).collect(),
        );
        let mut sandbox = z.instantiate();
        let mut eager = z.0.memory.clone();
        let mut eg = z.0.globals.clone();
        let mut et = z.0.table.clone();
        let mut sparse_times = Vec::new();
        let mut full_times = Vec::new();
        let mut seed = 0x4d595df4d0f33173;
        for trial in 0..2000 {
            let mut offsets = Vec::new();
            let writes = 1 + next(&mut seed) % 32;
            for _ in 0..writes {
                let off = next(&mut seed) % (SIZE - 7);
                let val = (next(&mut seed) as u64).to_le_bytes();
                sandbox.write(off, &val).unwrap();
                eager[off..off + 8].copy_from_slice(&val);
                let idx = off % 257;
                sandbox.set_global(idx, seed).unwrap();
                eg[idx] = seed;
                let item = if seed % 2 == 0 {
                    None
                } else {
                    Some(seed as u32)
                };
                sandbox.set_table(idx, item).unwrap();
                et[idx] = item;
                offsets.push(off);
            }
            // Validate dirty state before timing, including overlapping page writes.
            for &off in &offsets {
                let mut x = [0; 8];
                sandbox.read(off, &mut x).unwrap();
                assert_eq!(x, eager[off..off + 8]);
                assert_eq!(sandbox.global(off % 257), Ok(eg[off % 257]));
                assert_eq!(sandbox.table(off % 257), Ok(et[off % 257]));
            }
            let mut sparse = || {
                let t = Instant::now();
                black_box(sandbox.reset());
                sparse_times.push(t.elapsed().as_nanos());
            };
            let mut full = || {
                let t = Instant::now();
                black_box(&mut eager).copy_from_slice(black_box(&z.0.memory));
                black_box(&mut eg).copy_from_slice(black_box(&z.0.globals));
                black_box(&mut et).copy_from_slice(black_box(&z.0.table));
                full_times.push(t.elapsed().as_nanos());
            };
            if trial % 2 == 0 {
                sparse();
                full();
            } else {
                full();
                sparse();
            }
            // No overlay may survive, including slots outside the requested range.
            assert!(sandbox.pages.slots.iter().all(Option::is_none));
            assert!(sandbox.globals.slots.iter().all(Option::is_none));
            assert!(sandbox.table.slots.iter().all(Option::is_none));
            for off in offsets {
                let mut x = [0; 8];
                sandbox.read(off, &mut x).unwrap();
                assert_eq!(x, z.0.memory[off..off + 8]);
                assert_eq!(sandbox.global(off % 257), Ok(z.0.globals[off % 257]));
                assert_eq!(sandbox.table(off % 257), Ok(z.0.table[off % 257]));
            }
        }
        let mut visible = vec![0; SIZE];
        sandbox.read(0, &mut visible).unwrap();
        assert_eq!(visible, z.0.memory);
        if std::env::var_os("WSAND_EMIT_RESET_SAMPLES").is_some() {
            println!("sparse_ns={sparse_times:?}");
            println!("memcpy_ns={full_times:?}");
        }
        sparse_times.sort_unstable();
        full_times.sort_unstable();
        println!(
            "2000 paired 64MiB resets (1..32 writes), P50/P99/max ns sparse={}/{}/{} full={}/{}/{}",
            sparse_times[999],
            sparse_times[1979],
            sparse_times[1999],
            full_times[999],
            full_times[1979],
            full_times[1999]
        );
        assert!(sparse_times[1979] < 50_000);
    }
}
