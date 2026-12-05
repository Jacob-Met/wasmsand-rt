//! Compact host-input journal for a deterministic runner. Steps are logical
//! guest-instruction ordinals; a runner supplies the module/configuration identity.
#![forbid(unsafe_code)]

const HEADER: usize = 4 + 32 + 2;
pub const MAX_BYTES: usize = 2047;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Capacity,
    Malformed,
    WrongRun,
    StepOrder,
    UnexpectedRead,
    InputsLeft,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Input<'a> {
    pub step: u64,
    pub channel: u32,
    pub bytes: &'a [u8],
}

fn encode(mut n: u64, out: &mut Vec<u8>) {
    while n >= 128 {
        out.push((n as u8) | 128);
        n >>= 7;
    }
    out.push(n as u8);
}

fn decode(data: &[u8], cursor: &mut usize) -> Result<u64, Error> {
    let mut result = 0u64;
    for i in 0..10 {
        let b = *data.get(*cursor).ok_or(Error::Malformed)?;
        *cursor += 1;
        if i == 9 && b > 1 {
            return Err(Error::Malformed);
        }
        result |= u64::from(b & 127) << (i * 7);
        if b < 128 {
            if b == 0 && i != 0 {
                return Err(Error::Malformed);
            }
            return Ok(result);
        }
    }
    Err(Error::Malformed)
}

pub struct Recorder {
    wire: Vec<u8>,
    previous_step: u64,
}

impl Recorder {
    /// Identity binds guest bytes, initial state, engine semantics and run limits.
    pub fn new(identity: [u8; 32]) -> Self {
        let mut wire = Vec::from(*b"WTR1");
        wire.extend_from_slice(&identity);
        wire.extend_from_slice(&(HEADER as u16).to_le_bytes());
        Self {
            wire,
            previous_step: 0,
        }
    }

    /// Record returned bytes, excluding deterministic computation and guest memory.
    /// A rejected event leaves the previous valid prefix intact.
    pub fn record(&mut self, event: Input<'_>) -> Result<(), Error> {
        let delta = event
            .step
            .checked_sub(self.previous_step)
            .ok_or(Error::StepOrder)?;
        if event.bytes.len() > MAX_BYTES {
            return Err(Error::Capacity);
        }
        let mut header = Vec::with_capacity(18);
        encode(delta, &mut header);
        encode(u64::from(event.channel), &mut header);
        encode(event.bytes.len() as u64, &mut header);
        if self.wire.len() + header.len() + event.bytes.len() > MAX_BYTES {
            return Err(Error::Capacity);
        }
        self.wire.extend_from_slice(&header);
        self.wire.extend_from_slice(event.bytes);
        let length = (self.wire.len() as u16).to_le_bytes();
        self.wire[36..HEADER].copy_from_slice(&length);
        self.previous_step = event.step;
        Ok(())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.wire
    }
}

pub struct Transcript<'a> {
    entries: Vec<Input<'a>>,
}

impl<'a> Transcript<'a> {
    pub fn parse(wire: &'a [u8], identity: [u8; 32]) -> Result<Self, Error> {
        if wire.len() > MAX_BYTES || wire.len() < HEADER || &wire[..4] != b"WTR1" {
            return Err(Error::Malformed);
        }
        if wire[4..36] != identity {
            return Err(Error::WrongRun);
        }
        if usize::from(u16::from_le_bytes([wire[36], wire[37]])) != wire.len() {
            return Err(Error::Malformed);
        }
        let mut cursor = HEADER;
        let mut step = 0u64;
        let mut entries = Vec::new();
        while cursor < wire.len() {
            step = step
                .checked_add(decode(wire, &mut cursor)?)
                .ok_or(Error::Malformed)?;
            let channel =
                u32::try_from(decode(wire, &mut cursor)?).map_err(|_| Error::Malformed)?;
            let len = usize::try_from(decode(wire, &mut cursor)?).map_err(|_| Error::Malformed)?;
            let end = cursor.checked_add(len).ok_or(Error::Malformed)?;
            let bytes = wire.get(cursor..end).ok_or(Error::Malformed)?;
            entries.push(Input {
                step,
                channel,
                bytes,
            });
            cursor = end;
        }
        Ok(Self { entries })
    }

    /// Binary search the recorded input prefix at an instruction boundary.
    /// Equal-step reads are retained in call order.
    pub fn through(&self, step: u64) -> &[Input<'a>] {
        let end = self.entries.partition_point(|event| event.step <= step);
        &self.entries[..end]
    }

    pub fn replay(&self) -> Replay<'_, 'a> {
        Replay {
            remaining: &self.entries,
        }
    }
}

pub struct Replay<'t, 'a> {
    remaining: &'t [Input<'a>],
}

impl<'a> Replay<'_, 'a> {
    pub fn read(&mut self, step: u64, channel: u32) -> Result<&'a [u8], Error> {
        let (next, tail) = self.remaining.split_first().ok_or(Error::UnexpectedRead)?;
        if (next.step, next.channel) != (step, channel) {
            return Err(Error::UnexpectedRead);
        }
        self.remaining = tail;
        Ok(next.bytes)
    }
    pub fn finish(self) -> Result<(), Error> {
        if self.remaining.is_empty() {
            Ok(())
        } else {
            Err(Error::InputsLeft)
        }
    }
}

/// Locate the first true observation in a recorded run, including boundary zero.
/// The observer must replay the same initial state and monotonically retain the
/// condition once it occurs. An observer error aborts the search.
pub fn first_observed<E>(
    last_step: u64,
    mut observe: impl FnMut(u64) -> Result<bool, E>,
) -> Result<Option<u64>, E> {
    if !observe(last_step)? {
        return Ok(None);
    }
    let mut left = 0;
    let mut right = last_step;
    while left < right {
        let mid = left + (right - left) / 2;
        if observe(mid)? {
            right = mid;
        } else {
            left = mid + 1;
        }
    }
    Ok(Some(left))
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: [u8; 32] = [42; 32];

    #[test]
    fn duplicate_ordinals_strict_replay_and_prefixes() {
        let mut recorder = Recorder::new(ID);
        for (step, channel, bytes) in [
            (0, 7, &b""[..]),
            (4, 9, &b"one"[..]),
            (4, 7, &b"two"[..]),
            (u64::MAX, u32::MAX, &b"end"[..]),
        ] {
            recorder
                .record(Input {
                    step,
                    channel,
                    bytes,
                })
                .unwrap();
        }
        let tape = Transcript::parse(recorder.as_bytes(), ID).unwrap();
        assert_eq!(tape.through(0).len(), 1);
        assert_eq!(tape.through(3).len(), 1);
        assert_eq!(tape.through(4).len(), 3);
        assert_eq!(tape.through(u64::MAX).len(), 4);
        let mut replay = tape.replay();
        assert_eq!(replay.read(1, 7), Err(Error::UnexpectedRead));
        assert_eq!(replay.read(0, 7), Ok(&b""[..]));
        assert_eq!(replay.read(4, 9), Ok(&b"one"[..]));
        assert_eq!(replay.read(4, 7), Ok(&b"two"[..]));
        assert_eq!(replay.read(u64::MAX, u32::MAX), Ok(&b"end"[..]));
        assert_eq!(replay.read(0, 7), Err(Error::UnexpectedRead));
        assert_eq!(replay.finish(), Ok(()));
        assert_eq!(tape.replay().finish(), Err(Error::InputsLeft));
    }

    #[test]
    fn bounded_and_canonical_encoding() {
        let mut recorder = Recorder::new(ID);
        let payload = vec![55; MAX_BYTES - HEADER - 4];
        recorder
            .record(Input {
                step: 1,
                channel: 0,
                bytes: &payload,
            })
            .unwrap();
        assert_eq!(recorder.as_bytes().len(), MAX_BYTES);
        let before = recorder.as_bytes().to_vec();
        assert_eq!(
            recorder.record(Input {
                step: 1,
                channel: 0,
                bytes: &[]
            }),
            Err(Error::Capacity)
        );
        assert_eq!(
            recorder.record(Input {
                step: 0,
                channel: 0,
                bytes: &[]
            }),
            Err(Error::StepOrder)
        );
        assert_eq!(recorder.as_bytes(), before);
        assert!(matches!(
            Transcript::parse(&before, [0; 32]),
            Err(Error::WrongRun)
        ));
        assert!(matches!(
            Transcript::parse(&before[..HEADER], ID),
            Err(Error::Malformed)
        ));
        for suffix in [
            &[0x80, 0, 0, 0][..],
            &[0, 0, 3, 1],
            &[0x81; 10],
            &[0xff; 11],
        ] {
            let mut corrupt = before[..HEADER].to_vec();
            corrupt.extend_from_slice(suffix);
            let length = (corrupt.len() as u16).to_le_bytes();
            corrupt[36..HEADER].copy_from_slice(&length);
            assert!(matches!(
                Transcript::parse(&corrupt, ID),
                Err(Error::Malformed)
            ));
        }
    }

    #[test]
    fn search_handles_absence_extremes_and_observer_failure() {
        for boundary in [0, 1, 63, 100_000, u64::MAX] {
            let mut probes = 0;
            let result = first_observed(u64::MAX, |step| {
                probes += 1;
                Ok::<_, ()>(step >= boundary)
            });
            assert_eq!(result, Ok(Some(boundary)));
            assert!(probes <= 65);
        }
        assert_eq!(first_observed(1, |_| Ok::<_, ()>(false)), Ok(None));
        assert_eq!(
            first_observed(10, |s| if s == 10 {
                Ok(true)
            } else {
                Err("unavailable")
            }),
            Err("unavailable")
        );
    }

    // Execute a real Wasm numeric guest. Its application counter marks three
    // input-read ordinals. Verify raw floating-point payload bits, memory writes
    // and the final offset survive a new module instance and a fresh store.
    #[test]
    fn wasmi_replays_input_bits_and_memory_in_a_fresh_instance() {
        use wasmi::{Caller, Engine, Linker, Module, Store};
        let engine = Engine::default();
        let bytes = wat::parse_str(
            r#"(module
          (import "journal" "read" (func $read (param i32 i32) (result i64)))
          (memory (export "memory") 1)
          (func (export "run") (result i32)
            i32.const 0 i32.const 3 i32.const 1 call $read i64.store
            i32.const 8 i32.const 8 i32.const 7 call $read f64.reinterpret_i64 f64.store
            i32.const 16 i32.const 14 i32.const 1 call $read i64.store i32.const 24))"#,
        )
        .unwrap();
        let module = Module::new(&engine, &bytes[..]).unwrap();
        fn run<F: FnMut(u64, u32) -> u64>(engine: &Engine, module: &Module, reader: F) -> Vec<u8> {
            let mut store = Store::new(engine, reader);
            let mut linker = Linker::new(engine);
            linker
                .func_wrap(
                    "journal",
                    "read",
                    |mut c: Caller<'_, F>, step: i32, channel: i32| -> i64 {
                        c.data_mut()(step as u64, channel as u32) as i64
                    },
                )
                .unwrap();
            let i = linker
                .instantiate(&mut store, module)
                .unwrap()
                .start(&mut store)
                .unwrap();
            let end = i
                .get_typed_func::<(), i32>(&store, "run")
                .unwrap()
                .call(&mut store, ())
                .unwrap();
            i.get_memory(&store, "memory").unwrap().data(&store)[..end as usize].to_vec()
        }
        let mut recorder = Recorder::new(ID);
        let values = [0u64, 0x7ff8_0000_0000_1234, 0xfeab_cdef_dead_beef];
        let mut values_iter = values.into_iter();
        let first = run(&engine, &module, |step, channel| {
            let value = values_iter.next().unwrap();
            recorder
                .record(Input {
                    step,
                    channel,
                    bytes: &value.to_le_bytes(),
                })
                .unwrap();
            value
        });
        let data = recorder.as_bytes();
        let tape = Transcript::parse(data, ID).unwrap();
        assert!(data.len() < 80);
        let mut cursor = tape.replay();
        let second = run(&engine, &module, |step, channel| {
            u64::from_le_bytes(cursor.read(step, channel).unwrap().try_into().unwrap())
        });
        cursor.finish().unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first,
            values
                .into_iter()
                .flat_map(u64::to_le_bytes)
                .collect::<Vec<_>>()
        );
    }
    #[test]
    fn instruction_prefix_search_finds_documented_integer_arithmetic_trap() {
        use wasmi::{core::TrapCode, Caller, Engine, Linker, Module, Store};
        // Explicit instruction boundaries in this controlled arithmetic workload:
        // push numerator, read denominator, divide. No ambient host imports.
        let engine = Engine::default();
        let bytes = wat::parse_str(
            r#"(module
          (import "trace" "stop" (func $stop (param i32) (result i32)))
          (import "trace" "denominator" (func $read (result i32)))
          (func (export "run")
            i32.const 1 call $stop if return end i32.const 42
            i32.const 2 call $stop if return end call $read
            i32.const 3 call $stop if return end i32.div_s drop))"#,
        )
        .unwrap();
        let module = Module::new(&engine, &bytes[..]).unwrap();
        let mut recorder = Recorder::new(ID);
        recorder
            .record(Input {
                step: 2,
                channel: 0,
                bytes: &0i32.to_le_bytes(),
            })
            .unwrap();
        let tape = Transcript::parse(recorder.as_bytes(), ID).unwrap();
        let observe = |limit| -> Result<bool, wasmi::Error> {
            let mut store = Store::new(&engine, (limit, tape.replay()));
            let mut linker = Linker::new(&engine);
            linker.func_wrap(
                "trace",
                "stop",
                |c: Caller<'_, (u64, Replay)>, step: i32| i32::from(step as u64 > c.data().0),
            )?;
            linker.func_wrap(
                "trace",
                "denominator",
                |mut c: Caller<'_, (u64, Replay)>| {
                    i32::from_le_bytes(c.data_mut().1.read(2, 0).unwrap().try_into().unwrap())
                },
            )?;
            let instance = linker.instantiate(&mut store, &module)?.start(&mut store)?;
            let result = instance
                .get_typed_func::<(), ()>(&store, "run")?
                .call(&mut store, ());
            match result {
                Ok(()) => Ok(false),
                Err(e) if e.as_trap_code() == Some(TrapCode::IntegerDivisionByZero) => Ok(true),
                Err(e) => Err(e),
            }
        };
        assert_eq!(first_observed(100, observe).unwrap(), Some(3));
    }
}
