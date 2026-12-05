//! Fixed, bounded WebAssembly conformance cases for the production runtimes.
//! Language semantics, allocation and fuel policies, and runtime NaN
//! canonicalization have separate expectations. The fixtures import nothing.
#![forbid(unsafe_code)]
use std::time::{Duration, Instant};
use wasmi::core::TrapCode;
use wsand_core::{Limits, RunPhase, Sandbox};
pub const CASES: usize = 250;
pub const MAX_BRANCH_TARGETS: u32 = 65536;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shape {
    pub instructions: u32,
    pub branch_targets: u32,
    pub locals: u32,
    pub body_count: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenError {
    Bytes,
    Decode,
    Bodies,
    Locals,
    BranchTargets,
    Instructions,
}
/// Structural work limits for the corpus. Engine validation remains mandatory.
pub fn inspect(bytes: &[u8]) -> Result<Shape, ScreenError> {
    use wasmparser::{Operator, Parser, Payload};
    if bytes.len() > 128 * 1024 {
        return Err(ScreenError::Bytes);
    }
    let mut s = Shape::default();
    for record in Parser::new(0).parse_all(bytes) {
        if let Payload::CodeSectionEntry(body) = record.map_err(|_| ScreenError::Decode)? {
            s.body_count += 1;
            if s.body_count > 32 {
                return Err(ScreenError::Bodies);
            }
            for local in body.get_locals_reader().map_err(|_| ScreenError::Decode)? {
                let (n, _) = local.map_err(|_| ScreenError::Decode)?;
                s.locals = s.locals.checked_add(n).ok_or(ScreenError::Locals)?;
                if s.locals > 4096 {
                    return Err(ScreenError::Locals);
                }
            }
            let mut ops = body
                .get_operators_reader()
                .map_err(|_| ScreenError::Decode)?;
            while !ops.eof() {
                let op = ops.read().map_err(|_| ScreenError::Decode)?;
                s.instructions += 1;
                if s.instructions > 16384 {
                    return Err(ScreenError::Instructions);
                }
                if let Operator::BrTable { targets } = op {
                    s.branch_targets = s
                        .branch_targets
                        .checked_add(targets.len())
                        .ok_or(ScreenError::BranchTargets)?;
                    if s.branch_targets > MAX_BRANCH_TARGETS {
                        return Err(ScreenError::BranchTargets);
                    }
                }
            }
        }
    }
    Ok(s)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Meaning {
    Value(i32),
    DivideZero,
    Overflow,
    MemoryBounds,
    TableBounds,
    NullEntry,
    Unreachable,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Language,
    Fuel,
    InitialMemory,
    CanonicalNan,
}
#[derive(Debug)]
pub struct Fixture {
    pub ordinal: usize,
    pub binary: Vec<u8>,
    pub meaning: Meaning,
    pub policy: Policy,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub ordinal: usize,
    pub details: String,
}
fn fail(i: usize, e: impl std::fmt::Display) -> Failure {
    Failure {
        ordinal: i,
        details: e.to_string(),
    }
}
fn mixed(mut x: u32) -> u32 {
    x ^= x >> 16;
    x = x.wrapping_mul(0x7feb352d);
    x ^= x >> 15;
    x = x.wrapping_mul(0x846ca68b);
    x ^ (x >> 16)
}

/// Exactly 250 reproducible modules from fixed instruction templates. Every
/// generated branch table is at most 65,536 labels and every loop is finite.
pub fn fixture(i: usize, seed: u32) -> Result<Fixture, Failure> {
    if i >= CASES {
        return Err(fail(i, "fixture index out of range"));
    }
    let k = i / 20;
    let word = mixed(seed ^ i as u32);
    let a = word as i32;
    let b = mixed(word) as i32;
    let mut header = String::new();
    let mut policy = Policy::Language;
    let mut entry_override = None;
    let numeric = |op: &str, a: i32, b: i32| format!("i32.const {a} i32.const {b} i32.{op}");
    let memory = "(memory 1 2)";
    let table = "(type $t (func (result i32))) (table 2 2 funcref) (func $helper (type $t) i32.const 77) (elem (i32.const 0) $helper)";
    let (body, meaning) = match i % 20 {
        0 => (numeric("add", a, b), Meaning::Value(a.wrapping_add(b))),
        1 => (numeric("mul", a, b), Meaning::Value(a.wrapping_mul(b))),
        2 => {
            let (x, y) = match k % 4 {
                0 => (i32::MIN, -1),
                1 => (a, 0),
                _ => (a, b | 1),
            };
            let expected = if y == 0 {
                Meaning::DivideZero
            } else if let Some(v) = x.checked_div(y) {
                Meaning::Value(v)
            } else {
                Meaning::Overflow
            };
            (numeric("div_s", x, y), expected)
        }
        3 => {
            let (x, y) = if k % 2 == 0 {
                (i32::MIN, -1)
            } else {
                (a, b | 1)
            };
            (numeric("rem_s", x, y), Meaning::Value(x.wrapping_rem(y)))
        }
        4 => (
            numeric("shr_u", a, b),
            Meaning::Value(((a as u32) >> (b as u32 % 32)) as i32),
        ),
        5 => (
            numeric("rotl", a, b),
            Meaning::Value(a.rotate_left(b as u32)),
        ),
        6 => {
            let x = if k % 2 == 0 {
                i64::MIN
            } else {
                (a as i64) << 32 | b as u32 as i64
            };
            (
                format!("i64.const {x} i64.const -1 i64.div_s i32.wrap_i64"),
                if x == i64::MIN {
                    Meaning::Overflow
                } else {
                    Meaning::Value((-x) as i32)
                },
            )
        }
        7 | 8 => {
            header = memory.into();
            let addr = if i % 20 == 7 {
                65532 - (k % 4) as i32
            } else {
                65533 + (k % 3) as i32
            };
            (
                format!(
                    "i32.const {addr} i32.const {a} i32.store align=1 i32.const {addr} i32.load align=1"
                ),
                if addr <= 65532 {
                    Meaning::Value(a)
                } else {
                    Meaning::MemoryBounds
                },
            )
        }
        9 => {
            header = table.into();
            let j = (k % 3) as i32;
            (
                format!("i32.const {j} call_indirect (type $t)"),
                match j {
                    0 => Meaning::Value(77),
                    1 => Meaning::NullEntry,
                    _ => Meaning::TableBounds,
                },
            )
        }
        10 => {
            let n = [0_u32, 1, 4, 127, 128, 4096, 65536][k % 7];
            let index = match k % 3 {
                0 => 0,
                1 => n.saturating_sub(1),
                _ => n,
            };
            let labels = (0..n)
                .map(|j| if j % 3 == 0 { " $hit" } else { " $default" })
                .collect::<String>();
            (
                format!(
                    "block $done (result i32) block $default block $hit i32.const {index} br_table{labels} $default end i32.const 1 br $done end i32.const 0 end"
                ),
                Meaning::Value(i32::from(index < n && index % 3 == 0)),
            )
        }
        11 => {
            header = memory.into();
            (
                format!("i32.const 1 memory.grow i32.const {a} i32.xor"),
                Meaning::Value(1 ^ a),
            )
        }
        12 => {
            policy = Policy::InitialMemory;
            header = "(memory 2 2)".into();
            ("memory.size".into(), Meaning::Value(2))
        }
        13 => {
            policy = Policy::Fuel;
            let count = 19 + k as i32;
            (
                format!(
                    "(local $n i32) i32.const {count} local.set $n loop $again local.get $n i32.const 1 i32.sub local.tee $n br_if $again end local.get $n"
                ),
                Meaning::Value(0),
            )
        }
        14 => {
            policy = Policy::CanonicalNan;
            let bits = 0x7fc00001u32 + (word & 0x1fffff);
            header = format!(
                "(func $nan (result f32) i32.const {bits} f32.reinterpret_i32 f32.const 1 f32.add)"
            );
            entry_override = Some(
                "call $nan i32.reinterpret_f32 i32.const 2143289344 i32.ne if unreachable end"
                    .to_string(),
            );
            ("call $nan call $nan f32.ne".into(), Meaning::Value(1))
        }
        15 => {
            header = memory.into();
            let addr = word % 255;
            (
                format!("i32.const {addr} i32.const {a} i32.store8 i32.const {addr} i32.load8_s"),
                Meaning::Value(a as i8 as i32),
            )
        }
        16 => ("unreachable".into(), Meaning::Unreachable),
        17 => {
            let bits = 0x7fc00001u32 + (word & 0x1fffff);
            (
                format!("i32.const {bits} f32.reinterpret_i32 i32.reinterpret_f32"),
                Meaning::Value(bits as i32),
            )
        }
        18 => {
            header = memory.into();
            (
                format!("i32.const 65535 i32.const {a} i32.store8 i32.const 65535 i32.load8_u"),
                Meaning::Value(a as u8 as i32),
            )
        }
        _ => {
            let shift = 32 + (b as u32 % 35);
            (
                numeric("shl", a, shift as i32),
                Meaning::Value(a.wrapping_shl(shift)),
            )
        }
    };
    let check = entry_override.unwrap_or_else(|| match meaning {
        Meaning::Value(v) => format!("call $result i32.const {v} i32.ne if unreachable end"),
        _ => "call $result drop".into(),
    });
    let text = format!(
        "(module {header} (func $result (export \"case_{i}\") (result i32) {body}) (func (export \"_start\") {check}))"
    );
    let binary = wat::parse_str(text).map_err(|e| fail(i, e))?;
    Ok(Fixture {
        ordinal: i,
        binary,
        meaning,
        policy,
    })
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Report {
    pub cases: usize,
    pub language_traps: usize,
    pub fuel_exhaustions: usize,
    pub allocation_rejections: usize,
    pub canonical_checks: usize,
    pub largest_table: u32,
    pub max_run: Duration,
    pub max_trap: Duration,
    pub max_prepare: Duration,
}
fn wanted(m: Meaning) -> Option<TrapCode> {
    Some(match m {
        Meaning::Value(_) => return None,
        Meaning::DivideZero => TrapCode::IntegerDivisionByZero,
        Meaning::Overflow => TrapCode::IntegerOverflow,
        Meaning::MemoryBounds => TrapCode::MemoryOutOfBounds,
        Meaning::NullEntry => TrapCode::IndirectCallToNull,
        Meaning::TableBounds => TrapCode::TableOutOfBounds,
        Meaning::Unreachable => TrapCode::UnreachableCodeReached,
    })
}
/// Time prepared invocations with fresh guest instances. Compiling the original
/// binary is measured separately. Timing is an observation on the calling host.
pub fn run(seed: u32) -> Result<Report, Failure> {
    let sandbox = Sandbox::new().map_err(|e| fail(0, e))?;
    let mut r = Report::default();
    for i in 0..CASES {
        let f = fixture(i, seed)?;
        let shape = inspect(&f.binary).map_err(|e| fail(i, format!("{e:?}")))?;
        r.largest_table = r.largest_table.max(shape.branch_targets);
        let before = Instant::now();
        let module = sandbox.prepare(&f.binary).map_err(|e| fail(i, e))?;
        r.max_prepare = r.max_prepare.max(before.elapsed());
        let limits = Limits {
            fuel: 100000,
            memory_bytes: 2 * 65536,
            virtual_fds: 0,
        };
        if f.policy == Policy::CanonicalNan {
            let det = wsand_det_vm::Prepared::new(&f.binary).map_err(|e| fail(i, e))?;
            let a = det
                .run(limits.fuel, limits.memory_bytes)
                .map_err(|e| fail(i, e))?;
            let b = det
                .run(limits.fuel, limits.memory_bytes)
                .map_err(|e| fail(i, e))?;
            if a != b || a.outcome.is_err() {
                return Err(fail(i, "canonical NaN bits or replay mismatch"));
            }
            r.canonical_checks += 1;
        } else {
            let before = Instant::now();
            let result = sandbox.run_metered(&module, limits);
            let elapsed = before.elapsed();
            r.max_run = r.max_run.max(elapsed);
            match (wanted(f.meaning), result) {
                (None, Ok(_)) => (),
                (Some(expected), Err(actual))
                    if actual.phase == RunPhase::Entrypoint
                        && actual.source.as_trap_code() == Some(expected) =>
                {
                    r.language_traps += 1;
                    r.max_trap = r.max_trap.max(elapsed)
                }
                (want, got) => return Err(fail(i, format!("expected {want:?}, got {got:?}"))),
            }
            let restricted = match f.policy {
                Policy::Fuel => Some(Limits { fuel: 1, ..limits }),
                Policy::InitialMemory => Some(Limits {
                    memory_bytes: 65536,
                    ..limits
                }),
                _ => None,
            };
            if let Some(restricted) = restricted {
                let before = Instant::now();
                let result = sandbox.run_metered(&module, restricted);
                let elapsed = before.elapsed();
                let e = result
                    .err()
                    .ok_or_else(|| fail(i, "resource policy accepted a restricted case"))?;
                match f.policy {
                    Policy::Fuel
                        if e.phase == RunPhase::Entrypoint
                            && e.source.as_trap_code() == Some(TrapCode::OutOfFuel) =>
                    {
                        r.fuel_exhaustions += 1
                    }
                    Policy::InitialMemory if e.phase == RunPhase::Instantiate => {
                        r.allocation_rejections += 1
                    }
                    _ => return Err(fail(i, e)),
                }
                r.max_trap = r.max_trap.max(elapsed)
            }
        }
        r.cases += 1;
    }
    Ok(r)
}
#[cfg(test)]
fn test_seed() -> u32 {
    std::env::var("HAMON_JUDGE_EPHEMERAL_SEED")
        .unwrap_or_default()
        .bytes()
        .fold(193_u32, |x, b| x.wrapping_mul(131).wrapping_add(b as u32))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn production_execution_checks_all_250_modules() {
        let seed = test_seed();
        let r = run(seed).unwrap();
        let second = run(seed).unwrap();
        assert_eq!(r.language_traps, second.language_traps);
        assert_eq!(r.fuel_exhaustions, second.fuel_exhaustions);
        assert_eq!(r.allocation_rejections, second.allocation_rejections);
        let max = r.max_trap.max(second.max_trap);
        println!("seed={seed} {r:?}; worst prepared trap on two passes: {max:?}");
        if !cfg!(debug_assertions) {
            assert!(
                max < Duration::from_millis(5),
                "measured prepared trap {max:?}"
            );
        }
        assert_eq!(r.cases, 250);
        assert_eq!(r.largest_table, 65536);
        assert!(
            r.language_traps > 30
                && r.fuel_exhaustions > 0
                && r.allocation_rejections > 0
                && r.canonical_checks > 0
        );
    }
    #[test]
    fn structural_screen_does_not_admit_ill_typed_code() {
        let bytes = wat::parse_str("(module (func (export \"_start\") i32.const 1))").unwrap();
        assert!(inspect(&bytes).is_ok());
        assert!(Sandbox::new().unwrap().prepare(&bytes).is_err());
        assert_eq!(inspect(&vec![0; 128 * 1024 + 1]), Err(ScreenError::Bytes));
        let bytes =
            wat::parse_str(format!("(module (func {}))", "(local i32) ".repeat(4097))).unwrap();
        assert_eq!(inspect(&bytes), Err(ScreenError::Locals));
        assert!(fixture(CASES, 1).is_err());
    }
}

#[cfg(test)]
mod independent {
    use super::*;
    use std::{
        fs,
        process::Command,
        time::{SystemTime, UNIX_EPOCH},
    };
    #[test]
    fn compare_every_export_with_wabt() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wsand-wabt-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _owned = Scratch(dir.clone());
        let path = dir.join("case.wasm");
        let mut values = 0;
        let mut traps = 0;
        for i in 0..CASES {
            let f = fixture(i, test_seed()).unwrap();
            fs::write(&path, &f.binary).unwrap();
            let output = Command::new("wasm-interp")
                .arg(&path)
                .arg(format!("--run-export=case_{i}"))
                .output()
                .expect("WABT wasm-interp required for independent conformance");
            assert!(
                output.status.success(),
                "case {i}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            let produced = stdout
                .trim()
                .strip_prefix(&format!("case_{i}() => "))
                .unwrap();
            if let Meaning::Value(v) = f.meaning {
                values += 1;
                assert_eq!(produced, format!("i32:{}", v as u32), "case {i}");
            } else {
                traps += 1;
                let reason = match f.meaning {
                    Meaning::DivideZero => "integer divide by zero",
                    Meaning::Overflow => "integer overflow",
                    Meaning::MemoryBounds => "out of bounds memory access",
                    Meaning::TableBounds => "undefined table index",
                    Meaning::NullEntry => "uninitialized table element",
                    Meaning::Unreachable => "unreachable executed",
                    Meaning::Value(_) => unreachable!(),
                };
                assert!(
                    produced
                        .strip_prefix("error: ")
                        .is_some_and(|m| m.starts_with(reason)),
                    "case {i}: {produced}"
                );
            }
        }
        println!("Independent WABT: {values} values, {traps} typed traps");
        assert_eq!(values + traps, 250);
    }
    #[test]
    fn branch_scan_and_static_atomic_schema() {
        for (n, k) in [0_u32, 1, 4, 127, 128, 4096, 65536].into_iter().zip(0..7) {
            let f = fixture(10 + 20 * k, 3).unwrap();
            let sample = Instant::now();
            let rounds = 32;
            for _ in 0..rounds {
                let shape = inspect(std::hint::black_box(&f.binary)).unwrap();
                assert_eq!(shape.branch_targets, n);
                assert!(shape.instructions < 32)
            }
            println!(
                "fanout {n}, bytes {}, mean screen {:?}",
                f.binary.len(),
                sample.elapsed() / rounds
            );
        }
        // The atomic alignment immediate is validated before instantiation.
        // This suite does not execute the threads proposal.
        for (alignment, valid) in [(4, true), (1, false)] {
            let text = format!(
                "(module (memory 1 1 shared) (func (result i32) i32.const 0 i32.atomic.load align={alignment}))"
            );
            let bytes = wat::parse_str(text).unwrap();
            assert!(inspect(&bytes).is_ok());
            assert_eq!(
                wasmparser::Validator::new().validate_all(&bytes).is_ok(),
                valid
            );
        }
    }
}
