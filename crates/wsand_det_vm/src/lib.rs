#![forbid(unsafe_code)]
//! Validated WebAssembly with an empty guest import surface. The reencoder
//! reserves three private calls for basic-block accounting and scalar NaNs.
use sha2::{Digest, Sha256};
use wasm_encoder::{
    self as enc,
    reencode::{Error as EncodeError, Reencode},
    Instruction as I, ValType,
};
use wasmi::{
    core::TrapCode, Caller, Config, Engine, Error, Linker, Module, Store, StoreLimits,
    StoreLimitsBuilder,
};

const INTERNAL: &str = "__wsand_det_vm_v1";
struct Instrument {
    meter_type: u32,
}
impl Instrument {
    fn imports(&self, section: &mut enc::ImportSection) {
        for (i, name) in ["block", "f32", "f64"].iter().enumerate() {
            section.import(
                INTERNAL,
                name,
                enc::EntityType::Function(self.meter_type + i as u32),
            );
        }
    }
}
impl Reencode for Instrument {
    type Error = std::convert::Infallible;
    fn function_index(&mut self, index: u32) -> Result<u32, EncodeError<Self::Error>> {
        Ok(index + 3)
    }
    fn parse_type_section(
        &mut self,
        types: &mut enc::TypeSection,
        reader: wasmparser::TypeSectionReader<'_>,
    ) -> Result<(), EncodeError<Self::Error>> {
        enc::reencode::utils::parse_type_section(self, types, reader)?;
        self.meter_type = types.len();
        types.ty().function([ValType::I32, ValType::I32], []);
        types.ty().function([ValType::F32], [ValType::F32]);
        types.ty().function([ValType::F64], [ValType::F64]);
        Ok(())
    }
    fn intersperse_section_hook(
        &mut self,
        module: &mut enc::Module,
        after: Option<enc::SectionId>,
        before: Option<enc::SectionId>,
    ) -> Result<(), EncodeError<Self::Error>> {
        if after == Some(enc::SectionId::Type) && before != Some(enc::SectionId::Import) {
            let mut imports = enc::ImportSection::new();
            self.imports(&mut imports);
            module.section(&imports);
        }
        Ok(())
    }
    fn parse_import_section(
        &mut self,
        imports: &mut enc::ImportSection,
        _: wasmparser::ImportSectionReader<'_>,
    ) -> Result<(), EncodeError<Self::Error>> {
        // Original module validation and the import denial precede rewriting.
        self.imports(imports);
        Ok(())
    }
    fn parse_function_body(
        &mut self,
        section: &mut enc::CodeSection,
        body: wasmparser::FunctionBody<'_>,
    ) -> Result<(), EncodeError<Self::Error>> {
        let mut f = self.new_function_with_parsed_locals(&body)?;
        let mut reader = body.get_operators_reader()?;
        let mut block = Vec::new();
        let mut start = 0;
        while !reader.eof() {
            let pos = reader.original_position();
            let instr = self.parse_instruction(&mut reader)?;
            if matches!(instr, I::End | I::Else) {
                flush(&mut f, start, &mut block);
                f.instruction(&instr);
                continue;
            }
            if block.is_empty() {
                start = pos;
            }
            let edge = matches!(
                instr,
                I::Block(_)
                    | I::Loop(_)
                    | I::If(_)
                    | I::Br(_)
                    | I::BrIf(_)
                    | I::BrTable(_, _)
                    | I::Return
                    | I::Call(_)
                    | I::CallIndirect { .. }
                    | I::ReturnCall(_)
                    | I::ReturnCallIndirect { .. }
                    | I::Unreachable
            );
            block.push(instr);
            if edge {
                flush(&mut f, start, &mut block);
            }
        }
        section.function(&f);
        Ok(())
    }
}

// Each entered straight-line block prepays one unit per original operator.
// End/else delimiters and the inserted runtime instructions cost zero.
fn flush(f: &mut enc::Function, start: u64, block: &mut Vec<I<'_>>) {
    if block.is_empty() {
        return;
    }
    f.instruction(&I::I32Const(start as i32))
        .instruction(&I::I32Const(block.len() as i32))
        .instruction(&I::Call(0));
    for instr in block.drain(..) {
        f.instruction(&instr);
        // Loads, constants, reinterpretation, abs/neg/copysign preserve their
        // specified payload bits. Only operations with arithmetic NaN results change.
        let helper = match instr {
            I::F32Add
            | I::F32Sub
            | I::F32Mul
            | I::F32Div
            | I::F32Sqrt
            | I::F32Min
            | I::F32Max
            | I::F32Floor
            | I::F32Ceil
            | I::F32Trunc
            | I::F32Nearest
            | I::F32DemoteF64 => 1,
            I::F64Add
            | I::F64Sub
            | I::F64Mul
            | I::F64Div
            | I::F64Sqrt
            | I::F64Min
            | I::F64Max
            | I::F64Floor
            | I::F64Ceil
            | I::F64Trunc
            | I::F64Nearest
            | I::F64PromoteF32 => 2,
            _ => continue,
        };
        f.instruction(&I::Call(helper));
    }
}
struct State {
    remaining: u64,
    trace: Sha256,
    limits: StoreLimits,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub remaining: u64,
    pub hash: [u8; 32],
    pub outcome: Result<(), String>,
}

pub struct Prepared {
    engine: Engine,
    module: Module,
    identity: [u8; 32],
}
impl Prepared {
    pub fn new(binary: &[u8]) -> Result<Self, Error> {
        if binary.len() > 1 << 20 {
            return Err(Error::new("module exceeds byte bound"));
        }
        let mut config = Config::default();
        config
            .wasm_multi_memory(false)
            .wasm_memory64(false)
            .wasm_custom_page_sizes(false);
        let engine = Engine::new(&config);
        let original = Module::new(&engine, binary)?;
        if original.imports().next().is_some() {
            return Err(Error::new("guest imports are forbidden"));
        }
        if original.get_export("_start").is_none() {
            return Err(Error::new("missing _start"));
        }
        let mut output = enc::Module::new();
        Instrument { meter_type: 0 }
            .parse_core_module(&mut output, wasmparser::Parser::new(0), binary)
            .map_err(|e| Error::new(e.to_string()))?;
        let module = Module::new(&engine, &output.finish()[..])?;
        Ok(Self {
            engine,
            module,
            identity: Sha256::digest(binary).into(),
        })
    }
    /// Start section and command share fuel, memory bounds, and one trace.
    pub fn run(&self, fuel: u64, memory_bytes: usize) -> Result<Report, Error> {
        if !(1..=10_000_000).contains(&fuel) || memory_bytes > 16 << 20 {
            return Err(Error::new("invalid run limits"));
        }
        let mut linker = Linker::<State>::new(&self.engine);
        linker.func_wrap(
            INTERNAL,
            "block",
            |mut caller: Caller<'_, State>, id: i32, cost: i32| -> Result<(), Error> {
                let s = caller.data_mut();
                s.trace.update(id.to_le_bytes());
                s.trace.update(cost.to_le_bytes());
                s.remaining = s
                    .remaining
                    .checked_sub(cost as u64)
                    .ok_or(TrapCode::OutOfFuel)?;
                Ok(())
            },
        )?;
        linker.func_wrap(INTERNAL, "f32", |value: f32| {
            if value.is_nan() {
                f32::from_bits(0x7fc00000)
            } else {
                value
            }
        })?;
        linker.func_wrap(INTERNAL, "f64", |value: f64| {
            if value.is_nan() {
                f64::from_bits(0x7ff8000000000000)
            } else {
                value
            }
        })?;
        let limits = StoreLimitsBuilder::new()
            .memory_size(memory_bytes)
            .memories(1)
            .tables(1)
            .table_elements(4096)
            .instances(1)
            .trap_on_grow_failure(true)
            .build();
        let mut trace = Sha256::new();
        trace.update(b"wsand-det-v1");
        trace.update(self.identity);
        let mut store = Store::new(
            &self.engine,
            State {
                remaining: fuel,
                limits,
                trace,
            },
        );
        store.limiter(|s| &mut s.limits);
        let outcome = (|| -> Result<(), Error> {
            let instance = linker
                .instantiate(&mut store, &self.module)?
                .start(&mut store)?;
            instance
                .get_typed_func::<(), ()>(&store, "_start")?
                .call(&mut store, ())
        })()
        .map_err(|e| e.to_string());
        let mut state = store.into_data();
        state.trace.update(state.remaining.to_le_bytes());
        match &outcome {
            Ok(()) => state.trace.update([0]),
            Err(message) => {
                state.trace.update([1]);
                state.trace.update(message.as_bytes());
            }
        }
        Ok(Report {
            remaining: state.remaining,
            hash: state.trace.finalize().into(),
            outcome,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn prepared(wat_text: &str) -> Prepared {
        Prepared::new(&wat::parse_str(wat_text).unwrap()).unwrap()
    }
    fn run_body(body: &str, fuel: u64) -> Report {
        let module = prepared(&format!("(module (func (export \"_start\") {body}))"));
        module.run(fuel, 65536).unwrap()
    }
    #[test]
    fn charges_only_executed_blocks_with_exact_boundaries() {
        let source="(module (func $init nop) (start $init) (func (export \"_start\") i32.const 0 if nop nop else nop end))";
        let module = prepared(source);
        let exact = module.run(4, 0).unwrap();
        assert_eq!(exact.outcome, Ok(()));
        assert_eq!(exact.remaining, 0);
        assert_eq!(module.run(5, 0).unwrap().remaining, 1);
        let short = module.run(3, 0).unwrap();
        assert_eq!(short.outcome.unwrap_err(), TrapCode::OutOfFuel.to_string());
        for _ in 0..12 {
            assert_eq!(module.run(4, 0).unwrap(), exact);
        }
    }
    #[test]
    fn trace_matches_independent_two_operator_transcript() {
        let bytes = wat::parse_str(r#"(module (func (export "_start") nop nop))"#).unwrap();
        let offset = wasmparser::Parser::new(0)
            .parse_all(&bytes)
            .find_map(|p| match p.unwrap() {
                wasmparser::Payload::CodeSectionEntry(body) => {
                    Some(body.get_operators_reader().unwrap().original_position() as i32)
                }
                _ => None,
            })
            .unwrap();
        let mut oracle = Sha256::new();
        oracle.update(b"wsand-det-v1");
        oracle.update(Sha256::digest(&bytes));
        oracle.update(offset.to_le_bytes());
        oracle.update(2i32.to_le_bytes());
        oracle.update(1u64.to_le_bytes());
        oracle.update([0]);
        let expected: [u8; 32] = oracle.finalize().into();
        let report = Prepared::new(&bytes).unwrap().run(3, 0).unwrap();
        assert_eq!(report.outcome, Ok(()));
        assert_eq!(report.hash, expected);
    }

    #[test]
    fn scalar_nan_arithmetic_and_bit_preserving_operations() {
        let cases=[
     "f32.const -nan:0x12345 f32.const 1 f32.add i32.reinterpret_f32 i32.const 0x7fc00000 i32.ne",
     "f64.const -nan:0x400012345 f64.sqrt i64.reinterpret_f64 i64.const 0x7ff8000000000000 i64.ne",
     "f32.const nan:0x412345 i32.reinterpret_f32 i32.const 0x7fc12345 i32.ne",
     "f32.const -inf f32.const 1 f32.mul i32.reinterpret_f32 i32.const 0xff800000 i32.ne",
     "f64.const -0 f64.sqrt i64.reinterpret_f64 i64.const 0x8000000000000000 i64.ne",
     "f64.const nan:0x4112345 f32.demote_f64 i32.reinterpret_f32 i32.const 0x7fc00000 i32.ne",
   ];
        for predicate in cases {
            assert_eq!(
                run_body(&format!("{predicate} if unreachable end"), 50).outcome,
                Ok(()),
                "{predicate}"
            );
        }
    }
    #[test]
    fn disallows_all_guest_imports_and_bounds_memory() {
        for (namespace, name) in [("wasi_snapshot_preview1", "fd_write"), (INTERNAL, "block")] {
            let guest = wat::parse_str(format!(
                "(module (import \"{namespace}\" \"{name}\" (func)) (func (export \"_start\")))"
            ))
            .unwrap();
            assert!(Prepared::new(&guest).is_err());
        }
        let memory = prepared(
            "(module (memory 1) (func (export \"_start\") i32.const 65535 i32.load16_u drop))",
        );
        assert_eq!(
            memory.run(10, 65536).unwrap().outcome.unwrap_err(),
            TrapCode::MemoryOutOfBounds.to_string()
        );
        assert!(memory.run(10, 0).unwrap().outcome.is_err());
    }
    #[test]
    fn cyclic_control_has_reproducible_fuel_traps() {
        let cases = [
            "(module (func (export \"_start\") loop br 0 end))",
            "(module (func $again call $again) (func (export \"_start\") call $again))",
        ];
        for source in cases {
            let module = prepared(source);
            let expected = module.run(64, 0).unwrap();
            assert_eq!(expected.outcome, Err(TrapCode::OutOfFuel.to_string()));
            assert_eq!(expected.remaining, 0);
            let mut times = Vec::new();
            for _ in 0..64 {
                let then = std::time::Instant::now();
                let observed = module.run(64, 0).unwrap();
                times.push(then.elapsed());
                assert_eq!(observed, expected);
            }
            times.sort();
            eprintln!("64 fuel: p50={:?}, max={:?}", times[32], times[63]);
        }
    }
}
