#![forbid(unsafe_code)]
//! Deterministic guest-stack reservations for validated WebAssembly.
//! The portable ABI charges 32 bytes per live call frame and 8 per parameter,
//! local or operand slot. These are exact logical reservations, not process
//! RSS or engine-register usage. Native engine stack/fuel limits remain active.
//! Both modules validate; original imports are forbidden. Indirect calls retain
//! the engine's bounds, null and structural-signature checks. Tail calls are
//! unsupported. Operators reserve their before/after high water before running.
//! Branches and early returns unwind through an outer result-typed block.

use std::sync::Arc;
use wasm_encoder::{
    self as enc,
    reencode::{Error as EncodeError, Reencode},
    Instruction as I,
};
use wasmi::{
    core::TrapCode, Caller, Config, Engine, Error, Linker, Module, StackLimits, Store, StoreLimits,
    StoreLimitsBuilder,
};
use wasmparser::{Operator, Payload, ValidPayload};
pub const FRAME_BYTES: u64 = 32;
pub const VALUE_BYTES: u64 = 8;
const INTERNAL: &str = "__wsand_stack_guard_v1";
#[derive(Clone)]
struct OpPlan {
    before: u32,
    after: u32,
    suspended: Option<u32>,
}
#[derive(Clone)]
struct FuncPlan {
    type_index: u32,
    locals: u32,
    results: u32,
    ops: Vec<OpPlan>,
}

fn plans(binary: &[u8]) -> Result<(Vec<wasmparser::FuncType>, Vec<FuncPlan>), Error> {
    let mut validator = wasmparser::Validator::new();
    let mut types = Vec::new();
    let mut function_types = Vec::new();
    let mut functions = Vec::new();
    for payload in wasmparser::Parser::new(0).parse_all(binary) {
        let payload = payload.map_err(|e| Error::new(e.to_string()))?;
        match &payload {
            Payload::TypeSection(reader) => {
                for ty in reader.clone().into_iter_err_on_gc_types() {
                    types.push(ty.map_err(|e| Error::new(e.to_string()))?);
                }
            }
            Payload::FunctionSection(reader) => {
                for ty in reader.clone() {
                    function_types.push(ty.map_err(|e| Error::new(e.to_string()))?);
                }
            }
            Payload::ImportSection(reader) if reader.count() != 0 => {
                return Err(Error::new("guest imports are forbidden"))
            }
            _ => {}
        }

        if let ValidPayload::Func(to_validate, body) = validator
            .payload(&payload)
            .map_err(|e| Error::new(e.to_string()))?
        {
            let type_index = to_validate.ty;
            let mut fv = to_validate.into_validator(Default::default());
            fv.read_locals(&mut body.get_binary_reader())
                .map_err(|e| Error::new(e.to_string()))?;
            let locals = fv.len_locals();
            if locals > 65536 {
                return Err(Error::new("function local-slot bound exceeded"));
            }
            let mut reader = body
                .get_operators_reader()
                .map_err(|e| Error::new(e.to_string()))?;
            let mut ops = Vec::new();
            while !reader.eof() {
                let offset = reader.original_position();
                let op = reader.read().map_err(|e| Error::new(e.to_string()))?;
                let before = fv.operand_stack_height();
                let popped = match &op {
                    Operator::Call { function_index } => {
                        let ty = *function_types
                            .get(*function_index as usize)
                            .ok_or_else(|| Error::new("invalid function index"))?;
                        Some(
                            types
                                .get(ty as usize)
                                .ok_or_else(|| Error::new("invalid function type"))?
                                .params()
                                .len() as u32,
                        )
                    }
                    Operator::CallIndirect { type_index, .. } => Some(
                        types
                            .get(*type_index as usize)
                            .ok_or_else(|| Error::new("invalid indirect type"))?
                            .params()
                            .len() as u32
                            + 1,
                    ),
                    Operator::ReturnCall { .. }
                    | Operator::ReturnCallIndirect { .. }
                    | Operator::CallRef { .. }
                    | Operator::ReturnCallRef { .. } => {
                        return Err(Error::new(
                            "tail calls and typed function references are unsupported",
                        ))
                    }
                    _ => None,
                };
                fv.op(offset as u64, &op)
                    .map_err(|e| Error::new(e.to_string()))?;
                // A polymorphic unreachable height never executes.
                ops.push(OpPlan {
                    before,
                    after: fv.operand_stack_height(),
                    suspended: popped.map(|n| before.saturating_sub(n)),
                });
            }
            functions.push(FuncPlan {
                type_index,
                locals,
                results: types[type_index as usize].results().len() as u32,
                ops,
            });
        }
    }
    Ok((types, functions))
}
struct Instrument {
    types: Vec<wasmparser::FuncType>,
    plans: Vec<FuncPlan>,
    next_function: usize,
    helper_type: u32,
    wrapper_base: u32,
}
impl Instrument {
    fn imports(&self, imports: &mut enc::ImportSection) {
        for (name, ty) in [
            ("enter", self.helper_type),
            ("operands", self.helper_type),
            ("exit", self.helper_type + 1),
        ] {
            imports.import(INTERNAL, name, enc::EntityType::Function(ty));
        }
    }
}

impl Reencode for Instrument {
    type Error = String;
    fn function_index(&mut self, index: u32) -> Result<u32, EncodeError<String>> {
        index
            .checked_add(3)
            .ok_or_else(|| EncodeError::UserError("function index overflow".into()))
    }
    fn parse_type_section(
        &mut self,
        out: &mut enc::TypeSection,
        reader: wasmparser::TypeSectionReader<'_>,
    ) -> Result<(), EncodeError<String>> {
        enc::reencode::utils::parse_type_section(self, out, reader)?;
        self.helper_type = out.len();
        out.ty().function([enc::ValType::I32], []);
        out.ty().function([], []);
        self.wrapper_base = out.len();
        for ty in self.types.clone() {
            let results = ty
                .results()
                .iter()
                .map(|t| self.val_type(*t))
                .collect::<Result<Vec<_>, _>>()?;
            out.ty().function([], results);
        }
        Ok(())
    }
    fn intersperse_section_hook(
        &mut self,
        module: &mut enc::Module,
        after: Option<enc::SectionId>,
        before: Option<enc::SectionId>,
    ) -> Result<(), EncodeError<String>> {
        if after == Some(enc::SectionId::Type) && before != Some(enc::SectionId::Import) {
            let mut imports = enc::ImportSection::new();
            self.imports(&mut imports);
            module.section(&imports);
        }
        Ok(())
    }
    fn parse_import_section(
        &mut self,
        out: &mut enc::ImportSection,
        _: wasmparser::ImportSectionReader<'_>,
    ) -> Result<(), EncodeError<String>> {
        self.imports(out);
        Ok(())
    }
    fn parse_function_body(
        &mut self,
        out: &mut enc::CodeSection,
        body: wasmparser::FunctionBody<'_>,
    ) -> Result<(), EncodeError<String>> {
        let id = self.next_function;
        self.next_function += 1;
        let plan = self.plans[id].clone();
        let mut f = self.new_function_with_parsed_locals(&body)?;
        f.instruction(&I::I32Const(id as i32));
        f.instruction(&I::Call(0));
        f.instruction(&I::Block(enc::BlockType::FunctionType(
            self.wrapper_base + plan.type_index,
        )));
        let mut reader = body.get_operators_reader()?;
        let mut depth = 0u32;
        for op in &plan.ops {
            let instruction = self.parse_instruction(&mut reader)?;
            if matches!(instruction, I::End) && depth == 0 {
                f.instruction(&I::End); // result-typed wrapper
                f.instruction(&I::Call(2));
                f.instruction(&I::End); // function
                continue;
            }
            let height = if op.suspended.is_some() {
                op.before
            } else {
                op.before.max(op.after)
            };
            meter(&mut f, height);
            if let Some(suspended) = op.suspended {
                meter(&mut f, suspended);
            }
            match instruction {
                I::Return => {
                    f.instruction(&I::Br(depth));
                }
                I::Block(_) | I::Loop(_) | I::If(_) => {
                    depth += 1;
                    f.instruction(&instruction);
                }
                I::End => {
                    depth -= 1;
                    f.instruction(&instruction);
                }
                _ => {
                    f.instruction(&instruction);
                }
            }
        }
        out.function(&f);
        Ok(())
    }
}
fn meter(f: &mut enc::Function, operands: u32) {
    f.instruction(&I::I32Const(operands as i32));
    f.instruction(&I::Call(1));
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub stack_bytes: u64,
    pub call_depth: u32,
    pub fuel: u64,
    pub memory_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            stack_bytes: 65536,
            call_depth: 128,
            fuel: 1_000_000,
            memory_bytes: 1 << 20,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    Bytes { attempted: u64, limit: u64 },
    Depth { attempted: u32, limit: u32 },
    MeterInvariant,
}
#[derive(Debug)]
pub struct Report {
    pub peak_bytes: u64,
    pub peak_depth: u32,
    /// Logical reservation at interruption; the fresh store is then dropped.
    pub active_bytes: u64,
    /// Native wasmi fuel including instrumentation, not the original-op ledger
    /// provided by wsand_det_vm. This is an independent containment budget.
    pub remaining_fuel: u64,
    pub fault: Option<Fault>,
    pub guest_trap: Option<TrapCode>,
    pub error: Option<String>,
}
#[repr(C)]
struct Frame {
    function: u64,
    locals: u64,
    operands: u64,
    results: u64,
}
const _: () = assert!(std::mem::size_of::<Frame>() as u64 == FRAME_BYTES);
struct State {
    plans: Arc<Vec<FuncPlan>>,
    frames: Vec<Frame>,
    used: u64,
    peak: u64,
    peak_depth: u32,
    policy: Limits,
    resources: StoreLimits,
    fault: Option<Fault>,
}
impl State {
    fn fail(&mut self, fault: Fault) -> Error {
        self.fault = Some(fault);
        Error::new("deterministic stack reservation rejected")
    }
    fn reserve(&mut self, next: u64) -> Result<(), Error> {
        if next > self.policy.stack_bytes {
            return Err(self.fail(Fault::Bytes {
                attempted: next,
                limit: self.policy.stack_bytes,
            }));
        }
        self.used = next;
        self.peak = self.peak.max(next);
        Ok(())
    }
    fn enter(&mut self, id: u32) -> Result<(), Error> {
        let depth = self.frames.len() as u32 + 1;
        if depth > self.policy.call_depth {
            return Err(self.fail(Fault::Depth {
                attempted: depth,
                limit: self.policy.call_depth,
            }));
        }
        let plan = self
            .plans
            .get(id as usize)
            .ok_or_else(|| Error::new("invalid private frame id"))?;
        let frame = Frame {
            function: id as u64,
            locals: plan.locals as u64,
            operands: 0,
            results: plan.results as u64,
        };
        self.reserve(self.used + FRAME_BYTES + frame.locals * VALUE_BYTES)?;
        self.frames.push(frame);
        self.peak_depth = self.peak_depth.max(depth);
        Ok(())
    }
    fn operands(&mut self, count: u32) -> Result<(), Error> {
        let old = match self.frames.last() {
            Some(frame) => frame.operands,
            None => return Err(self.fail(Fault::MeterInvariant)),
        };
        self.reserve(self.used - old * VALUE_BYTES + count as u64 * VALUE_BYTES)?;
        self.frames.last_mut().unwrap().operands = count as u64;
        Ok(())
    }
    fn exit(&mut self) -> Result<(), Error> {
        let frame = match self.frames.pop() {
            Some(frame) => frame,
            None => return Err(self.fail(Fault::MeterInvariant)),
        };
        self.used -= FRAME_BYTES + (frame.locals + frame.operands) * VALUE_BYTES;
        if let Some(parent) = self.frames.last() {
            let count = parent.operands + frame.results;
            self.operands(count as u32)?;
        }
        Ok(())
    }
}

pub struct Prepared {
    engine: Engine,
    module: Module,
    plans: Arc<Vec<FuncPlan>>,
}
impl Prepared {
    pub fn new(binary: &[u8]) -> Result<Self, Error> {
        if binary.len() > 1 << 20 {
            return Err(Error::new("module byte bound exceeded"));
        }
        let (types, functions) = plans(binary)?;
        let mut config = Config::default();
        config
            .consume_fuel(true)
            .wasm_tail_call(false)
            .wasm_multi_memory(false)
            .wasm_memory64(false)
            .wasm_custom_page_sizes(false);
        config.set_stack_limits(
            StackLimits::new(128, 1 << 20, 8192).map_err(|e| Error::new(e.to_string()))?,
        );
        let engine = Engine::new(&config);
        let original = Module::new(&engine, binary)?;
        if original.imports().next().is_some() {
            return Err(Error::new("guest imports are forbidden"));
        }
        if original.get_export("_start").is_none() {
            return Err(Error::new("missing _start"));
        }
        let mut output = enc::Module::new();
        Instrument {
            types,
            plans: functions.clone(),
            next_function: 0,
            helper_type: 0,
            wrapper_base: 0,
        }
        .parse_core_module(&mut output, wasmparser::Parser::new(0), binary)
        .map_err(|e| Error::new(e.to_string()))?;
        let module = Module::new(&engine, &output.finish()[..])?;
        Ok(Self {
            engine,
            module,
            plans: Arc::new(functions),
        })
    }
    /// Both guest phases share one fresh bounded store.
    pub fn run(&self, policy: Limits) -> Result<Report, Error> {
        if !(1..=1 << 20).contains(&policy.stack_bytes)
            || !(1..=4096).contains(&policy.call_depth)
            || !(1..=10_000_000).contains(&policy.fuel)
            || policy.memory_bytes > 16 << 20
        {
            return Err(Error::new("invalid stack, fuel or memory limits"));
        }
        let resources = StoreLimitsBuilder::new()
            .memory_size(policy.memory_bytes)
            .memories(1)
            .tables(1)
            .table_elements(4096)
            .instances(1)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(
            &self.engine,
            State {
                plans: Arc::clone(&self.plans),
                frames: Vec::new(),
                used: 0,
                peak: 0,
                peak_depth: 0,
                policy,
                resources,
                fault: None,
            },
        );
        store.limiter(|s| &mut s.resources);
        store.set_fuel(policy.fuel)?;

        let mut linker = Linker::<State>::new(&self.engine);
        linker.func_wrap(INTERNAL, "enter", |mut c: Caller<'_, State>, id: i32| {
            c.data_mut().enter(id as u32)
        })?;
        linker.func_wrap(INTERNAL, "operands", |mut c: Caller<'_, State>, n: i32| {
            c.data_mut().operands(n as u32)
        })?;
        linker.func_wrap(INTERNAL, "exit", |mut c: Caller<'_, State>| {
            c.data_mut().exit()
        })?;
        let outcome = (|| -> Result<(), Error> {
            let instance = linker
                .instantiate(&mut store, &self.module)?
                .start(&mut store)?;
            instance
                .get_typed_func::<(), ()>(&store, "_start")?
                .call(&mut store, ())
        })();
        let guest_trap = outcome.as_ref().err().and_then(|e| e.as_trap_code());
        let error = outcome.err().map(|e| e.to_string());
        let remaining_fuel = store.get_fuel()?;
        let state = store.into_data();
        Ok(Report {
            peak_bytes: state.peak,
            peak_depth: state.peak_depth,
            active_bytes: state.used,
            remaining_fuel,
            fault: state.fault,
            guest_trap,
            error,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn prepare(wat: &str) -> Prepared {
        Prepared::new(&wat::parse_str(wat).unwrap()).unwrap()
    }
    fn run(wat: &str, bytes: u64) -> Report {
        prepare(wat)
            .run(Limits {
                stack_bytes: bytes,
                ..Limits::default()
            })
            .unwrap()
    }
    fn passed(report: &Report) {
        assert!(report.error.is_none(), "{report:?}");
        assert_eq!(report.active_bytes, 0);
        assert_eq!(report.fault, None);
    }
    #[test]
    fn operand_and_local_bytes_have_exact_boundaries() {
        let module = "(module (func (export \"_start\") (local i64 i64) i32.const 7 drop))";
        let ok = run(module, 56);
        passed(&ok);
        assert_eq!(ok.peak_bytes, FRAME_BYTES + 3 * VALUE_BYTES);
        assert_eq!(
            run(module, 55).fault,
            Some(Fault::Bytes {
                attempted: 56,
                limit: 55
            })
        );
        assert_eq!(
            run("(module (func (export \"_start\")))", 31).fault,
            Some(Fault::Bytes {
                attempted: 32,
                limit: 31
            })
        );
    }
    #[test]
    fn direct_call_parameters_transfer_instead_of_double_counting() {
        let module = "(module
          (func $f (param i32) (result i32) (local i64) local.get 0)
          (func (export \"_start\") i32.const 9 call $f drop))";
        let ok = run(module, 88);
        passed(&ok);
        assert_eq!(ok.peak_bytes, 88);
        assert_eq!(ok.peak_depth, 2);
        assert_eq!(
            run(module, 87).fault,
            Some(Fault::Bytes {
                attempted: 88,
                limit: 87
            })
        );
    }
    #[test]
    fn finite_recursion_uses_guest_limits_and_balances_all_frames() {
        let module = prepare(
            "(module
          (func $walk (param i32)
            local.get 0 i32.eqz if return end
            local.get 0 i32.const 1 i32.sub call $walk)
          (func (export \"_start\") i32.const 6 call $walk))",
        );
        let limits = Limits {
            stack_bytes: 320,
            call_depth: 8,
            ..Limits::default()
        };
        let ok = module.run(limits).unwrap();
        passed(&ok);
        assert_eq!((ok.peak_bytes, ok.peak_depth), (320, 8));
        let depth = module
            .run(Limits {
                call_depth: 7,
                ..limits
            })
            .unwrap();
        assert_eq!(
            depth.fault,
            Some(Fault::Depth {
                attempted: 8,
                limit: 7
            })
        );
        let bytes = module
            .run(Limits {
                stack_bytes: 319,
                ..limits
            })
            .unwrap();
        assert_eq!(
            bytes.fault,
            Some(Fault::Bytes {
                attempted: 320,
                limit: 319
            })
        );
        passed(&module.run(limits).unwrap());
    }

    #[test]
    fn indirect_calls_keep_native_bounds_null_and_signature_checks() {
        let module = "(module
          (type $expected (func))
          (type $different (func (result i32)))
          (table 3 funcref)
          (elem (i32.const 0) $good $wrong)
          (func $good)
          (func $wrong (result i32) i32.const 2)
          (func (export \"_start\") i32.const INDEX call_indirect (type $expected)))";
        let ok = run(&module.replace("INDEX", "0"), 128);
        passed(&ok);
        assert_eq!(ok.peak_depth, 2);
        assert_eq!(
            run(&module.replace("INDEX", "1"), 128).guest_trap,
            Some(TrapCode::BadSignature)
        );
        assert_eq!(
            run(&module.replace("INDEX", "2"), 128).guest_trap,
            Some(TrapCode::IndirectCallToNull)
        );
        for index in ["3", "-1"] {
            assert_eq!(
                run(&module.replace("INDEX", index), 128).guest_trap,
                Some(TrapCode::TableOutOfBounds)
            );
        }
    }
    #[test]
    fn duplicate_type_indices_with_equal_signatures_remain_compatible() {
        let module = "(module
          (type $first (func (result i32))) (type $same (func (result i32)))
          (table 1 funcref) (elem (i32.const 0) $f)
          (func $f (type $first) i32.const 17)
          (func (export \"_start\")
            i32.const 0 call_indirect (type $same)
            i32.const 17 i32.ne if unreachable end))";
        passed(&run(module, 128));
    }
    #[test]
    fn early_returns_outer_branches_and_multivalue_results_balance() {
        let module = "(module
          (func $pair (param i32) (result i32 i32)
            local.get 0 if i32.const 3 i32.const 4 return end
            i32.const 5 i32.const 6)
          (func $outer (result i32)
            block i32.const 9 br 1 end unreachable)
          (func (export \"_start\")
            i32.const 1 call $pair i32.add i32.const 7 i32.ne if unreachable end
            i32.const 0 call $pair i32.add i32.const 11 i32.ne if unreachable end
            call $outer i32.const 9 i32.ne if unreachable end))";
        let report = run(module, 512);
        passed(&report);
        assert_eq!(report.peak_depth, 2);
    }

    #[test]
    fn mutually_recursive_finite_work_obeys_the_same_byte_contract() {
        let module = "(module
          (func $a (param i32) local.get 0 i32.eqz if return end
            local.get 0 i32.const 1 i32.sub call $b)
          (func $b (param i32) local.get 0 i32.eqz if return end
            local.get 0 i32.const 1 i32.sub call $a)
          (func (export \"_start\") i32.const 6 call $a))";
        let ok = run(module, 320);
        passed(&ok);
        assert_eq!((ok.peak_bytes, ok.peak_depth), (320, 8));
        assert_eq!(
            run(module, 319).fault,
            Some(Fault::Bytes {
                attempted: 320,
                limit: 319
            })
        );
    }
    #[test]
    fn start_and_entry_share_fuel_but_finish_their_own_frames() {
        let p = prepare(
            "(module
          (global $g (mut i32) (i32.const 0))
          (func $init i32.const 1 global.set $g) (start $init)
          (func (export \"_start\") global.get $g i32.const 1 i32.ne if unreachable end))",
        );
        let report = p.run(Limits::default()).unwrap();
        passed(&report);
        assert_eq!(report.peak_depth, 1);
        assert!(report.remaining_fuel < Limits::default().fuel);
        let low = p
            .run(Limits {
                fuel: 1,
                ..Limits::default()
            })
            .unwrap();
        assert_eq!(low.guest_trap, Some(TrapCode::OutOfFuel));
    }
    #[test]
    fn original_invalid_indices_and_guest_imports_are_rejected() {
        for module in [
            "(module (func (export \"_start\") call 200))",
            "(module (import \"__wsand_stack_guard_v1\" \"exit\" (func)) (func (export \"_start\")))",
        ] {
            assert!(Prepared::new(&wat::parse_str(module).unwrap()).is_err());
        }
        let p = prepare("(module (func (export \"_start\")))");
        assert!(p
            .run(Limits {
                stack_bytes: 0,
                ..Limits::default()
            })
            .is_err());
    }

    #[test]
    fn repeated_instances_keep_exact_accounting_and_report_latency() {
        let p = prepare(
            "(module (func $f (local i64) i32.const 1 drop)
          (func (export \"_start\") call $f call $f))",
        );
        let mut samples = Vec::new();
        for _ in 0..1000 {
            let started = std::time::Instant::now();
            let report = p
                .run(Limits {
                    stack_bytes: 80,
                    ..Limits::default()
                })
                .unwrap();
            samples.push(started.elapsed().as_nanos());
            passed(&report);
            assert_eq!((report.peak_bytes, report.peak_depth), (80, 2));
        }
        samples.sort_unstable();
        eprintln!(
            "fresh_stores=1000 exact_peak_bytes=80 p50_ns={} p99_ns={}",
            samples[499], samples[989]
        );
    }

    #[test]
    fn branch_tables_and_loop_exits_preserve_result_and_frame_balance() {
        for index in [0, 1] {
            let wat = format!(
                "(module
              (func $f (param i32) (result i32)
                block (result i32) i32.const 7 local.get 0 br_table 0 1 end)
              (func (export \"_start\")
                i32.const {index} call $f i32.const 7 i32.ne if unreachable end))"
            );
            let report = run(&wat, 88);
            passed(&report);
            assert_eq!(report.peak_depth, 2);
        }
        let wat = "(module
          (func $f (result i32) (local i32)
            block $out (result i32)
              loop $again
                local.get 0 i32.const 3 i32.eq
                if i32.const 11 br $out end
                local.get 0 i32.const 1 i32.add local.set 0 br $again
              end unreachable
            end)
          (func (export \"_start\")
            call $f i32.const 11 i32.ne if unreachable end))";
        passed(&run(wat, 96));
    }
}
