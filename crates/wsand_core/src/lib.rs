#![forbid(unsafe_code)]
//! Deterministic, default-deny WASI Preview 1 subset, backed by wasmi.
use wasmi::{
    Caller, Config, Engine, Error, Linker, Module, Store, StoreLimits, StoreLimitsBuilder,
    TypedFunc,
};

const NS: &str = "wasi_snapshot_preview1";
const BADF: i32 = 8;
const FAULT: i32 = 21;
const INVAL: i32 = 28;
const MAX_MODULE_BYTES: usize = 1 << 20;
const MAX_MEMORY_BYTES: usize = 16 << 20;
const MAX_FUEL: u64 = 10_000_000;
const MAX_IOVECS: u32 = 64;

/// Per-run guest limits. These are not host-process RSS or wall-clock bounds.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub fuel: u64,
    pub memory_bytes: usize,
    /// Virtual sink descriptors only: 0 = none, 1 = stdout, 2 = stdout and stderr.
    pub virtual_fds: u8,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            fuel: 100_000,
            memory_bytes: 1 << 20,
            virtual_fds: 0,
        }
    }
}

struct State {
    resources: StoreLimits,
    fds: u8,
}

/// Linker capability set and engine configuration. No host handles enter the store.
pub struct Sandbox {
    engine: Engine,
    linker: Linker<State>,
}

/// Opaque prepared module, bound to the engine that validated it.
pub struct Prepared(Module);

/// The boundary at which an attempted run failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunPhase {
    /// Validate the engine and requested limits, then install the store's fuel.
    Setup,
    /// Resolve capabilities and allocate the module's initial resources.
    Instantiate,
    /// Execute the module's optional start function.
    StartSection,
    /// Resolve or call the WASI command export.
    Entrypoint,
}

/// Phase information and the original engine error, including its trap code.
#[derive(Debug)]
pub struct RunFailure {
    pub phase: RunPhase,
    pub source: Error,
}

impl RunPhase {
    fn failure(self, source: impl Into<Error>) -> RunFailure {
        RunFailure {
            phase: self,
            source: source.into(),
        }
    }
}

impl std::fmt::Display for RunFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.phase, self.source)
    }
}

impl std::error::Error for RunFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Engine fuel charged before and during the command export, in one store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FuelReport {
    pub start_section: u64,
    pub entrypoint: u64,
}

impl FuelReport {
    /// Total fuel consumed by both guest phases.
    pub fn consumed(&self) -> u64 {
        self.start_section + self.entrypoint
    }
}

/// A fresh, initialized store and its checked command export.
/// Consuming this value prevents a second invocation with residual guest state.
pub struct ReadyInstance {
    store: Store<State>,
    entrypoint: TypedFunc<(), ()>,
    initial_fuel: u64,
    remaining_after_start: u64,
}

impl ReadyInstance {
    /// Invoke the command export with the fuel left by the start section.
    pub fn run_metered(mut self) -> Result<FuelReport, RunFailure> {
        self.entrypoint
            .call(&mut self.store, ())
            .map_err(|err| RunPhase::Entrypoint.failure(err))?;
        let remaining = self
            .store
            .get_fuel()
            .map_err(|err| RunPhase::Entrypoint.failure(err))?;
        Ok(FuelReport {
            start_section: self.initial_fuel - self.remaining_after_start,
            entrypoint: self.remaining_after_start - remaining,
        })
    }

    /// Invoke the command export and return total fuel, including initialization.
    pub fn run(self) -> Result<u64, Error> {
        self.run_metered()
            .map(|report| report.consumed())
            .map_err(|failure| failure.source)
    }
}

impl Sandbox {
    pub fn new() -> Result<Self, Error> {
        let mut config = Config::default();
        config
            .consume_fuel(true)
            .wasm_multi_memory(false)
            .wasm_memory64(false)
            .wasm_custom_page_sizes(false);
        let engine = Engine::new(&config);
        let mut linker = Linker::new(&engine);
        linker.func_wrap(NS, "fd_close", |mut caller: Caller<'_, State>, fd: i32| {
            if !fd_is_open(caller.data(), fd) {
                return BADF;
            }
            caller.data_mut().fds &= !(1 << fd);
            0
        })?;
        linker.func_wrap(NS, "fd_write", sink_write)?;
        Ok(Self { engine, linker })
    }

    /// Validate and compile bounded binary input. Never accepts serialized engine artifacts.
    pub fn prepare(&self, bytes: &[u8]) -> Result<Prepared, Error> {
        if bytes.len() > MAX_MODULE_BYTES {
            return Err(Error::new("module exceeds byte limit"));
        }
        Module::new(&self.engine, bytes).map(Prepared)
    }

    /// Execute both guest phases and return their combined fuel consumption.
    pub fn run(&self, module: &Prepared, limits: Limits) -> Result<u64, Error> {
        self.instantiate(module, limits)?.run()
    }

    /// Execute both guest phases with phase-specific failure and fuel reporting.
    pub fn run_metered(&self, module: &Prepared, limits: Limits) -> Result<FuelReport, RunFailure> {
        self.instantiate_metered(module, limits)?.run_metered()
    }

    /// Build a fresh store, link the module, run its start section, and resolve
    /// its command export. The returned instance has not yet called the export.
    pub fn instantiate(&self, module: &Prepared, limits: Limits) -> Result<ReadyInstance, Error> {
        self.instantiate_metered(module, limits)
            .map_err(|failure| failure.source)
    }

    /// Instantiate with the same boundary as [`Sandbox::instantiate`], preserving error phases.
    pub fn instantiate_metered(
        &self,
        module: &Prepared,
        limits: Limits,
    ) -> Result<ReadyInstance, RunFailure> {
        if !Engine::same(&self.engine, module.0.engine()) {
            return Err(RunPhase::Setup.failure(Error::new("module belongs to a different engine")));
        }
        if limits.fuel == 0
            || limits.fuel > MAX_FUEL
            || limits.memory_bytes > MAX_MEMORY_BYTES
            || limits.virtual_fds > 2
        {
            return Err(RunPhase::Setup.failure(Error::new("invalid guest limits")));
        }
        let resources = StoreLimitsBuilder::new()
            .memory_size(limits.memory_bytes)
            .memories(1)
            .tables(1)
            .table_elements(4096)
            .instances(1)
            .trap_on_grow_failure(true)
            .build();
        let fds = [0, 0b010, 0b110][usize::from(limits.virtual_fds)];
        let mut store = Store::new(&self.engine, State { resources, fds });
        store.limiter(|state| &mut state.resources);
        store
            .set_fuel(limits.fuel)
            .map_err(|err| RunPhase::Setup.failure(err))?;
        let instance = self
            .linker
            .instantiate(&mut store, &module.0)
            .map_err(|err| RunPhase::Instantiate.failure(err))?
            .start(&mut store)
            .map_err(|err| RunPhase::StartSection.failure(err))?;
        let remaining_after_start = store
            .get_fuel()
            .map_err(|err| RunPhase::StartSection.failure(err))?;
        let entrypoint = instance
            .get_typed_func::<(), ()>(&store, "_start")
            .map_err(|err| RunPhase::Entrypoint.failure(err))?;
        Ok(ReadyInstance {
            store,
            entrypoint,
            initial_fuel: limits.fuel,
            remaining_after_start,
        })
    }
}

fn fd_is_open(state: &State, fd: i32) -> bool {
    (1..=2).contains(&fd) && state.fds & (1 << fd) != 0
}

fn sink_write(mut caller: Caller<'_, State>, fd: i32, ptr: i32, count: i32, written: i32) -> i32 {
    if !fd_is_open(caller.data(), fd) {
        return BADF;
    }
    let (ptr, count, written) = (ptr as u32 as usize, count as u32, written as u32 as usize);
    if count > MAX_IOVECS {
        return INVAL;
    }
    let Some(memory) = caller.get_export("memory").and_then(|v| v.into_memory()) else {
        return FAULT;
    };
    let data = memory.data(&caller);
    let Some(end) = ptr.checked_add(count as usize * 8) else {
        return FAULT;
    };
    let Some(iovecs) = data.get(ptr..end) else {
        return FAULT;
    };
    let mut total = 0u32;
    for entry in iovecs.chunks_exact(8) {
        let start = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]) as usize;
        let length = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
        if start
            .checked_add(length as usize)
            .is_none_or(|end| end > data.len())
        {
            return FAULT;
        }
        let Some(next) = total.checked_add(length) else {
            return INVAL;
        };
        total = next;
    }
    // The virtual sink discards bytes; only a four-byte count is written to guest memory.
    memory
        .write(&mut caller, written, &total.to_le_bytes())
        .map_or(FAULT, |_| 0)
}
