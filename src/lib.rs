#![forbid(unsafe_code)]
//! Deterministic, fuel-metered WebAssembly capability sandbox in safe Rust.
//!
//! `wasmsand-rt` combines a default-deny WASI Preview 1 execution engine with
//! copy-on-write (`CoW`) page-level zygote reset, capability-attenuated in-memory
//! virtual filesystems, deterministic virtual clocks/PRNGs, host ABI pointer
//! fences, call-stack accounting, and canonical transcript recording/replay.
//!
//! # Architecture Modules
//!
//! - [`core`] (`wsand_core`): Default-deny WASI Preview 1 command sandbox (`_start`)
//!   with shared start/entrypoint fuel metering and bounded guest linear memory.
//! - [`cow`] (`wsand_cow_reset`): `Arc`-shared `4 KiB` page zygotes with hierarchical
//!   dirty bitmaps for `O(dirty_pages)` instance reset between runs.
//! - [`vfs`] (`wsand_cap_vfs`): Capability-scoped in-memory virtual filesystem with
//!   monotone directory right attenuation, quota tracking, deterministic clock, and seeded PRNG.
//! - [`replay`] (`wsand_trace_replay`): Length-framed host boundary transcript recorder
//!   and strict ordinal/channel verifier for time-travel replay.
//! - [`det_vm`] (`wsand_det_vm`): Canonical deterministic Wasm evaluator producing
//!   cryptographic state digests alongside remaining fuel.
//! - [`abi_fence`] (`wsand_abi_fence`): `wasm32` guest pointer/length bounds validation
//!   and immutable host-side buffer snapshotting before host processing.
//! - [`stack_guard`] (`wsand_stack_guard`): Static + dynamic call-frame and operand-stack
//!   budget instrumentation.
//! - [`sec_torture`] (`wsand_sec_torture`): Structural module pre-screener and 250-case
//!   adversarial trap/fuel/memory torture harness.
//!
//! # Quick Example
//!
//! ```rust
//! use wasmsand_rt::{Limits, Sandbox};
//!
//! let wasm = wat::parse_str(r#"(module (func (export "_start") nop))"#).unwrap();
//! let sandbox = Sandbox::new().unwrap();
//! let prepared = sandbox.prepare(&wasm).unwrap();
//! let report = sandbox.run_metered(&prepared, Limits::default()).unwrap();
//! assert!(report.consumed() > 0);
//! ```

pub use wsand_abi_fence as abi_fence;
pub use wsand_cap_vfs as vfs;
pub use wsand_core as core;
pub use wsand_cow_reset as cow;
pub use wsand_det_vm as det_vm;
pub use wsand_sec_torture as sec_torture;
pub use wsand_stack_guard as stack_guard;
pub use wsand_trace_replay as replay;

pub use wsand_core::{
    FuelReport, Limits, Prepared, ReadyInstance, RunFailure, RunPhase, Sandbox,
};
pub use wsand_cow_reset::{Instance as ZygoteInstance, PAGE_BYTES, ResetCounts, Zygote};
