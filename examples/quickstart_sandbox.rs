//! Minimal end-to-end WASI Preview 1 fuel-metered sandbox quickstart.
//!
//! Run with:
//!   cargo run --locked --example quickstart_sandbox

use wasmsand_rt::{Limits, RunPhase, Sandbox, abi_fence};

const GUEST_WAT: &str = "(module
  (import \"wasi_snapshot_preview1\" \"fd_write\"
    (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (memory (export \"memory\") 1)
  (data (i32.const 64) \"hello from deterministic sandbox\\n\")
  (func (export \"_start\")
    (local $i i32)
    (i32.store (i32.const 0) (i32.const 64))
    (i32.store (i32.const 4) (i32.const 33))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))
    (loop $spin
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $spin (i32.lt_u (local.get $i) (i32.const 250))))))";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let wasm = wat::parse_str(GUEST_WAT)?;
    let sandbox = Sandbox::new()?;
    let prepared = sandbox.prepare(&wasm)?;

    let limits = Limits {
        fuel: 50_000,
        memory_bytes: 1 << 20,
        virtual_fds: 1,
    };

    let run_a = sandbox.run_metered(&prepared, limits)?;
    let run_b = sandbox.run_metered(&prepared, limits)?;
    assert_eq!(run_a.consumed(), run_b.consumed());

    let tight = Limits { fuel: 40, ..limits };
    let err = sandbox
        .run_metered(&prepared, tight)
        .expect_err("tight fuel ceiling must trap deterministically");
    assert_eq!(err.phase, RunPhase::Entrypoint);

    let buf = abi_fence::GuestBuffer { memory: 0, ptr: 64, len: 33 };
    let checked = abi_fence::checked_range(buf.ptr, buf.len, 65_536).expect("valid wasm32 range");

    println!("module_bytes={} fuel_consumed={} repeatability=exact", wasm.len(), run_a.consumed());
    println!("tight_budget_phase={:?} abi_checked_range={}..{}", err.phase, checked.start, checked.end);
    Ok(())
}
