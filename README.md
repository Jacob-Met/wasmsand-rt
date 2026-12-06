# wasmsand-rt

[![CI](https://github.com/Jacob-Met/wasmsand-rt/actions/workflows/ci.yml/badge.svg)](https://github.com/Jacob-Met/wasmsand-rt/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Rust: 1.88+](https://img.shields.io/badge/Rust-1.88%2B-orange.svg)](./Cargo.toml)

Deterministic, fuel-metered WebAssembly capability sandbox in safe Rust (`#![forbid(unsafe_code)]`), combining a default-deny WASI Preview 1 execution engine with copy-on-write (`CoW`) page-level zygote reset, capability-attenuated virtual filesystems, host ABI pointer fences, and canonical transcript replay.

## Quickstart

Requires a standard Rust toolchain (`1.88+`):

```sh
cargo run --locked --example quickstart_sandbox
cargo run --locked --example cow_zygote_replay
cargo run --locked -p wsand_cli -- run crates/wsand_cli/fixtures/tiny.wat --fuel 10000
cargo test --workspace --locked --all-targets
```

Sample output from the two self-contained examples:

```text
module_bytes=222 fuel_consumed=755 repeatability=exact
tight_budget_phase=Entrypoint abi_checked_range=64..97

zygote_pages=16 dirty_pages_reset=2 dirty_globals_reset=1
vfs_used_bytes=21 virtual_clock_ns=1700000000000025000 transcript_wire_bytes=60
```

## Library Usage

```rust
use wasmsand_rt::{Limits, Sandbox};

fn execute_guest(wasm_bytes: &[u8]) -> Result<u64, Box<dyn std::error::Error>> {
    let sandbox = Sandbox::new()?;
    let prepared = sandbox.prepare(wasm_bytes)?;
    let limits = Limits {
        fuel: 100_000,
        memory_bytes: 1 << 20, // 1 MiB guest linear memory ceiling
        virtual_fds: 1,        // virtual discard stdout only; zero host handles
    };
    let report = sandbox.run_metered(&prepared, limits).map_err(|e| e.source)?;
    Ok(report.consumed())
}
```

## Architecture

```mermaid
flowchart LR
    WASM["Untrusted .wasm / .wat"] --> SCREEN["wsand_sec_torture / stack_guard<br/>Structural & Stack Screening"]
    SCREEN --> CORE["wsand_core / wsand_det_vm<br/>Fuel-Metered Default-Deny Engine"]
    CORE <--> FENCE["wsand_abi_fence<br/>Checked wasm32 Guest Slices"]
    FENCE <--> VFS["wsand_cap_vfs<br/>Attenuated VFS + Virtual Clock/PRNG"]
    VFS <--> REPLAY["wsand_trace_replay<br/>Canonical Host-Input Transcript"]
    CORE <--> COW["wsand_cow_reset<br/>4 KiB Arc Zygote & Dirty-Bitmap Reset"]
```

### Design Invariants

- **Zero Ambient Capabilities**: Guest modules execute against an isolated store with no host file descriptors, sockets, environment variables, or wall-clock access. `wsand_core` links only virtual sink `fd_write` and `fd_close` under `wasi_snapshot_preview1`, validating every `ciovec` pointer/length pair before reading guest memory.
- **Shared Start + Entrypoint Fuel Accounting**: Per-run fuel (`1 ..= 10,000,000`) is installed prior to instantiation and shared across the optional Wasm `start` section and `_start`, attributing traps to explicit lifecycle phases (`Setup`, `Instantiate`, `StartSection`, `Entrypoint`).
- **`O(dirty_pages)` Copy-on-Write Zygote Reset**: `wsand_cow_reset::Zygote` holds an immutable `Arc`-shared snapshot of `4 KiB` linear-memory pages, globals, and table slots. Warm `Instance` clones track dirtied pages in a hierarchical 64-ary bitmap so `reset()` restores only mutated pages, globals, and table entries.
- **Monotone Capability Attenuation & Time-Travel Replay**: `wsand_cap_vfs::Vfs` enforces byte quotas, directory-handle confinement (`..` cannot escape an opened directory capability), monotone `Rights` narrowing, a caller-stepped virtual nanosecond clock, and a deterministic PRNG. `wsand_trace_replay` records host-boundary inputs into a length-framed binary transcript bound to a 32-byte module digest and verifies exact `(step, channel)` ordering during replay.

## Workspace Crates

| Crate | Role |
| :--- | :--- |
| `wasmsand-rt` *(root)* | Unified library facade re-exporting sandbox, CoW zygote, VFS, ABI fence, stack guard, and replay APIs. |
| [`wsand_core`](./crates/wsand_core) | Default-deny WASI Preview 1 `_start` sandbox (`wasmi`-backed) with phase-attributed traps and fuel reports. |
| [`wsand_cow_reset`](./crates/wsand_cow_reset) | `4 KiB` page-granular `Arc` zygotes and hierarchical dirty-bitmap `reset()` engine. |
| [`wsand_cap_vfs`](./crates/wsand_cap_vfs) | In-memory capability VFS with monotone rights attenuation, quota enforcement, virtual clock, and seeded PRNG. |
| [`wsand_trace_replay`](./crates/wsand_trace_replay) | Deterministic host-input transcript wire encoder, parser, prefix slicer, and strict replay cursor. |
| [`wsand_det_vm`](./crates/wsand_det_vm) | Canonical deterministic Wasm evaluator emitting 32-byte execution state digests alongside remaining fuel. |
| [`wsand_abi_fence`](./crates/wsand_abi_fence) | `wasm32` guest pointer/length bounds validation (`checked_range`) and atomic host-side buffer snapshotting. |
| [`wsand_stack_guard`](./crates/wsand_stack_guard) | Call-depth (`FRAME_BYTES = 32`) and operand-stack (`VALUE_BYTES = 8`) budget instrumentation. |
| [`wsand_sec_torture`](./crates/wsand_sec_torture) | Structural binary pre-screener (`inspect`) and 250-case adversarial trap, fuel, and allocation torture suite. |
| [`wsand_cli`](./crates/wsand_cli) | Command-line runner (`wsand_cli run`, `wsand_cli fixtures`, `wsand_cli bench`) emitting `wsand-bench-v1` JSONL telemetry. |

## Runtime Contract & Scope Boundaries

See [`contracts/runtime-v1.json`](./contracts/runtime-v1.json) and [`contracts/README.md`](./contracts/README.md) for exact WASI errno mappings, resource ceilings (`1 MiB` module binary ceiling, `16 MiB` guest linear memory ceiling, `64` iovecs per write), and explicit non-goals (guest linear-memory ceilings bound WebAssembly memory rather than host process RSS or kernel CPU cgroups).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
