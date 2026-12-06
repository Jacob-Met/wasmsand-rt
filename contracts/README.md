# Runtime Contract (`runtime-v1.json`)

`runtime-v1.json` specifies the default-deny WASI Preview 1 subset, per-invocation resource ceilings, deterministic execution lifecycle, and JSONL benchmark schema exposed by `wasmsand-rt` (`wsand_core` and `wsand_cli`).

## Capability & Resource Surface

- **Entrypoint**: `_start: () -> ()` (validated WebAssembly binary up to `1 MiB`; pre-serialized engine artifacts are never accepted).
- **Host Imports**: Only `wasi_snapshot_preview1::fd_write` and `wasi_snapshot_preview1::fd_close` are linked. All guest pointer/length ranges (`iovecs <= 64`) are checked against linear memory bounds before reading; output bytes are discarded or counted according to `Limits::virtual_fds` (`0` = none, `1` = stdout, `2` = stdout + stderr). No host file descriptors, environment variables, clocks, sockets, or ambient directories enter the store.
- **Per-Run Ceilings**:
  - `fuel`: `1 ..= 10,000,000` instructions (default `100,000`), shared across the optional Wasm `start` section and `_start`.
  - `memory_bytes`: up to `16 MiB` (`16,777,216` bytes; default `1 MiB`) of guest linear memory (`1` linear memory, `1` table up to `4,096` elements).

## Execution Lifecycle & Failure Phases

1. `RunPhase::Setup` — Validate engine ownership, fuel bounds, virtual descriptor mask, and linear memory ceiling before allocating per-run store state.
2. `RunPhase::Instantiate` — Link only the two virtual sink imports and allocate fresh guest resources.
3. `RunPhase::StartSection` — Run the module's optional Wasm `start` function under the shared fuel budget.
4. `RunPhase::Entrypoint` — Resolve typed `_start` and execute once; drop all mutable store state upon return or trap.

## Benchmark & Fixture Telemetry (`wsand-bench-v1`)

`wsand_cli fixtures` emits the SHA-256 digests of the built-in WAT and compiled WebAssembly fixtures. `wsand_cli bench <SAMPLES> <WARMUPS> [BASELINE_SHA]` emits newline-delimited JSON records separating module validation (`prepare_ns`), warm-engine fresh-store instantiation (`instantiate_ns`), guest `_start` execution (`entrypoint_ns`), and cold end-to-end execution (`end_to_end_ns`), verifying identical fuel consumption across repeated fresh instances.
