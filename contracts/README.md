# Runtime contract and evidence

`runtime-v1.json` describes the supported ABI, resource limits, lifecycle and
explicitly unproven host properties. It is a compatibility contract, not an
assertion that a hardware benchmark or independent security audit has passed.

## Lifecycle and errors

A `Sandbox` owns an engine and a linker containing exactly `fd_write` and
`fd_close`. `prepare` validates a bounded binary and binds it to that engine.
Every `instantiate` creates a fresh store, resource limiter, fuel budget and
virtual descriptor set. It executes the optional start section and resolves the
typed `_start` export. A `ReadyInstance` is consumed by its single `run` call;
mutable guest state is never returned to a pool or another tenant.

The compatibility `run` API returns total consumed fuel and the original engine
error. `run_metered` additionally reports start-section and entrypoint fuel and
the failing `RunPhase`: `Setup`, `Instantiate`, `StartSection`, or `Entrypoint`.
The engine trap code remains available through the error's `source` field.
Consumers must retain phase and trap code; an unknown trap is a failure, and
message text must not be used to turn a failure into success.

Virtual descriptors are discard-only sinks. Enabling stdout does not inherit
the host's stdout descriptor, and zero descriptors are enabled by default.
The supported calls return Preview 1 errno values to guest code; they grant no
host filesystem, environment, network, clock, RNG or process access.
Closing a virtual descriptor affects only the current instance.

Guest fuel is deterministic instruction accounting. Linear memory limits apply
to WebAssembly pages, with trapping growth failure. Neither establishes a host
RSS bound, process CPU limit or wall-clock watchdog. Those properties require
separate implementation and independent evidence before production promotion.

## Source-bound smoke evidence

From a clean committed checkout, capture the unchanged sealed verifier:

```sh
python3 tools/verify_evidence.py capture-smoke /tmp/wsand-smoke.json \
  --candidate "$(git rev-parse HEAD)" --baseline ACCEPTED_MAIN_SHA
python3 tools/verify_evidence.py verify-smoke /tmp/wsand-smoke.json \
  --candidate "$(git rev-parse HEAD)" --baseline ACCEPTED_MAIN_SHA
```

The capture retains stdout and stderr next to the report and hashes their exact
bytes. It records the candidate, accepted baseline and complete source tree in
the report and verifier log. Verification requires the exact clean candidate
checkout, all original and Wave 1 boundary cases, all individual test results,
zero failed/ignored/filtered tests, and matching contract and verifier bytes.
A zero-test run, changed log, stale candidate or missing case fails. Evidence
must be written outside the checkout so its creation cannot change the source.

The caller obtains the accepted `main` identity from the upstream Git repository. Local reports
are consistency evidence, not signed attestations. Retain the independent
Ring-2 job ID and immutable CAS receipt when associating them with releases.
An author-run test job alone cannot substitute for an independent rerun.

## Hardware benchmark evidence

The runner emits a `wsand-bench-v1` JSONL header followed by every sample for the
pinned tiny, medium and memory-heavy fixtures. Preserve the entire file; never
delete slow samples. Times are integer nanoseconds. The p99 calculation uses
the nearest rank, `ceil(0.99 * n)`.

`prepare_ns` measures validation/preparation. `instantiate_ns` starts with an
already prepared module and includes a fresh store, linker instance, start
section and export lookup. `entrypoint_ns` measures invoking `_start` on that
fresh instance. `end_to_end_ns` is an independent cold engine/linker,
preparation and execution measurement. Never sum independent distributions or
rename a whole-run timing as instantiation latency.

```sh
python3 tools/verify_evidence.py verify-benchmark /tmp/candidate.jsonl \
  --candidate CANDIDATE_SHA --baseline ACCEPTED_MAIN_SHA \
  --fixture-manifest /tmp/independently-pinned-fixtures.json \
  --comparison /tmp/accepted-baseline.jsonl --max-p99-ns 200000
```

Independently recompute the fixture manifest from frozen WAT and generated
WebAssembly bytes. It contains `fixture_hashes` keyed by fixture name, with
`wat_sha256` and `wasm_sha256`, and the exact `limits` object. The gate requires
release-profile AMD EPYC metadata, at least 100 complete samples per fixture,
unique indexes, matching hashes and limits, stable fuel, and a complete
baseline measured under comparable conditions. It enforces a strict cold
instantiation p99 below 200000 ns and no p99 regression against that baseline.

`inspect-benchmark` reports validated measurements with `qualified: false`;
it cannot replace `verify-benchmark` or an independent audit. Metadata checks
establish internal consistency; the job receipt and independent auditor
establish where the measurement actually ran. Other CPUs may establish
correctness but cannot satisfy the EPYC gate. Parser tests use temporary,
clearly synthetic samples and make no speed claim. No UI or graphics gate
applies to this Rust library and command runner.
