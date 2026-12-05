use wasmi::core::TrapCode;
use wsand_core::{Limits, Prepared, RunPhase, Sandbox};

const PAGE: usize = 65_536;

fn prepare(sandbox: &Sandbox, source: &str) -> Prepared {
    sandbox.prepare(&wat::parse_str(source).unwrap()).unwrap()
}

fn with_fuel(fuel: u64) -> Limits {
    Limits {
        fuel,
        ..Limits::default()
    }
}

fn with_memory(memory_bytes: usize) -> Limits {
    Limits {
        memory_bytes,
        ..Limits::default()
    }
}

#[test]
fn exact_fuel_is_shared_across_initialization_and_entrypoint() {
    let sandbox = Sandbox::new().unwrap();
    let module = prepare(
        &sandbox,
        r#"(module
          (global $n (mut i32) (i32.const 0))
          (func $tick global.get $n i32.const 1 i32.add global.set $n)
          (func $init call $tick call $tick)
          (start $init)
          (func (export "_start") call $tick global.get $n i32.const 3 i32.ne if unreachable end))"#,
    );
    let report = sandbox.run_metered(&module, Limits::default()).unwrap();
    assert!(report.start_section > 1);
    assert!(report.entrypoint > 0);

    // After the section the command resumes from the same store with no refill.
    for (budget, phase) in [
        (report.start_section - 1, RunPhase::StartSection),
        (report.start_section, RunPhase::Entrypoint),
        (report.consumed() - 1, RunPhase::Entrypoint),
    ] {
        let err = sandbox.run_metered(&module, with_fuel(budget)).unwrap_err();
        assert_eq!(err.phase, phase);
        assert_eq!(err.source.as_trap_code(), Some(TrapCode::OutOfFuel));
    }

    let ready = sandbox
        .instantiate(&module, with_fuel(report.consumed()))
        .unwrap();
    assert_eq!(ready.run_metered().unwrap(), report);
    assert_eq!(
        sandbox.run(&module, Limits::default()).unwrap(),
        report.consumed()
    );
}

#[test]
fn no_start_section_consumes_no_start_fuel() {
    let sandbox = Sandbox::new().unwrap();
    let module = prepare(&sandbox, r#"(module (func (export "_start")))"#);
    let report = sandbox.run_metered(&module, Limits::default()).unwrap();
    assert_eq!(report.start_section, 0);
    assert!(report.entrypoint > 0);
    assert_eq!(report.entrypoint, report.consumed());
}

#[test]
fn initial_memory_requires_the_whole_page() {
    let sandbox = Sandbox::new().unwrap();
    let module = prepare(&sandbox, r#"(module (memory 1) (func (export "_start")))"#);
    for cap in [0, 1, PAGE - 1] {
        let err = sandbox.run_metered(&module, with_memory(cap)).unwrap_err();
        assert_eq!(err.phase, RunPhase::Instantiate);
    }
    sandbox.run_metered(&module, with_memory(PAGE)).unwrap();

    let empty = prepare(
        &sandbox,
        r#"(module (memory 0) (func (export "_start") memory.size if unreachable end))"#,
    );
    sandbox.run_metered(&empty, with_memory(0)).unwrap();
}

#[test]
fn growth_requires_the_whole_next_page_in_either_guest_phase() {
    let sandbox = Sandbox::new().unwrap();
    for (section, command, phase) in [
        ("(start $grow)", "", RunPhase::StartSection),
        ("", "call $grow", RunPhase::Entrypoint),
    ] {
        let source = format!(
            r#"(module
              (memory 1 3)
              (func $grow
                i32.const 1 memory.grow i32.const 1 i32.ne if unreachable end
                memory.size i32.const 2 i32.ne if unreachable end)
              {section}
              (func (export "_start") {command}))"#
        );
        let module = prepare(&sandbox, &source);
        for cap in [PAGE, 2 * PAGE - 1] {
            let err = sandbox.run_metered(&module, with_memory(cap)).unwrap_err();
            assert_eq!(err.phase, phase);
            // A guest-side assertion is not evidence that the engine trapped growth.
            assert_ne!(
                err.source.as_trap_code(),
                Some(TrapCode::UnreachableCodeReached)
            );
        }
        sandbox.run_metered(&module, with_memory(2 * PAGE)).unwrap();
    }
}

#[test]
fn rejected_policy_and_entrypoint_have_distinct_phases() {
    let sandbox = Sandbox::new().unwrap();
    let module = prepare(&sandbox, "(module)");
    let err = sandbox.run_metered(&module, with_fuel(0)).unwrap_err();
    assert_eq!(err.phase, RunPhase::Setup);
    let err = sandbox.run_metered(&module, Limits::default()).unwrap_err();
    assert_eq!(err.phase, RunPhase::Entrypoint);
}

#[test]
fn absent_wasi_capabilities_are_missing_even_with_their_correct_signatures() {
    use wasmi::errors::{ErrorKind, InstantiationError, LinkerError};

    let sandbox = Sandbox::new().unwrap();
    let import = |name: &str, signature: &str| {
        prepare(
            &sandbox,
            &format!(
                r#"(module (import "wasi_snapshot_preview1" "{name}" (func {signature}))
                    (func (export "_start")))"#
            ),
        )
    };

    // All imports remain uncalled. A stub returning an errno would link and fail this test.
    for (name, signature) in [
        (
            "path_open",
            "(param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)",
        ),
        ("sock_accept", "(param i32 i32 i32) (result i32)"),
        ("clock_time_get", "(param i32 i64 i32) (result i32)"),
        ("random_get", "(param i32 i32) (result i32)"),
        ("environ_sizes_get", "(param i32 i32) (result i32)"),
        ("environ_get", "(param i32 i32) (result i32)"),
        ("proc_exit", "(param i32)"),
    ] {
        let module = import(name, signature);
        let err = sandbox.run_metered(&module, Limits::default()).unwrap_err();
        assert_eq!(err.phase, RunPhase::Instantiate);
        assert!(
            matches!(
                err.source.kind(),
                ErrorKind::Linker(LinkerError::MissingDefinition { .. })
            ),
            "{name}: {err}"
        );
    }

    let linked = import("fd_close", "(param i32) (result i32)");
    sandbox.run_metered(&linked, Limits::default()).unwrap();
    let wrong_signature = import("fd_close", "");
    let err = sandbox
        .run_metered(&wrong_signature, Limits::default())
        .unwrap_err();
    assert_eq!(err.phase, RunPhase::Instantiate);
    assert!(matches!(
        err.source.kind(),
        ErrorKind::Instantiation(InstantiationError::FuncTypeMismatch { .. })
    ));
    assert!(!matches!(
        err.source.kind(),
        ErrorKind::Linker(LinkerError::MissingDefinition { .. })
    ));
}
