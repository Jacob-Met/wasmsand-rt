use wasmi::core::TrapCode;
use wsand_core::{Limits, Sandbox};

#[test]
fn fresh_stores_have_identical_fuel() {
    let sandbox = Sandbox::new().unwrap();
    let module = sandbox
        .prepare(&wat::parse_str(r#"(module (func (export "_start")))"#).unwrap())
        .unwrap();
    let first = sandbox.run(&module, Limits::default()).unwrap();
    assert!(first > 0);
    assert_eq!(sandbox.run(&module, Limits::default()).unwrap(), first);
    assert!(
        Sandbox::new()
            .unwrap()
            .run(&module, Limits::default())
            .is_err()
    );
}

#[test]
fn start_section_and_export_share_fuel() {
    let sandbox = Sandbox::new().unwrap();
    let encode = |start| {
        wat::parse_str(format!(
            r#"(module (func $run (export "_start") (nop)) {start})"#
        ))
        .unwrap()
    };
    let alone = sandbox.prepare(&encode("")).unwrap();
    let fuel = sandbox.run(&alone, Limits::default()).unwrap();
    let with_start = sandbox.prepare(&encode("(start $run)")).unwrap();
    assert_eq!(
        sandbox
            .run(
                &with_start,
                Limits {
                    fuel,
                    ..Limits::default()
                }
            )
            .unwrap_err()
            .as_trap_code(),
        Some(TrapCode::OutOfFuel)
    );
}

#[test]
fn oversized_initial_memory_and_growth_are_denied() {
    let sandbox = Sandbox::new().unwrap();
    let limits = Limits {
        memory_bytes: 65536,
        ..Limits::default()
    };
    let initial = r#"(module (memory 2) (func (export "_start")))"#;
    let growth = r#"(module (memory 1 2) (func (export "_start") i32.const 1 memory.grow drop))"#;
    for source in [initial, growth] {
        let module = sandbox.prepare(&wat::parse_str(source).unwrap()).unwrap();
        assert!(sandbox.run(&module, limits).is_err());
        assert!(
            sandbox
                .run(
                    &module,
                    Limits {
                        memory_bytes: 131072,
                        ..limits
                    }
                )
                .is_ok()
        );
    }
}

#[test]
fn ambient_capabilities_are_not_linked() {
    let sandbox = Sandbox::new().unwrap();
    for (namespace, name) in [
        ("wasi_snapshot_preview1", "path_open"),
        ("wasi_snapshot_preview1", "sock_accept"),
        ("env", "host_callback"),
    ] {
        let source =
            format!(r#"(module (import "{namespace}" "{name}" (func)) (func (export "_start")))"#);
        let module = sandbox.prepare(&wat::parse_str(source).unwrap()).unwrap();
        let err = sandbox.run(&module, Limits::default()).unwrap_err();
        assert!(err.to_string().contains(name));
    }
}

#[test]
fn virtual_fds_are_closed_and_reset_per_run() {
    let sandbox = Sandbox::new().unwrap();
    let source = r#"(module
      (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
      (func (export "_start")
        i32.const 2 call $close i32.const 8 i32.ne if unreachable end
        i32.const 1 call $close if unreachable end
        i32.const 1 call $close i32.const 8 i32.ne if unreachable end))"#;
    let module = sandbox.prepare(&wat::parse_str(source).unwrap()).unwrap();
    for _ in 0..2 {
        sandbox
            .run(
                &module,
                Limits {
                    virtual_fds: 1,
                    ..Limits::default()
                },
            )
            .unwrap();
    }
    for cap in [0, 2, 3] {
        assert!(
            sandbox
                .run(
                    &module,
                    Limits {
                        virtual_fds: cap,
                        ..Limits::default()
                    }
                )
                .is_err()
        );
    }
}

#[test]
fn sink_write_checks_guest_ranges_before_counting() {
    let sandbox = Sandbox::new().unwrap();
    let source = r#"(module
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 0) "\10\00\00\00\03\00\00\00")
      (func (export "_start")
        i32.const 1 i32.const 0 i32.const 1 i32.const 8 call $write if unreachable end
        i32.const 8 i32.load i32.const 3 i32.ne if unreachable end
        i32.const 1 i32.const -1 i32.const 1 i32.const 8 call $write i32.const 21 i32.ne if unreachable end
        i32.const 1 i32.const 0 i32.const 65 i32.const 8 call $write i32.const 28 i32.ne if unreachable end
        i32.const 8 i32.load i32.const 3 i32.ne if unreachable end))"#;
    let module = sandbox.prepare(&wat::parse_str(source).unwrap()).unwrap();
    sandbox
        .run(
            &module,
            Limits {
                virtual_fds: 1,
                ..Limits::default()
            },
        )
        .unwrap();
}
