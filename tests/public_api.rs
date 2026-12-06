use wasmsand_rt::{
    Limits, PAGE_BYTES, RunPhase, Sandbox, Zygote,
    det_vm,
    replay::{Input, Recorder, Transcript},
    stack_guard,
    vfs::{ROOT, Rights, Vfs},
};

#[test]
fn unified_root_facade_roundtrips_sandbox_zygote_vfs_and_replay() {
    let wasm = wat::parse_str(r#"(module (func (export "_start") nop))"#).unwrap();
    let sandbox = Sandbox::new().unwrap();
    let prepared = sandbox.prepare(&wasm).unwrap();
    let r1 = sandbox.run_metered(&prepared, Limits::default()).unwrap();
    let r2 = sandbox.run_metered(&prepared, Limits::default()).unwrap();
    assert_eq!(r1.consumed(), r2.consumed());
    assert!(r1.consumed() > 0);

    let err = sandbox
        .run_metered(&prepared, Limits { fuel: 0, ..Limits::default() })
        .unwrap_err();
    assert_eq!(err.phase, RunPhase::Setup);

    let det = det_vm::Prepared::new(&wasm).unwrap();
    let d1 = det.run(10_000, 65_536).unwrap();
    let d2 = det.run(10_000, 65_536).unwrap();
    assert_eq!(d1.hash, d2.hash);
    assert_eq!(d1.remaining, d2.remaining);

    let sg = stack_guard::Prepared::new(&wasm).unwrap();
    let sg_rep = sg
        .run(stack_guard::Limits {
            stack_bytes: 4096,
            call_depth: 16,
            fuel: 10_000,
            memory_bytes: 65_536,
        })
        .unwrap();
    assert!(sg_rep.fault.is_none());

    let zygote = Zygote::new(vec![7_u8; 4 * PAGE_BYTES], vec![11], vec![None]);
    let mut inst = zygote.instantiate();
    inst.write(PAGE_BYTES + 4, b"delta").unwrap();
    let reset = inst.reset();
    assert_eq!(reset.pages, 1);

    let mut vfs = Vfs::new(1024, 0, 99);
    let fd = vfs.path_open(ROOT, b"note.txt", Rights::READ_WRITE, true).unwrap();
    vfs.fd_write(fd, b"abc").unwrap();
    vfs.fd_close(fd).unwrap();
    assert_eq!(vfs.used_bytes(), 3);

    let id = [9_u8; 32];
    let mut rec = Recorder::new(id);
    rec.record(Input { step: 0, channel: 1, bytes: b"abc" }).unwrap();
    let tr = Transcript::parse(rec.as_bytes(), id).unwrap();
    let mut rep = tr.replay();
    assert_eq!(rep.read(0, 1).unwrap(), b"abc");
    rep.finish().unwrap();
}
