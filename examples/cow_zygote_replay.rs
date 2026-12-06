//! Copy-on-write (`CoW`) 4 KiB zygote reset, capability VFS, and deterministic replay.
//!
//! Run with:
//!   cargo run --locked --example cow_zygote_replay

use wasmsand_rt::{
    PAGE_BYTES, Zygote,
    replay::{Input, Recorder, Transcript},
    vfs::{ROOT, Rights, Vfs},
};

fn main() {
    // 1. Build an immutable 64 KiB (16-page) zygote image and instantiate a warm clone.
    let mut base_mem = vec![0_u8; 16 * PAGE_BYTES];
    base_mem[0..8].copy_from_slice(b"ZYGOTE01");
    let zygote = Zygote::new(base_mem, vec![100_u64, 200_u64], vec![Some(0), None]);
    let mut inst = zygote.instantiate();

    // Mutate only 2 out of 16 pages plus 1 global, then reset in O(dirty_pages).
    inst.write(0, b"MUTATED!").expect("write page 0");
    inst.write(9 * PAGE_BYTES + 16, &[0xAA; 64]).expect("write page 9");
    inst.set_global(0, 999).expect("mutate global 0");
    let counts = inst.reset();
    let mut restored = [0_u8; 8];
    inst.read(0, &mut restored).expect("read restored page 0");
    assert_eq!(&restored, b"ZYGOTE01");
    assert_eq!(counts.pages, 2);
    assert_eq!(counts.globals, 1);

    // 2. Capability-scoped VFS with monotone rights attenuation & deterministic clock/PRNG.
    let mut vfs = Vfs::new(4096, 1_700_000_000_000_000_000, 0x5EED_CAFE_1234_5678);
    vfs.path_create_directory(ROOT, b"workspace").expect("mkdir workspace");
    let rw_dir = vfs.open_directory(ROOT, b"workspace", Rights::READ_WRITE).expect("open rw");
    let file_fd = vfs.path_open(rw_dir, b"artifact.bin", Rights::READ_WRITE, true).expect("create file");
    vfs.fd_write(file_fd, b"deterministic-payload").expect("write payload");
    vfs.fd_close(file_fd).expect("close fd");

    let ro_dir = vfs.open_directory(ROOT, b"workspace", Rights::READ).expect("open ro");
    assert!(
        vfs.path_open(ro_dir, b"forbid.bin", Rights::WRITE, true).is_err(),
        "read-only directory capability must reject write amplification"
    );

    let t1 = vfs.advance_time(25_000).expect("advance deterministic clock");
    let mut rand_bytes = [0_u8; 8];
    vfs.random_get(&mut rand_bytes);

    // 3. Record host boundary inputs into a canonical transcript and verify strict replay.
    let module_id = [0x42_u8; 32];
    let mut recorder = Recorder::new(module_id);
    recorder
        .record(Input {
            step: 1,
            channel: 1,
            bytes: &t1.to_le_bytes(),
        })
        .expect("record step 1");
    recorder
        .record(Input {
            step: 2,
            channel: 2,
            bytes: &rand_bytes,
        })
        .expect("record step 2");

    let wire = recorder.as_bytes();
    let transcript = Transcript::parse(wire, module_id).expect("parse transcript");
    let mut cursor = transcript.replay();
    assert_eq!(cursor.read(1, 1).expect("replay step 1"), &t1.to_le_bytes());
    assert_eq!(cursor.read(2, 2).expect("replay step 2"), &rand_bytes);
    cursor.finish().expect("complete transcript replay");

    println!(
        "zygote_pages=16 dirty_pages_reset={} dirty_globals_reset={}",
        counts.pages, counts.globals
    );
    println!(
        "vfs_used_bytes={} virtual_clock_ns={} transcript_wire_bytes={}",
        vfs.used_bytes(),
        t1,
        wire.len()
    );
}
