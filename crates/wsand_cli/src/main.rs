#![forbid(unsafe_code)]

use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::time::Instant;
use wsand_core::{Limits, Prepared, Sandbox};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const FIXTURES: [(&str, &str); 3] = [
    ("tiny", include_str!("../fixtures/tiny.wat")),
    ("medium", include_str!("../fixtures/medium.wat")),
    ("memory-heavy", include_str!("../fixtures/memory-heavy.wat")),
];

fn quoted(value: &str) -> String {
    let mut result = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\u{0000}'..='\u{001f}' => write!(result, "\\u{:04x}", u32::from(ch)).unwrap(),
            _ => result.push(ch),
        }
    }
    result.push('"');
    result
}

fn hex_digest(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sha256(bytes: &[u8]) -> Result<String> {
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("missing sha256sum stdin")?
        .write_all(bytes)?;
    let output = child.wait_with_output()?;
    let output_text = std::str::from_utf8(&output.stdout)?;
    let digest = output_text.split_ascii_whitespace().next().unwrap_or("");
    if !output.status.success() || !hex_digest(digest, 64) {
        return Err("sha256sum failed to identify fixture".into());
    }
    Ok(digest.to_owned())
}

struct Fixture {
    name: &'static str,
    wasm: Vec<u8>,
    hashes: String,
}

fn fixtures() -> Result<Vec<Fixture>> {
    let mut result = Vec::new();
    for (name, wat) in FIXTURES {
        let wasm = wat::parse_str(wat)?;
        let hashes = format!(
            r#""{name}":{{"wat_sha256":"{}","wasm_sha256":"{}"}}"#,
            sha256(wat.as_bytes())?,
            sha256(&wasm)?
        );
        result.push(Fixture { name, wasm, hashes });
    }
    Ok(result)
}

fn manifest(fixtures: &[Fixture]) -> String {
    let fields: Vec<_> = fixtures.iter().map(|f| f.hashes.as_str()).collect();
    format!("{{{}}}", fields.join(","))
}

fn detect_cpu_model() -> String {
    if let Ok(info) = fs::read_to_string("/proc/cpuinfo") {
        for line in info.lines() {
            if let Some((key, value)) = line.split_once(':')
                && key.trim() == "model name"
                && !value.trim().is_empty()
            {
                return value.trim().to_owned();
            }
        }
    }
    std::env::consts::ARCH.to_owned()
}

fn cli_range(input: &str, min: usize, max: usize) -> Result<usize> {
    let value = input.parse::<usize>()?;
    if !(min..=max).contains(&value) {
        return Err(format!("count must be between {min} and {max}").into());
    }
    Ok(value)
}

struct Sample {
    prepare_ns: u128,
    instantiate_ns: u128,
    entrypoint_ns: u128,
    end_to_end_ns: u128,
    fuel: u64,
}

fn measure(sandbox: &Sandbox, prepared: &Prepared, wasm: &[u8], limits: Limits) -> Result<Sample> {
    let begin = Instant::now();
    let fresh_module = sandbox.prepare(wasm)?;
    let prepare_ns = begin.elapsed().as_nanos();
    drop(fresh_module);

    let begin = Instant::now();
    let ready = sandbox.instantiate(prepared, limits)?;
    let instantiate_ns = begin.elapsed().as_nanos();

    let begin = Instant::now();
    let fuel = ready.run()?;
    let entrypoint_ns = begin.elapsed().as_nanos();

    let begin = Instant::now();
    let cold_fuel = {
        let fresh = Sandbox::new()?;
        let module = fresh.prepare(wasm)?;
        fresh.run(&module, limits)?
    };
    let end_to_end_ns = begin.elapsed().as_nanos();
    if fuel != cold_fuel {
        return Err("entrypoint fuel diverged across fresh instances".into());
    }
    Ok(Sample {
        prepare_ns,
        instantiate_ns,
        entrypoint_ns,
        end_to_end_ns,
        fuel,
    })
}

fn benchmark(args: &[String], stdout: &mut impl Write) -> Result<()> {
    let samples = cli_range(&args[2], 1, 4096)?;
    let warmups = cli_range(&args[3], 0, 512)?;
    let candidate = env!("WSAND_SOURCE_SHA");
    let baseline = args.get(4).map(String::as_str).unwrap_or(candidate);
    let cpu = detect_cpu_model();
    let uname = Command::new("uname").arg("-srm").output()?;
    if !uname.status.success() || uname.stdout.is_empty() {
        return Err("kernel metadata unavailable".into());
    }
    let os = String::from_utf8(uname.stdout)?;
    let command: Vec<_> = args.iter().map(|arg| quoted(arg)).collect();
    let fixtures = fixtures()?;
    let hashes = manifest(&fixtures);
    if hashes != include_str!("../fixture-manifest.json").trim() {
        return Err("compiled fixture bytes differ from pinned manifest".into());
    }
    let limits = Limits::default();
    let sandbox = Sandbox::new()?;
    let prepared: Vec<_> = fixtures
        .iter()
        .map(|f| sandbox.prepare(&f.wasm))
        .collect::<std::result::Result<_, _>>()?;
    let mut report = String::new();
    writeln!(
        report,
        concat!(
            r#"{{"schema":"wsand-bench-v1","candidate_sha":"{}","baseline_sha":"{}","#,
            r#""cpu_model":{},"os":{},"rustc":{},"target":{},"profile":{},"opt_level":{},"#,
            r#""command":[{}],"fixture_hashes":{},"samples":{},"warmups":{},"#,
            r#""limits":{{"fuel":{},"memory_bytes":{},"virtual_fds":{}}}}}"#
        ),
        candidate,
        baseline,
        quoted(&cpu),
        quoted(os.trim()),
        quoted(env!("WSAND_RUSTC")),
        quoted(env!("WSAND_TARGET")),
        quoted(env!("WSAND_PROFILE")),
        quoted(env!("WSAND_OPT_LEVEL")),
        command.join(","),
        hashes,
        samples,
        warmups,
        limits.fuel,
        limits.memory_bytes,
        limits.virtual_fds
    )?;
    // Rotate fixture order across iterations to reduce sensitivity to clock drift.
    for iteration in 0..warmups + samples {
        for offset in 0..fixtures.len() {
            let position = (iteration + offset) % fixtures.len();
            let fixture = &fixtures[position];
            let row = measure(&sandbox, &prepared[position], &fixture.wasm, limits)?;
            if iteration >= warmups {
                writeln!(
                    report,
                    concat!(
                        r#"{{"fixture":"{}","index":{},"prepare_ns":{},"instantiate_ns":{},"#,
                        r#""entrypoint_ns":{},"end_to_end_ns":{},"fuel":{}}}"#
                    ),
                    fixture.name,
                    iteration - warmups,
                    row.prepare_ns,
                    row.instantiate_ns,
                    row.entrypoint_ns,
                    row.end_to_end_ns,
                    row.fuel
                )?;
            }
        }
    }
    stdout.write_all(report.as_bytes())?;
    Ok(())
}

fn run_module(args: &[String], stdout: &mut impl Write) -> Result<()> {
    let path = args.get(2).ok_or("missing module path (.wasm or .wat)")?;
    let raw = fs::read(path)?;
    let wasm = if path.ends_with(".wat") {
        wat::parse_bytes(&raw)?.into_owned()
    } else {
        raw
    };
    let mut limits = Limits::default();
    let mut idx = 3;
    while idx < args.len() {
        match args[idx].as_str() {
            "--fuel" => {
                idx += 1;
                limits.fuel = args.get(idx).ok_or("missing --fuel value")?.parse()?;
            }
            "--memory-bytes" => {
                idx += 1;
                limits.memory_bytes = args.get(idx).ok_or("missing --memory-bytes value")?.parse()?;
            }
            "--virtual-fds" => {
                idx += 1;
                limits.virtual_fds = args.get(idx).ok_or("missing --virtual-fds value")?.parse()?;
            }
            other => return Err(format!("unknown flag: {other}").into()),
        }
        idx += 1;
    }
    let sandbox = Sandbox::new()?;
    let begin_prep = Instant::now();
    let prepared = sandbox.prepare(&wasm)?;
    let prepare_ns = begin_prep.elapsed().as_nanos();
    let begin_inst = Instant::now();
    let ready = sandbox.instantiate_metered(&prepared, limits).map_err(|e| format!("{:?}: {}", e.phase, e.source))?;
    let instantiate_ns = begin_inst.elapsed().as_nanos();
    let begin_exec = Instant::now();
    let report = ready.run_metered().map_err(|e| format!("{:?}: {}", e.phase, e.source))?;
    let entrypoint_ns = begin_exec.elapsed().as_nanos();
    writeln!(
        stdout,
        r#"{{"status":"ok","fuel_consumed":{},"fuel_limit":{},"memory_bytes":{},"prepare_ns":{},"instantiate_ns":{},"entrypoint_ns":{}}}"#,
        report.consumed(),
        limits.fuel,
        limits.memory_bytes,
        prepare_ns,
        instantiate_ns,
        entrypoint_ns
    )?;
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    let mut stdout = io::stdout().lock();
    match args.get(1).map(String::as_str) {
        Some("fixtures") if args.len() == 2 => writeln!(stdout, "{}", manifest(&fixtures()?))?,
        Some("bench") if (4..=5).contains(&args.len()) => benchmark(&args, &mut stdout)?,
        Some("run") if args.len() >= 3 => run_module(&args, &mut stdout)?,
        _ => {
            return Err(
                "usage: wsand_cli run <MODULE.wasm|MODULE.wat> [--fuel N] [--memory-bytes M] [--virtual-fds K] | fixtures | bench <SAMPLES> <WARMUPS> [BASELINE_SHA]".into(),
            );
        }
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("wsand_cli: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}
