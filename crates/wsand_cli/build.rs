use std::env;
use std::path::Path;
use std::process::Command;

fn output(program: &str, args: &[&str]) -> Option<String> {
    let result = Command::new(program).args(args).output().ok()?;
    result.status.success().then_some(())?;
    Some(String::from_utf8(result.stdout).ok()?.trim().to_owned())
}

fn source_revision() -> Option<String> {
    let root = output("git", &["rev-parse", "--show-toplevel"])?;
    let reference = output("git", &["symbolic-ref", "-q", "HEAD"]);
    let mut paths = vec!["HEAD", "index", "packed-refs"];
    if let Some(reference) = &reference {
        paths.push(reference);
    }
    for path in paths {
        let path = output(
            "git",
            &["rev-parse", "--path-format=absolute", "--git-path", path],
        )?;
        println!("cargo:rerun-if-changed={path}");
    }
    for path in output("git", &["-C", &root, "ls-files"])?.lines() {
        let path = Path::new(&root).join(path);
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let changes = output("git", &["-C", &root, "status", "--porcelain"])?;
    if changes.is_empty() {
        output("git", &["-C", &root, "rev-parse", "--verify", "HEAD"])
    } else {
        None
    }
}

fn main() {
    let source = source_revision().unwrap_or_else(|| "unverified".to_owned());
    let compiler = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let rustc = output(&compiler, &["--version"]).unwrap_or_default();
    println!("cargo:rustc-env=WSAND_SOURCE_SHA={source}");
    println!("cargo:rustc-env=WSAND_RUSTC={rustc}");
    for name in ["PROFILE", "TARGET", "OPT_LEVEL"] {
        println!("cargo:rustc-env=WSAND_{name}={}", env::var(name).unwrap());
    }
}
