//! Link the compiler's own fuzzing runtime only into the harness.
use std::{env, path::PathBuf, process::Command};

fn main() {
    for key in ["CORDUIT_LIBFUZZER", "CLANG"] {
        println!("cargo:rerun-if-env-changed={key}");
    }
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let library = match os.as_str() {
        "windows" => format!("clang_rt.fuzzer-{arch}.lib"),
        "macos" => "libclang_rt.fuzzer_osx.a".into(),
        _ => format!("libclang_rt.fuzzer-{arch}.a"),
    };
    let archive = env::var_os("CORDUIT_LIBFUZZER")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let result = Command::new(env::var_os("CLANG").unwrap_or_else(|| "clang".into()))
                .arg(format!("--print-file-name={library}"))
                .output()
                .expect("install Clang or set CORDUIT_LIBFUZZER");
            assert!(result.status.success(), "Clang could not locate {library}");
            PathBuf::from(String::from_utf8(result.stdout).unwrap().trim())
        });
    assert!(
        archive.is_absolute() && archive.is_file(),
        "install compiler-rt or set CORDUIT_LIBFUZZER to the full path of {library}"
    );
    println!("cargo:rerun-if-changed={}", archive.display());
    println!("cargo:rustc-link-arg={}", archive.display());
    match os.as_str() {
        "windows" => println!("cargo:rustc-link-arg=/INCLUDE:main"),
        "macos" => println!("cargo:rustc-link-arg=-lc++"),
        _ => println!("cargo:rustc-link-arg=-lstdc++"),
    }
}
