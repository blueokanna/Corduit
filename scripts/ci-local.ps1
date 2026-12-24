# Local replica of .github/workflows/ci.yml (Windows host + cross targets).
#
# The CI matrix is the source of truth; this script exists because a change
# that only compiles on Windows can still break five CI jobs (that is exactly
# how a platform-`cfg` helper once slipped through: it compiled on Windows,
# Android and iOS, and broke ubuntu/macOS/MSRV/clippy/features).
#
# It pins RUSTC/RUSTDOC per toolchain on purpose: this machine's PATH puts a
# standalone Rust 1.78 install ahead of rustup, and a cargo/rustc (or rustdoc)
# mismatch shows up as "E0463: can't find crate for core" or
# "-Z unstable-options must also be passed to enable check-cfg".
#
# Usage:  powershell -ExecutionPolicy Bypass -File scripts\ci-local.ps1 [-Filter <substring>]
param(
    [string]$Filter = "",
    [string]$LogPath = ""
)

$ErrorActionPreference = 'Continue'
$script:ciStatus = 0
$script:matchedSteps = 0
$cargo = "$env:USERPROFILE\.cargo\bin\cargo.exe"
# One log per run: two concurrent invocations must not interleave their
# sections into the same file.
$log = if ($LogPath) { $LogPath } else { "target\ci-local-$PID.log" }
$logDir = Split-Path -Parent $log
if ($logDir) { [void](New-Item -ItemType Directory -Path $logDir -Force -ErrorAction Stop) }
$env:RUSTFLAGS = "-D warnings"
# Mirrors `RUSTDOCFLAGS` in ci.yml: a broken intra-doc link has to fail the build
# that broke it, not quietly degrade into plain text.
$env:RUSTDOCFLAGS = "-D warnings"
Set-Content -Path $log -Value "local CI replica (RUSTFLAGS=-D warnings)" -Encoding utf8

function Pin-Toolchain([string]$toolchain) {
    $dir = "$env:USERPROFILE\.rustup\toolchains\$toolchain-x86_64-pc-windows-msvc\bin"
    if (Test-Path "$dir\rustc.exe") { $env:RUSTC = "$dir\rustc.exe" } else { $env:RUSTC = "" }
    if (Test-Path "$dir\rustdoc.exe") { $env:RUSTDOC = "$dir\rustdoc.exe" } else { $env:RUSTDOC = "" }
    # `cargo fmt` shells out to `rustfmt`, and the PATH here starts with a
    # standalone 1.78 install whose rustfmt disagrees with the stable one CI
    # uses about long call expressions.
    if (Test-Path "$dir\rustfmt.exe") { $env:RUSTFMT = "$dir\rustfmt.exe" } else { $env:RUSTFMT = "" }
}

function Step {
    param(
        [string]$Title,
        [string]$Toolchain,
        [string[]]$CargoArgs,
        [string]$Target = ""
    )
    if ($Filter -and $Title.IndexOf($Filter, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return }
    $script:matchedSteps++

    Add-Content -Path $log -Value "=== $Title ===" -Encoding utf8
    Pin-Toolchain $Toolchain
    $full = @()
    if ($Target) { $full = @("--target", $Target) }
    $out = & $cargo "+$Toolchain" @CargoArgs @full 2>&1
    if ($LASTEXITCODE -ne 0) {
        $script:ciStatus = 1
        Add-Content -Path $log -Value "FAILED" -Encoding utf8
        $out | Select-Object -Last 20 | Out-File $log -Append -Encoding utf8
        return
    }
    $hits = $out | Select-String -Pattern '^(error|warning)|test result' | Select-Object -First 25
    if ($hits) { $hits | Out-File $log -Append -Encoding utf8 } else { "OK" | Out-File $log -Append -Encoding utf8 }
}

$lint = @("clippy", "--workspace", "--all-targets", "--all-features", "--", "-D", "warnings")

# --- lint job (ubuntu in CI; the host run is a superset for clippy-only lints)
Step "clippy --workspace --all-targets --all-features -D warnings [host]" "stable" $lint
Step "fmt --all -- --check [host]" "stable" @("fmt", "--all", "--", "--check")

# --- native job: three desktop OSes
Step "check --workspace --all-targets [host]" "stable" @("check", "--workspace", "--all-targets")
Step "check --workspace --all-targets [x86_64-unknown-linux-gnu]" "stable" @("check", "--workspace", "--all-targets") "x86_64-unknown-linux-gnu"
Step "check --workspace --all-targets [x86_64-apple-darwin]" "stable" @("check", "--workspace", "--all-targets") "x86_64-apple-darwin"
Step "test --workspace [host]" "stable" @("test", "--workspace")

# The examples are the only place the crate is driven the way an operator drives
# it, and they are hermetic by construction (loopback ports, no upstream
# servers). Same list as the workflow's "Examples (offline smoke tests)" step;
# the two probe examples are excluded because they need a live proxy.
foreach ($example in @("minimal", "typed_config", "routing_modes", "json_api", "rpc_server", "providers")) {
    Step "run --example $example [host]" "stable" @("run", "--example", $example)
}

Step "doc --workspace --no-deps --all-features [host]" "stable" @("doc", "--workspace", "--no-deps", "--all-features")

# --- MSRV job, kept in sync with the toolchain pinned in ci.yml
$msrv = "1.95.0"
$msrvCheck = @("check", "--locked", "--workspace", "--all-targets", "--all-features")
Step "check --workspace --all-targets --all-features [$msrv, x86_64-unknown-linux-gnu]" $msrv $msrvCheck "x86_64-unknown-linux-gnu"
Step "check --workspace --all-targets --all-features [$msrv, host]" $msrv $msrvCheck
Step "test --workspace --all-features [$msrv, host]" $msrv @("test", "--locked", "--workspace", "--all-features")

# --- feature matrix job (ubuntu)
Step "test --no-default-features --test module_layers [host]" "stable" @("test", "--locked", "--no-default-features", "--test", "module_layers")
Step "check --workspace --all-targets --all-features [x86_64-unknown-linux-gnu]" "stable" @("check", "--workspace", "--all-targets", "--all-features") "x86_64-unknown-linux-gnu"
Step "check --no-default-features --features std [x86_64-unknown-linux-gnu]" "stable" @("check", "--no-default-features", "--features", "std") "x86_64-unknown-linux-gnu"
# CI runs this one on ubuntu natively, so the host is the right analogue here —
# the point is the test code under a feature set, not the target.
Step "test --workspace --no-default-features --features std [host]" "stable" @("test", "--workspace", "--no-default-features", "--features", "std")
foreach ($feature in @("sstp-core", "ip-tunnel", "sstp", "quic", "tuic", "hysteria", "hysteria2")) {
    Step "check --no-default-features --features $feature --lib [host]" "stable" @("check", "--locked", "--no-default-features", "--features", $feature, "--lib")
}
Step "check --no-default-features [x86_64-unknown-linux-gnu]" "stable" @("check", "--no-default-features") "x86_64-unknown-linux-gnu"
Step "test --workspace --all-features [host]" "stable" @("test", "--workspace", "--all-features")

# --- android + ios jobs
Step "check --workspace [aarch64-linux-android]" "stable" @("check", "--workspace") "aarch64-linux-android"
Step "check --workspace [x86_64-linux-android]" "stable" @("check", "--workspace") "x86_64-linux-android"
Step "check --workspace [aarch64-apple-ios]" "stable" @("check", "--workspace") "aarch64-apple-ios"

if ($script:matchedSteps -eq 0) {
    Add-Content -Path $log -Value "No CI steps matched '$Filter'." -Encoding utf8
    $script:ciStatus = 1
}
Add-Content -Path $log -Value "=== DONE ===" -Encoding utf8
Get-Content $log
exit $script:ciStatus
