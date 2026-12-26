#![allow(dead_code)]

mod config;
mod harness;
mod known_target_overrides;
mod userns;
mod metrics;
mod oracles;
mod scheduler;
mod syscalls;
mod tracer;

use clap::{Parser, ValueEnum};
use std::path::PathBuf;
use std::process;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum EngineMode {
    Fuzz,
    SingleShot,
    TraceOut,
    BatchReplay,
}

#[derive(Debug, Parser)]
#[command(name = "firmfuzz-engine", about = "QEMU-user firmware fuzzing engine")]
struct Cli {
    #[arg(long, value_enum)]
    mode: EngineMode,

    #[arg(long)]
    manifest: PathBuf,

    #[arg(long)]
    target_id: String,

    #[arg(long)]
    input: Option<PathBuf>,

    #[arg(long, default_value_t = 5000)]
    timeout_ms: u64,
    #[arg(long)]
    bootstrap_timeout_ms: Option<u64>,

    #[arg(long)]
    out_dir: Option<PathBuf>,
    #[arg(long)]
    corpus_dir: Option<PathBuf>,
    #[arg(long)]
    metrics: Option<PathBuf>,
    #[arg(long)]
    budget: Option<u64>,
    #[arg(long)]
    stall_timeout_secs: Option<u64>,
    #[arg(long)]
    trace_file: Option<PathBuf>,
    #[arg(long)]
    maps_file: Option<PathBuf>,
    #[arg(long)]
    uvf_overlay: Option<PathBuf>,
}

fn run(cli: &Cli) -> Result<i32, String> {
    match cli.mode {
        EngineMode::SingleShot => {
            let input_path = cli
                .input
                .as_ref()
                .ok_or_else(|| "--input <file> is required in --mode single-shot".to_string())?;
            harness::run_single_shot(
                &cli.manifest,
                &cli.target_id,
                input_path,
                cli.timeout_ms,
                cli.uvf_overlay.as_deref(),
            )
        }
        EngineMode::Fuzz => harness::fuzz::run_fuzz(
            &cli.manifest,
            &cli.target_id,
            cli.out_dir.as_deref(),
            cli.corpus_dir.as_deref(),
            cli.metrics.as_deref(),
            cli.budget,
            cli.stall_timeout_secs,
            cli.timeout_ms,
            cli.bootstrap_timeout_ms,
            cli.uvf_overlay.as_deref(),
        ),
        EngineMode::TraceOut => {
            let input_path = cli
                .input
                .as_ref()
                .ok_or_else(|| "--input <file> is required in --mode trace-out".to_string())?;
            let trace_file = cli
                .trace_file
                .as_ref()
                .ok_or_else(|| "--trace-file <path> is required in --mode trace-out".to_string())?;
            harness::trace::run_trace_out(
                &cli.manifest,
                &cli.target_id,
                input_path,
                trace_file,
                cli.maps_file.as_deref(),
                cli.timeout_ms,
                cli.uvf_overlay.as_deref(),
            )
        }
        EngineMode::BatchReplay => harness::run_batch_replay(
            &cli.manifest,
            &cli.target_id,
            cli.input.as_deref(),
            cli.timeout_ms,
            cli.bootstrap_timeout_ms,
            cli.uvf_overlay.as_deref(),
        ),
    }
}

fn main() {
    if std::env::args().skip(1).any(|a| a == "--print-arch") {
        println!(
            "{}",
            syscalls::syscall_nr::arch_token(syscalls::syscall_nr::compiled_arch())
        );
        process::exit(0);
    }
    let cli = Cli::parse();
    userns::wrap_if_needed(&cli.target_id);
    let rc = match run(&cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("[firmfuzz-engine] error: {err}");
            2
        }
    };
    process::exit(rc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use config::Manifest;
    use oracles::{GuestMem, OracleSuite};
    use std::collections::HashMap;
    use std::path::Path;
    use syscalls::syscall_nr::Arch;
    use syscalls::{SyscallAction, SyscallVirtualizer};

    struct DummyMem;
    impl GuestMem for DummyMem {
        fn read_guest(&self, _addr: u64, _buf: &mut [u8]) -> Result<(), ()> {
            Err(())
        }
        fn write_guest(&self, _addr: u64, _buf: &[u8]) -> Result<(), ()> {
            Err(())
        }
    }

    #[test]
    fn cli_parses_single_shot_args() {
        let cli = Cli::try_parse_from([
            "engine-arm",
            "--mode",
            "single-shot",
            "--manifest",
            "tests/synthetic_manifest.json",
            "--target-id",
            "synthetic_arm",
            "--input",
            "/tmp/hello.bin",
            "--timeout-ms",
            "3000",
        ])
        .expect("single-shot CLI flags should parse");

        assert_eq!(cli.mode, EngineMode::SingleShot);
        assert_eq!(cli.target_id, "synthetic_arm");
        assert_eq!(cli.timeout_ms, 3000);
        assert_eq!(cli.input.as_deref(), Some(Path::new("/tmp/hello.bin")));
    }

    #[test]
    fn cli_parses_fuzz_and_trace_out_args() {
        let fuzz_cli = Cli::try_parse_from([
            "engine-arm",
            "--mode",
            "fuzz",
            "--manifest",
            "tests/synthetic_manifest.json",
            "--target-id",
            "synthetic_arm",
            "--out-dir",
            "/tmp/out",
            "--budget",
            "60",
            "--bootstrap-timeout-ms",
            "40000",
        ])
        .expect("fuzz CLI flags should parse");
        assert_eq!(fuzz_cli.mode, EngineMode::Fuzz);
        assert_eq!(fuzz_cli.budget, Some(60));
        assert_eq!(fuzz_cli.bootstrap_timeout_ms, Some(40000));

        let trace_cli = Cli::try_parse_from([
            "engine-arm",
            "--mode",
            "trace-out",
            "--manifest",
            "tests/synthetic_manifest.json",
            "--target-id",
            "synthetic_arm",
            "--input",
            "/tmp/crash.bin",
            "--trace-file",
            "/tmp/trace.bin",
            "--maps-file",
            "/tmp/maps.json",
        ])
        .expect("trace-out CLI flags should parse");
        assert_eq!(trace_cli.mode, EngineMode::TraceOut);
        assert_eq!(
            trace_cli.trace_file.as_deref(),
            Some(Path::new("/tmp/trace.bin"))
        );
    }

    #[test]
    fn builds_qemu_args_with_pinned_cpu_and_rejects_host() {
        let manifest_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/synthetic_manifest.json");
        let manifest = Manifest::load(&manifest_path).unwrap();
        let mut target = manifest.target_by_id("synthetic_arm").unwrap().clone();
        target.qemu_cpu = Some("host".to_string());

        let err = harness::build_qemu_args(&target, None, Arch::ArmEabi, None, None).unwrap_err();
        assert!(err.contains("host"));
    }

    #[test]
    fn syscalls_intercept_guest_exit_and_exit_group() {
        let mut virt = SyscallVirtualizer::new(HashMap::new(), None);
        let mut oracles = OracleSuite::new(false, false);
        let mem = DummyMem;

        assert_eq!(
            virt.handle_syscall(
                &mem,
                &mut oracles,
                0x1000,
                syscalls::nr::EXIT,
                0,
                0,
                0,
                0,
                0,
                0
            ),
            SyscallAction::GuestExit(0)
        );
        assert_eq!(
            virt.handle_syscall(
                &mem,
                &mut oracles,
                0x1000,
                syscalls::nr::EXIT_GROUP,
                5,
                0,
                0,
                0,
                0,
                0
            ),
            SyscallAction::GuestExit(5)
        );
    }
}
