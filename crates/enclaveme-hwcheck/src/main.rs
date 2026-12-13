//! `hwcheck`: runs EnclaveMe's hardware test plan (issues #38 and #39) on
//! real hardware and prints a PASS, FAIL, INFO or SKIP line for each check.
//!
//! **EXPERIMENT. This project is an experiment. It has not been audited or
//! reviewed. Do not use it to protect anything that matters.**
//!
//! See the README for the commands and the order to run them in.

#![forbid(unsafe_code)]
// The hardware commands, and some helpers only they use, are Linux only.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

mod args;
mod info;
mod run;
mod serial;
#[cfg(target_os = "linux")]
mod snp;
mod snp_report;
#[cfg(target_os = "linux")]
mod tpm;
mod tpm_cap;
mod verifier;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use args::Args;
use run::Run;
use snp_report::Product;
use verifier::{Options, What};

const USAGE: &str = "\
hwcheck: EnclaveMe's hardware test plan, on real hardware (issues #38 and #39)

Every command prints PASS, FAIL, INFO or SKIP lines, appends them to
<out>/results.txt (default out: hwcheck-out) and exits non-zero if
anything failed.

On a machine with a TPM (T1 to T8):
  hwcheck info                     what this machine is
  hwcheck tpm                      T1, T6, T8, and the first half of T2
  hwcheck tpm-restart              T2, after a reboot
  hwcheck tpm-foreign              T3, on another machine, with a copy of --state
  hwcheck tpm-concurrent           T7: two processes signing at once
    TPM options: --device PATH | --socket PATH (default: whatever detect() finds)
                 --state DIR (default hwcheck-state)

In an SEV-SNP VM (S1 to S8):
  hwcheck snp-detect               S1, as root and again as an ordinary user
  hwcheck snp --nonce HEX          S2, S8 and the first half of S5 and S7, as root
  hwcheck snp-decap --ciphertext FILE        S8: open what the verifier sent
  hwcheck snp-restart --nonce HEX --tag NAME S5, S6 and S7 after a restart
    SNP options: --state DIR (default hwcheck-state)

On the verifier, outside the VM (S2 to S4, S6, S8, S10):
  hwcheck nonce                    a random nonce to hand the VM
  hwcheck verify --attestation FILE --nonce HEX
      [--measurement HEX]... [--machine HEX]... [--cert FILE]...
      [--what compute|kem] [--key FILE] [--ciphertext-out FILE]
      [--tamper] [--expect REASON] [--product Milan|Genoa|Turin] [--id S2]
  hwcheck kds-url --attestation FILE [--product NAME]

Moving files out of a VM over a serial port:
  hwcheck serial-pack FILE...      print files as text blocks
  hwcheck serial-unpack --in LOG --out DIR
";

fn main() -> ExitCode {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() || argv[0] == "help" || argv[0] == "--help" || argv[0] == "-h" {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let command = argv.remove(0);
    match dispatch(&command, Args::new(argv)) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(failures) => {
            eprintln!("hwcheck {command}: {failures} check(s) failed");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("hwcheck {command}: {e}");
            ExitCode::from(2)
        }
    }
}

/// Runs one command; the number of failed checks.
fn dispatch(command: &str, mut args: Args) -> Result<usize, String> {
    match command {
        "nonce" => {
            args.finish()?;
            let nonce = enclaveme_core::soft::random::<32>().map_err(|e| e.to_string())?;
            println!("{}", run::hex(nonce.as_slice()));
            Ok(0)
        }
        "serial-pack" => {
            let files = args.finish()?;
            for file in files {
                let path = Path::new(&file);
                let bytes = fs::read(path).map_err(|e| format!("{file}: {e}"))?;
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| format!("{file}: no file name"))?;
                print!("{}", serial::pack(name, &bytes)?);
            }
            Ok(0)
        }
        "serial-unpack" => {
            let input = args.path("in", "serial.log")?;
            let out = args.path("out", "hwcheck-out")?;
            args.finish()?;
            let log = fs::read(&input).map_err(|e| format!("{}: {e}", input.display()))?;
            let (files, problems) = serial::unpack(&String::from_utf8_lossy(&log));
            fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
            for (name, bytes) in &files {
                let path = out.join(name);
                fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
                println!("{}", path.display());
            }
            for problem in &problems {
                eprintln!("dropped a damaged block: {problem}");
            }
            Ok(problems.len())
        }
        "kds-url" => {
            let file = args.required("attestation")?;
            let product = product(&mut args)?;
            args.finish()?;
            let bytes = fs::read(&file).map_err(|e| format!("{file}: {e}"))?;
            println!(
                "{}",
                verifier::kds_url(&verifier::raw_report(&bytes)?, product)?
            );
            Ok(0)
        }
        "verify" => {
            let mut run = Run::new(&args.path("out", "hwcheck-out")?).map_err(|e| e.to_string())?;
            let attestation = verifier::load(Path::new(&args.required("attestation")?))?;
            let options = Options {
                id: args.value("id")?.unwrap_or_else(|| "S2".into()),
                nonce: verifier::hex_value(&args.required("nonce")?, "--nonce")?,
                measurements: hexes(&mut args, "measurement")?,
                machines: hexes(&mut args, "machine")?,
                certs: args
                    .values("cert")?
                    .iter()
                    .map(|f| fs::read(f).map_err(|e| format!("{f}: {e}")))
                    .collect::<Result<_, _>>()?,
                what: match args.value("what")?.as_deref() {
                    None | Some("compute") => What::Compute,
                    Some("kem") => What::Kem,
                    Some(other) => return Err(format!("--what {other}: compute or kem")),
                },
                kem_key: args
                    .value("key")?
                    .map(|f| fs::read(&f).map_err(|e| format!("{f}: {e}")))
                    .transpose()?,
                ciphertext_out: args.value("ciphertext-out")?.map(PathBuf::from),
                tamper: args.switch("tamper"),
                expect: args.value("expect")?,
                product: product(&mut args)?,
            };
            args.finish()?;
            verifier::run_verify(&mut run, attestation, &options);
            Ok(run.failures())
        }
        _ => platform(command, args),
    }
}

fn hexes(args: &mut Args, name: &str) -> Result<Vec<Vec<u8>>, String> {
    args.values(name)?
        .iter()
        .map(|v| verifier::hex_value(v, &format!("--{name}")))
        .collect()
}

fn product(args: &mut Args) -> Result<Option<Product>, String> {
    args.value("product")?
        .map(|name| {
            Product::from_name(&name)
                .ok_or_else(|| format!("--product {name}: Milan, Genoa or Turin"))
        })
        .transpose()
}

/// The commands that need the hardware, which this version finds on
/// Linux only.
#[cfg(target_os = "linux")]
fn platform(command: &str, mut args: Args) -> Result<usize, String> {
    let out = args.path("out", "hwcheck-out")?;
    let state = args.path("state", "hwcheck-state")?;
    let new_run = || Run::new(&out).map_err(|e| format!("{}: {e}", out.display()));
    match command {
        "info" => {
            let at = tpm::At::from_args(&mut args)?;
            args.finish()?;
            let mut run = new_run()?;
            let port = at.port();
            info::info(&mut run, port.exists().then_some(port.as_path()));
            Ok(run.failures())
        }
        "tpm" | "tpm-restart" | "tpm-foreign" => {
            let at = tpm::At::from_args(&mut args)?;
            args.finish()?;
            let mut run = new_run()?;
            match command {
                "tpm" => tpm::tpm(&mut run, &at, &state)?,
                "tpm-restart" => tpm::restart(&mut run, &at, &state)?,
                _ => tpm::foreign(&mut run, &at, &state)?,
            }
            Ok(run.failures())
        }
        "tpm-concurrent" => {
            let at = tpm::At::from_args(&mut args)?;
            let processes = number(&mut args, "processes", 2)?;
            let count = number(&mut args, "count", 100)?;
            args.finish()?;
            let mut run = new_run()?;
            tpm::concurrent(
                &mut run,
                &at,
                &state.join("keys-concurrent"),
                processes,
                count,
            )?;
            Ok(run.failures())
        }
        "tpm-sign-loop" => {
            let at = tpm::At::from_args(&mut args)?;
            let store = args.path("store", "hwcheck-state/keys-concurrent")?;
            let count = number(&mut args, "count", 100)?;
            args.finish()?;
            println!("{}", tpm::sign_loop(&at, &store, count)?);
            Ok(0)
        }
        "snp-detect" => {
            args.finish()?;
            let mut run = new_run()?;
            snp::detect_case(&mut run, &state.join("keys"));
            Ok(run.failures())
        }
        "snp" => {
            let nonce = verifier::hex_value(&args.required("nonce")?, "--nonce")?;
            args.finish()?;
            let mut run = new_run()?;
            snp::snp(&mut run, &state, &nonce)?;
            Ok(run.failures())
        }
        "snp-decap" => {
            let file = args.required("ciphertext")?;
            args.finish()?;
            let ciphertext = fs::read(&file).map_err(|e| format!("{file}: {e}"))?;
            let mut run = new_run()?;
            snp::decapsulate(&mut run, &state, &ciphertext)?;
            Ok(run.failures())
        }
        "snp-restart" => {
            let nonce = verifier::hex_value(&args.required("nonce")?, "--nonce")?;
            let tag = args.value("tag")?.unwrap_or_else(|| "restart".into());
            args.finish()?;
            let mut run = new_run()?;
            snp::restart(&mut run, &state, &nonce, &tag)?;
            Ok(run.failures())
        }
        other => Err(format!("unknown command {other}; see `hwcheck help`")),
    }
}

#[cfg(target_os = "linux")]
fn number(args: &mut Args, name: &str, default: usize) -> Result<usize, String> {
    match args.value(name)? {
        None => Ok(default),
        Some(v) => v.parse().map_err(|_| format!("--{name} {v}: not a number")),
    }
}

#[cfg(not(target_os = "linux"))]
fn platform(command: &str, args: Args) -> Result<usize, String> {
    let _ = args;
    match command {
        "info" => {
            let mut run = Run::new(Path::new("hwcheck-out")).map_err(|e| e.to_string())?;
            info::info(&mut run, None);
            Ok(run.failures())
        }
        "tpm" | "tpm-restart" | "tpm-foreign" | "tpm-concurrent" | "tpm-sign-loop" | "snp"
        | "snp-detect" | "snp-decap" | "snp-restart" => Err(format!(
            "{command} needs Linux: EnclaveMe finds TPMs and confidential VMs on Linux only for now"
        )),
        other => Err(format!("unknown command {other}; see `hwcheck help`")),
    }
}
