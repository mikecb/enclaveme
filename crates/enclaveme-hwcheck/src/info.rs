//! What a run ran on: operating system, kernel, processor, machine, and
//! the TPM or confidential VM if there is one.

use std::fs;
use std::path::Path;

use crate::run::Run;

fn first_line(path: &str) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let line = text.lines().next()?.trim().to_owned();
    (!line.is_empty()).then_some(line)
}

/// The value of the first `key : value` line in /proc/cpuinfo.
fn cpuinfo(key: &str) -> Option<String> {
    let text = fs::read_to_string("/proc/cpuinfo").ok()?;
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim().to_owned())
}

pub fn info(run: &mut Run, tpm_port: Option<&Path>) {
    run.info("ENV", format!("hwcheck {}", env!("CARGO_PKG_VERSION")));
    run.info(
        "ENV",
        format!("os {} {}", std::env::consts::OS, std::env::consts::ARCH),
    );
    if let Some(kernel) = first_line("/proc/sys/kernel/osrelease") {
        run.info("ENV", format!("kernel {kernel}"));
    }
    if let Some(model) = cpuinfo("model name") {
        run.info("ENV", format!("processor {model}"));
    }
    let cpuid = ["cpu family", "model", "stepping", "microcode"]
        .iter()
        .filter_map(|key| cpuinfo(key).map(|v| format!("{key} {v}")))
        .collect::<Vec<_>>();
    if !cpuid.is_empty() {
        run.info("ENV", cpuid.join(", "));
    }
    let machine = [
        "/sys/class/dmi/id/sys_vendor",
        "/sys/class/dmi/id/product_name",
        "/sys/class/dmi/id/bios_version",
    ]
    .iter()
    .filter_map(|path| first_line(path))
    .collect::<Vec<_>>();
    if !machine.is_empty() {
        run.info("ENV", format!("machine {}", machine.join(" / ")));
    }
    for (path, what) in [
        ("/dev/sev-guest", "SEV-SNP guest device"),
        ("/dev/tdx_guest", "TDX guest device"),
        (
            "/sys/kernel/config/tsm/report",
            "kernel report interface (configfs-tsm)",
        ),
        ("/dev/tpmrm0", "TPM with resource manager"),
    ] {
        if Path::new(path).exists() {
            run.info("ENV", format!("{what} at {path}"));
        }
    }
    if let Some(cmdline) = first_line("/proc/cmdline")
        && let Some(mem) = cmdline
            .split_whitespace()
            .find(|w| w.starts_with("mem_encrypt"))
    {
        run.info("ENV", format!("kernel option {mem}"));
    }
    if let Some(port) = tpm_port {
        tpm(run, port);
    }
}

#[cfg(unix)]
fn tpm(run: &mut Run, port: &Path) {
    use crate::tpm_cap::{PT_FIXED, PT_PERMANENT, command, describe, exchange, parse};
    use std::fs::OpenOptions;
    use std::os::unix::fs::FileTypeExt as _;
    use std::os::unix::net::UnixStream;

    let ask = |first: u32, count: u32| -> Result<Vec<(u32, u32)>, String> {
        let is_socket = fs::metadata(port)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false);
        let response = if is_socket {
            let mut stream = UnixStream::connect(port).map_err(|e| e.to_string())?;
            exchange(&mut stream, &command(first, count))
        } else {
            let mut device = OpenOptions::new()
                .read(true)
                .write(true)
                .open(port)
                .map_err(|e| e.to_string())?;
            exchange(&mut device, &command(first, count))
        }
        .map_err(|e| e.to_string())?;
        parse(&response)
    };
    let mut properties = Vec::new();
    for (first, count) in [(PT_FIXED, 64), (PT_PERMANENT, 1)] {
        match ask(first, count) {
            Ok(found) => properties.extend(found),
            Err(e) => {
                run.info(
                    "ENV",
                    format!("could not ask the TPM at {}: {e}", port.display()),
                );
                return;
            }
        }
    }
    for (name, value) in describe(&properties) {
        run.info("ENV", format!("TPM {name}: {value}"));
    }
}

#[cfg(not(unix))]
fn tpm(run: &mut Run, _port: &Path) {
    run.info("ENV", "asking the TPM about itself is done on Linux only");
}
