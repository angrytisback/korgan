//! System-level process and memory security hardening.

#![allow(unsafe_code)]

use tracing::{info, warn};

/// Sets the process `RLIMIT_CORE` resource limit to 0, preventing core dump generation.
///
/// # Errors
///
/// Returns an [`std::io::Error`] if the `setrlimit` system call fails.
pub fn disable_core_dumps() -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: setrlimit is invoked with a valid pointer to a stack-allocated rlimit struct.
        let ret = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) };
        if ret != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        Ok(())
    }
}

/// Sets the Linux `PR_SET_DUMPABLE` flag for the current process.
///
/// Setting `dumpable` to `false` disables ptrace attachment and core dump creation.
///
/// # Errors
///
/// Returns an [`std::io::Error`] if the `prctl` system call fails.
pub fn set_dumpable(dumpable: bool) -> Result<(), std::io::Error> {
    #[cfg(target_os = "linux")]
    {
        let arg = if dumpable { 1 } else { 0 };
        // SAFETY: prctl with PR_SET_DUMPABLE and valid integer flag is a standard Linux syscall.
        let ret = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, arg, 0, 0, 0) };
        if ret != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dumpable;
        Ok(())
    }
}

/// What [`harden_process_memory`] achieved.
///
/// Hardening has to run before any secret is loaded, which is before logging exists. The
/// outcome is therefore returned and reported with [`HardeningReport::log`] later.
#[derive(Debug, Default)]
#[must_use = "call `log` once telemetry is initialised, otherwise failures stay unnoticed"]
pub struct HardeningReport {
    failures: Vec<(&'static str, std::io::Error)>,
}

impl HardeningReport {
    /// The measures that could not be applied.
    #[must_use]
    pub fn failures(&self) -> &[(&'static str, std::io::Error)] {
        &self.failures
    }

    /// Writes the outcome to the log.
    pub fn log(&self) {
        for (measure, error) in &self.failures {
            warn!(measure, %error, "process memory hardening is incomplete");
        }
        if self.failures.is_empty() {
            info!("process memory hardening applied (core dumps and ptrace attachment disabled)");
        }
    }

    fn record(&mut self, measure: &'static str, outcome: Result<(), std::io::Error>) {
        if let Err(error) = outcome {
            self.failures.push((measure, error));
        }
    }
}

/// Hardens process memory against involuntary core dumps containing sensitive cryptographic keys.
///
/// Implements:
/// 1. POSIX `setrlimit(RLIMIT_CORE, {0, 0})` on all Unix platforms to set core dump limit to 0.
/// 2. Linux `prctl(PR_SET_DUMPABLE, 0)` to disable ptrace attachment and dump generation.
/// 3. Linux `/proc/self/coredump_filter = 0` as defense-in-depth safe file I/O.
pub fn harden_process_memory() -> HardeningReport {
    let mut report = HardeningReport::default();
    report.record("RLIMIT_CORE", disable_core_dumps());
    // Before PR_SET_DUMPABLE: a non-dumpable process no longer owns its /proc/self files.
    #[cfg(target_os = "linux")]
    report.record(
        "coredump_filter",
        std::fs::write("/proc/self/coredump_filter", "0\n"),
    );
    report.record("PR_SET_DUMPABLE", set_dumpable(false));
    report
}
