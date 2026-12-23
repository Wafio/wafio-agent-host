//! `lsm enable|disable|status`. Two settings take part: the kernel's LSM list, which only the boot command line sets
//! (a GRUB drop-in, then a reboot), and the variable in the agent's environment file, read at its start.

mod env_file;
#[cfg(test)]
mod tests;

use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsFd as _,
        unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context as _, Result, anyhow, bail};
use wafio_host_brand::{env_key, host_agent_binary, host_agent_unit, lsm_grub_drop_in};

use super::KERNEL_LSM_LIST;
use crate::cli::LsmAction;

const DENY: &str = env_key!("LSM_DENY");
const UPDATE_GRUB: &str = "update-grub";

/// The files of the host that the command reads and writes.
pub(crate) struct LsmHost<'a> {
    pub(crate) kernel_list: PathBuf,
    pub(crate) drop_in: PathBuf,
    /// Without it the host does not boot through GRUB.
    pub(crate) grub: PathBuf,
    pub(crate) env_file: PathBuf,
    pub(crate) search_path: Vec<PathBuf>,
    pub(crate) run: &'a dyn Fn(&Path) -> Result<()>,
}

impl LsmHost<'static> {
    pub(crate) fn system(env_file: PathBuf, search_path: Vec<PathBuf>) -> Self {
        Self {
            kernel_list: KERNEL_LSM_LIST.into(),
            drop_in: lsm_grub_drop_in!().into(),
            grub: "/etc/default/grub".into(),
            env_file,
            search_path,
            run: &run_to_stderr,
        }
    }
}

impl LsmHost<'_> {
    pub(crate) fn act(&self, action: LsmAction, out: &mut dyn Write) -> Result<()> {
        match action {
            LsmAction::Status => {
                self.status(out);
                Ok(())
            }
            _ if !rustix::process::geteuid().is_root() => bail!("run as root"),
            LsmAction::Enable => self.enable(out),
            LsmAction::Disable => self.disable(out),
        }
    }

    fn kernel_lsms(&self) -> Result<Vec<String>> {
        let text = fs::read_to_string(&self.kernel_list).with_context(|| {
            format!(
                "read the kernel's LSM list: open {}",
                self.kernel_list.display()
            )
        })?;
        Ok(text
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect())
    }

    fn update_grub(&self) -> Option<PathBuf> {
        self.search_path
            .iter()
            .map(|directory| directory.join(UPDATE_GRUB))
            .find(|path| {
                fs::metadata(path)
                    .is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
            })
    }

    fn enable(&self, out: &mut dyn Write) -> Result<()> {
        let mut list = self.kernel_lsms()?;
        let running = list.iter().any(|name| name == "bpf");
        if !running {
            list.push("bpf".into());
            self.add_to_command_line(&list.join(","), out)?;
        }
        self.set_deny("1")?;
        let env_file = self.env_file.display();
        let _ = writeln!(out, "Denial is on in {env_file} ({DENY}=1).");
        let _ = if running {
            writeln!(
                out,
                "The kernel already runs BPF-LSM. Restart the agent to start denying: systemctl restart {}",
                host_agent_unit!()
            )
        } else {
            writeln!(
                out,
                "Reboot to start the kernel with BPF-LSM. Until then Kill policies only kill."
            )
        };
        Ok(())
    }

    fn add_to_command_line(&self, list: &str, out: &mut dyn Write) -> Result<()> {
        // GRUB sources the drop-in as shell, so only the names the kernel can print may reach it.
        let plain = list.split(',').all(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        });
        if !plain {
            bail!(
                "the kernel's LSM list {list:?} has unexpected characters; add lsm=...,bpf to the kernel command \
                 line by hand"
            );
        }
        if fs::metadata(&self.grub).is_err() {
            bail!(
                "{} not found: this host does not boot through a Debian or Ubuntu GRUB configuration; add \
                 lsm={list} to the kernel command line by hand and reboot",
                self.grub.display()
            );
        }
        let Some(program) = self.update_grub() else {
            bail!(
                "update-grub not found; add lsm={list} to the kernel command line by hand and reboot"
            );
        };
        let binary = host_agent_binary!();
        let body = format!(
            "# Written by {binary} lsm enable: the kernel's LSM list plus bpf, so Kill\n\
             # policies can deny through BPF-LSM. Remove with {binary} lsm disable.\n\
             GRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX lsm={list}\"\n"
        );
        let drop_in = self.drop_in.display();
        self.write_drop_in(&body)
            .with_context(|| format!("write {drop_in}"))?;
        (self.run)(&program).map_err(|error| {
            anyhow!(
                "update-grub failed ({error:#}); {drop_in} is written, run update-grub again before rebooting"
            )
        })?;
        let _ = writeln!(
            out,
            "Added lsm={list} to the kernel command line ({drop_in}) and ran update-grub."
        );
        Ok(())
    }

    fn write_drop_in(&self, body: &str) -> io::Result<()> {
        if let Some(directory) = self.drop_in.parent() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(directory)?;
        }
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&self.drop_in)?
            .write_all(body.as_bytes())
    }

    fn set_deny(&self, value: &str) -> Result<()> {
        env_file::set(&self.env_file, DENY, value)
            .with_context(|| format!("write {}", self.env_file.display()))
    }

    /// The kernel keeps BPF-LSM until the next reboot, which does nothing while denial is off.
    fn disable(&self, out: &mut dyn Write) -> Result<()> {
        self.set_deny("0")?;
        let env_file = self.env_file.display();
        let _ = writeln!(
            out,
            "Denial is off in {env_file} ({DENY}=0). Restart the agent to apply it: systemctl restart {}",
            host_agent_unit!()
        );
        let drop_in = self.drop_in.display();
        match fs::remove_file(&self.drop_in) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            removed => removed.with_context(|| format!("remove {drop_in}"))?,
        }
        let done = match self.update_grub() {
            Some(program) => {
                (self.run)(&program).map_err(|error| {
                    anyhow!("removed {drop_in}, but update-grub failed: {error:#}")
                })?;
                "and ran update-grub; the kernel drops BPF-LSM at the next reboot."
            }
            None => {
                "but update-grub was not found; update the boot loader by hand, then the kernel drops BPF-LSM at \
                 the next reboot."
            }
        };
        let _ = writeln!(out, "Removed {drop_in} {done}");
        Ok(())
    }

    fn status(&self, out: &mut dyn Write) {
        let _ = match self.kernel_lsms() {
            Err(error) => writeln!(out, "Kernel LSMs: unknown ({error:#})"),
            Ok(list) => {
                let state = if list.iter().any(|name| name == "bpf") {
                    "running BPF-LSM"
                } else {
                    "not running BPF-LSM"
                };
                writeln!(out, "Kernel LSMs: {} ({state})", list.join(","))
            }
        };
        let _ = if fs::metadata(&self.drop_in).is_ok() {
            writeln!(out, "GRUB drop-in: {}", self.drop_in.display())
        } else {
            writeln!(out, "GRUB drop-in: none")
        };
        let env_file = self.env_file.display();
        let _ = match env_file::get(&self.env_file, DENY) {
            Err(error) => writeln!(out, "{DENY}: unknown (open {env_file}: {error})"),
            Ok(value) if value.is_empty() => {
                writeln!(out, "{DENY}: not set in {env_file} (denial off)")
            }
            Ok(value) => writeln!(out, "{DENY}={value} in {env_file}"),
        };
    }
}

/// Both streams of the program go to stderr: stdout carries the command's own lines.
fn run_to_stderr(program: &Path) -> Result<()> {
    let stderr = io::stderr().as_fd().try_clone_to_owned()?;
    let status = Command::new(program).stdout(Stdio::from(stderr)).status()?;
    match status.code() {
        Some(0) => Ok(()),
        Some(code) => bail!("exit status {code}"),
        None => bail!("{status}"),
    }
}
