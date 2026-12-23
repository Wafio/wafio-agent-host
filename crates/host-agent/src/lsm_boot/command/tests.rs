use std::{cell::Cell, os::unix::fs::symlink};

use serde::{Deserialize, Serialize};
use wafio_host_golden::{Case, load_in_dir};

use super::*;

#[derive(Deserialize)]
struct Input {
    kernel_list: String,
    grub: bool,
    /// `ok`, `missing` or `fails`.
    update_grub: String,
    env_file: Option<String>,
    env_mode: String,
    drop_in: bool,
    steps: Vec<String>,
}

#[derive(Serialize)]
struct Step {
    output: String,
    error: String,
    drop_in: Option<String>,
    env: Option<String>,
    mode: String,
    runs: usize,
}

fn write(path: &Path, body: &str, mode: u32) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
    fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
}

fn steps(dir: &Path, input: &Input) -> Vec<Step> {
    let bin = dir.join("bin");
    fs::create_dir(&bin).unwrap();
    if input.update_grub != "missing" {
        symlink("/bin/true", bin.join(UPDATE_GRUB)).unwrap();
    }
    let runs = Cell::new(0);
    let run = |_: &Path| {
        runs.set(runs.get() + 1);
        match input.update_grub.as_str() {
            "fails" => bail!("exit status 1"),
            _ => Ok(()),
        }
    };
    let host = LsmHost {
        kernel_list: dir.join("lsm"),
        drop_in: dir.join("default/grub.d/99-wafio-bpf-lsm.cfg"),
        grub: dir.join("default/grub"),
        env_file: dir.join("wafio/host-agent.env"),
        search_path: vec![bin],
        run: &run,
    };
    write(
        &host.kernel_list,
        &format!("{}\n", input.kernel_list),
        0o644,
    );
    if input.grub {
        write(&host.grub, "GRUB_DEFAULT=0\n", 0o644);
    }
    if input.drop_in {
        write(&host.drop_in, "x\n", 0o644);
    }
    if let Some(body) = &input.env_file {
        let mode = u32::from_str_radix(&input.env_mode, 8).unwrap();
        write(&host.env_file, body, mode);
    }
    let portable = |text: String| text.replace(dir.to_str().unwrap(), "$DIR");
    let file = |path: &Path| fs::read_to_string(path).ok().map(portable);
    let mut done = Vec::new();
    for name in &input.steps {
        let mut out = Vec::new();
        let result = match name.as_str() {
            "enable" => host.enable(&mut out),
            "disable" => host.disable(&mut out),
            _ => {
                host.status(&mut out);
                Ok(())
            }
        };
        done.push(Step {
            output: portable(String::from_utf8(out).unwrap()),
            error: result.map_or_else(|error| portable(format!("{error:#}")), |()| String::new()),
            drop_in: file(&host.drop_in),
            env: file(&host.env_file),
            mode: fs::metadata(&host.env_file).map_or(String::new(), |found| {
                format!("0{:o}", found.permissions().mode() & 0o777)
            }),
            runs: runs.get(),
        });
    }
    done
}

#[test]
fn the_command_does_to_the_host_what_go_did() {
    let root = tempfile::tempdir().unwrap();
    let cases: Vec<Case<Input>> = load_in_dir("lsm_command", Path::new("$DIR"));
    assert!(!cases.is_empty());
    for (index, case) in cases.iter().enumerate() {
        let dir = root.path().join(index.to_string());
        fs::create_dir(&dir).unwrap();
        case.check(&steps(&dir, &case.input));
    }
}

#[test]
fn a_failed_program_names_its_exit_status() {
    let error = run_to_stderr(Path::new("/bin/false")).unwrap_err();
    assert_eq!(error.to_string(), "exit status 1");
    run_to_stderr(Path::new("/bin/true")).unwrap();
}

#[test]
fn only_an_executable_file_is_taken_for_update_grub() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain");
    write(&plain.join(UPDATE_GRUB), "", 0o644);
    let mut host = LsmHost::system("/unused".into(), vec![plain]);
    assert_eq!(host.update_grub(), None);
    let bin = dir.path().join("bin");
    write(&bin.join(UPDATE_GRUB), "", 0o755);
    host.search_path.push(bin.clone());
    assert_eq!(host.update_grub(), Some(bin.join(UPDATE_GRUB)));
}
