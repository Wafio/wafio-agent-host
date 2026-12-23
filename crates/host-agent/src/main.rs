//! The host agent: the host firewall and runtime security of one Linux server.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod adapters;
mod cli;
mod fetch_data;
mod log;
mod lsm_boot;
mod metrics;
mod run;
mod settings;

use std::{
    io::{self, Write as _},
    process::ExitCode,
};

use cli::{Command, Node, Values};
use lsm_boot::command::LsmHost;
use settings::{Machine, Settings, process_env};

fn main() -> ExitCode {
    std::hint::black_box(wafio_host_brand::MARKER);
    log::init(settings::zone_file());
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let line = cli::parse(args);
    for notice in line.notices {
        complain(&format!("{notice}\n"));
    }
    let outcome = line
        .command
        .map_err(|refusal| refusal.report())
        .and_then(execute);
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(report) => {
            complain(&report);
            ExitCode::FAILURE
        }
    }
}

/// Stderr may be closed, which must not end the process with a panic.
fn complain(text: &str) {
    let _ = io::stderr().write_all(text.as_bytes());
}

/// The error is the whole text for stderr.
fn execute(command: Command) -> Result<(), String> {
    let node = match &command {
        Command::FetchData(_) => Node::FetchData,
        Command::Lsm(action, _) => Node::Action(*action),
        _ => Node::Root,
    };
    let done = match command {
        Command::Help(node) => {
            let _ = io::stdout().write_all(node.help().as_bytes());
            Ok(())
        }
        Command::UnknownHelpTopic(words) => {
            complain(&Command::unknown_topic_report(&words));
            Ok(())
        }
        Command::Run(flags) => agent(&flags),
        Command::FetchData(flags) => fetch_data(&flags),
        Command::Lsm(action, flags) => {
            let host = LsmHost::system(
                settings::lsm_env_file(&flags),
                settings::search_path(&process_env),
            );
            host.act(action, &mut io::stdout())
        }
    };
    done.map_err(|error| node.error_report(&format!("{error:#}")))
}

fn agent(flags: &Values) -> anyhow::Result<()> {
    let settings = Settings::resolve(flags, &process_env, &Machine::read())?;
    for warning in &settings.warnings {
        tracing::warn!("{warning}");
    }
    run::run(settings)
}

fn fetch_data(flags: &Values) -> anyhow::Result<()> {
    let zone = log::Zone::load(settings::zone_file().as_deref());
    let today = fetch_data::month(&zone.local(log::unix_now()));
    let settings = settings::fetch(flags, &process_env, today)?;
    fetch_data::run(&settings, &mut io::stdout(), &mut io::stderr())
}
