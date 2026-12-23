//! `fetch-data`: downloads the country database and prints what it did.

#[cfg(test)]
mod tests;

use std::{
    fs,
    io::Write,
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Result, bail};
use wafio_host_geo::fetch::{self, Component, Month, Request};

use crate::{log::LocalTime, settings::FetchSettings};

/// The name of the file below the directory, which the install scripts and the unit also use.
const FILE: &str = "country.mmdb";

pub(crate) fn month(now: &LocalTime) -> Month {
    Month {
        year: now.year.try_into().unwrap_or(0),
        month: now.month,
    }
}

/// Progress goes to `out`; the failure also goes to `errors` and is returned.
pub(crate) fn run(
    settings: &FetchSettings,
    out: &mut dyn Write,
    errors: &mut dyn Write,
) -> Result<()> {
    // A closed pipe must not stop the download.
    let mut say = |line: String| {
        let _ = writeln!(out, "{line}");
    };
    let request = &settings.request;
    let rule = "─".repeat(52);
    header(settings, &rule, &mut say);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let started = Instant::now();
    if !is_kept(request) {
        say(format!("  ↓ {FILE} ..."));
    }
    let result = runtime.block_on(fetch::run(request));
    match &result {
        Ok(report) => report.components.iter().for_each(|done| say(outcome(done))),
        Err(error) => say(format!("  ✗ {FILE}: {error}")),
    }
    say(format!("\n{rule}"));
    let elapsed = duration(started.elapsed());
    if let Err(error) = result {
        say(format!("⚠️   Completed with 1 error(s) ({elapsed})"));
        let _ = writeln!(errors, "  ERROR [geoip/{FILE}]: {error}");
        bail!("1 component(s) failed");
    }
    say(format!("✅  All security data ready ({elapsed})\n"));
    say("Host agent startup flag for this machine:".into());
    say(format!("  --geoip-db  {}/geoip/{FILE}", settings.dir));
    Ok(())
}

fn header(settings: &FetchSettings, rule: &str, say: &mut impl FnMut(String)) {
    say("WAFio Host Agent — Security Data Fetcher".into());
    say(rule.to_owned());
    let provider = match settings.request.maxmind_key {
        Some(_) => "MaxMind GeoLite2",
        None => "DB-IP (free, no key)",
    };
    say(format!("  GeoIP provider : {provider}"));
    say(format!("  Output dir     : {}", settings.dir));
    if settings.request.only.is_none() {
        say("  Profile        : host-agent → geoip-country".into());
    }
    say(String::new());
}

/// Whether the download will be skipped, to announce one only when it happens.
fn is_kept(request: &Request) -> bool {
    let root = match request.dir.as_os_str().is_empty() {
        true => Path::new("security-data"),
        false => &request.dir,
    };
    !request.force
        && fs::metadata(root.join("geoip").join(FILE))
            .is_ok_and(|file| file.is_file() && file.len() > 0)
}

fn outcome(done: &Component) -> String {
    match done.written_bytes {
        0 => format!("  ✓ {FILE} — already exists (use --force to re-download)"),
        bytes => format!("  ✓ {FILE} → {} ({})", done.path.display(), size(bytes)),
    }
}

fn size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    match bytes {
        MB.. => format!("{:.1} MB", bytes as f64 / MB as f64),
        KB.. => format!("{:.1} KB", bytes as f64 / KB as f64),
        _ => format!("{bytes} B"),
    }
}

/// Rounded to milliseconds, as Go prints a duration.
fn duration(elapsed: Duration) -> String {
    let millis = (elapsed.as_micros() + 500) / 1000;
    let seconds = |millis: u128| {
        let text = format!("{}.{:03}", millis / 1000, millis % 1000);
        format!("{}s", text.trim_end_matches('0').trim_end_matches('.'))
    };
    match millis {
        0 => "0s".into(),
        1..1000 => format!("{millis}ms"),
        1000..60_000 => seconds(millis),
        _ => {
            let (hours, minutes) = (millis / 3_600_000, millis / 60_000 % 60);
            let hours = match hours {
                0 => String::new(),
                hours => format!("{hours}h"),
            };
            format!("{hours}{minutes}m{}", seconds(millis % 60_000))
        }
    }
}
