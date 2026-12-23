//! The text of the files the host facts come from.

/// The value of the first line that starts with `key`, after its first colon.
fn after_colon<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let line = text
        .lines()
        .find(|line| line.starts_with(key) && line.contains(':'))?;
    line.split_once(':').map(|(_, value)| value.trim())
}

/// Digits up to the first other character.
fn leading_number(text: &str) -> u64 {
    text.bytes()
        .take_while(u8::is_ascii_digit)
        .fold(0, |number, digit| {
            number
                .saturating_mul(10)
                .saturating_add(u64::from(digit - b'0'))
        })
}

/// The decimal number the text starts with, 0 without one.
fn leading_decimal(text: &str) -> f64 {
    let sign = usize::from(text.starts_with('-'));
    let mut dot = false;
    let digits = text[sign..]
        .bytes()
        .take_while(|byte| {
            byte.is_ascii_digit() || (*byte == b'.' && !std::mem::replace(&mut dot, true))
        })
        .count();
    text[..sign + digits].parse().unwrap_or(0.0)
}

pub(super) fn cpu_model(cpuinfo: &str) -> &str {
    after_colon(cpuinfo, "model name").unwrap_or_default()
}

pub(super) fn cpu_mhz(cpuinfo: &str) -> f64 {
    after_colon(cpuinfo, "cpu MHz").map_or(0.0, leading_decimal)
}

/// A value of /proc/meminfo, which counts in KiB.
fn meminfo(text: &str, key: &str) -> u64 {
    text.lines()
        .find(|line| line.starts_with(key))
        .and_then(|line| line.split_whitespace().nth(1))
        .map_or(0, |value| leading_number(value).saturating_mul(1024))
}

pub(super) fn mem_total(text: &str) -> u64 {
    meminfo(text, "MemTotal:")
}

pub(super) fn mem_available(text: &str) -> u64 {
    meminfo(text, "MemAvailable:")
}

pub(super) fn mem_used(text: &str) -> u64 {
    mem_total(text).saturating_sub(mem_available(text))
}

/// The three load averages, all 0 when the line is short.
pub(super) fn load_average(text: &str) -> [f64; 3] {
    let mut fields = text.split_whitespace().map(leading_decimal);
    match (fields.next(), fields.next(), fields.next()) {
        (Some(one), Some(five), Some(fifteen)) => [one, five, fifteen],
        _ => [0.0; 3],
    }
}

/// Unix seconds from /proc/stat.
pub(super) fn boot_time(stat: &str) -> Option<i64> {
    let value = stat
        .lines()
        .filter(|line| line.starts_with("btime"))
        .find_map(|line| line.split_whitespace().nth(1))?;
    Some(i64::try_from(leading_number(value)).unwrap_or(i64::MAX))
}

fn os_release_values<'a>(text: &'a str, key: &'a str) -> impl Iterator<Item = &'a str> {
    text.lines()
        .filter_map(move |line| line.strip_prefix(key)?.strip_prefix('='))
        .map(|value| value.trim_matches('"'))
}

pub(super) fn os_pretty_name(os_release: &str) -> &str {
    os_release_values(os_release, "PRETTY_NAME")
        .next()
        .unwrap_or_default()
}

/// `ID` and `ID_LIKE`; the last line wins, as in the shell that reads the file.
pub(super) fn distro(os_release: &str) -> (&str, &str) {
    let last = |key| {
        os_release_values(os_release, key)
            .last()
            .unwrap_or_default()
    };
    (last("ID"), last("ID_LIKE"))
}

/// The container runtime the control group of process 1 names.
pub(super) fn cgroup_container(cgroup: &str) -> Option<&'static str> {
    [
        ("docker", "docker"),
        ("kubepods", "kubernetes"),
        ("lxc", "lxc"),
    ]
    .into_iter()
    .find_map(|(mark, name)| cgroup.contains(mark).then_some(name))
}

/// The systemd service of a process, from its control groups.
pub(super) fn cgroup_unit(cgroup: &str) -> Option<&str> {
    cgroup
        .lines()
        .filter_map(|line| line.trim().rsplit_once('/'))
        .map(|(_, last)| last)
        .find(|last| last.ends_with(".service"))
}

/// The user name of `uid` in /etc/passwd.
pub(super) fn user_name(passwd: &str, uid: u32) -> Option<&str> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        (fields.nth(1)?.parse() == Ok(uid)).then_some(name)
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use wafio_host_golden::{assert_matches, load};

    use super::*;

    #[test]
    fn host_files() {
        for case in load::<Vec<Value>>("hostinfo") {
            let text = case["text"].as_str().expect("text");
            let parser = case["parser"].as_str().expect("parser");
            let actual: Value = match parser {
                "boot_time" => {
                    let time = boot_time(text);
                    json!({"found": time.is_some(), "time": time.unwrap_or(0)})
                }
                "cgroup_container" => json!(cgroup_container(text).unwrap_or_default()),
                "cgroup_unit" => json!(cgroup_unit(text).unwrap_or_default()),
                "cpu_mhz" => json!(cpu_mhz(text)),
                "cpu_model" => json!(cpu_model(text)),
                "distro" => {
                    let (id, id_like) = distro(text);
                    json!({"id": id, "id_like": id_like})
                }
                "load_average" => json!(load_average(text)),
                "mem_available" => json!(mem_available(text)),
                "mem_total" => json!(mem_total(text)),
                "mem_used" => json!(mem_used(text)),
                "os_pretty_name" => json!(os_pretty_name(text)),
                other => panic!("unknown parser {other}"),
            };
            let name = case["name"].as_str().expect("name");
            assert_matches(name, &case["expected"], &actual);
        }
    }

    #[test]
    fn users_by_id() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\nbroken\nwafio:x:998:997::/:/sbin/nologin\n";
        assert_eq!(user_name(passwd, 0), Some("root"));
        assert_eq!(user_name(passwd, 998), Some("wafio"));
        assert_eq!(user_name(passwd, 997), None);
    }
}
