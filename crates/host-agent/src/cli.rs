//! The command line. Flags are spelled and parsed as the units in the field pass them.

mod csv;

use std::{collections::BTreeMap, fmt::Write as _};

/// What a flag takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// `--x` or `--x=false`; never the next argument.
    Switch,
    Text,
    /// Comma-separated, and the flag may be repeated.
    List,
}

type Flag = (&'static str, Kind);

const RUN_FLAGS: &[Flag] = &[
    ("agent-api-key", Kind::Text),
    ("agent-name", Kind::Text),
    ("ebpf", Kind::Switch),
    ("ebpf-map-scale", Kind::Text),
    ("geoip-db", Kind::Text),
    ("grpc-ca-cert", Kind::Text),
    ("grpc-client-cert", Kind::Text),
    ("grpc-client-key", Kind::Text),
    ("grpc-server", Kind::Text),
    ("grpc-server-name", Kind::Text),
    ("host-key", Kind::Text),
    ("interface", Kind::Text),
    ("listen", Kind::Text),
    ("local-api-jail-token-group", Kind::Text),
    ("local-api-token-file", Kind::Text),
    ("local-api-token-group", Kind::Text),
    ("lsm", Kind::Switch),
    ("lsm-block-connect", Kind::Switch),
    ("lsm-deny", Kind::Switch),
    ("pin-path", Kind::Text),
    ("protected-exe-paths", Kind::List),
    ("protected-processes", Kind::List),
    ("protected-replace-defaults", Kind::Switch),
    ("server-require-https", Kind::Switch),
    ("server-url", Kind::Text),
    ("tc-obj", Kind::Text),
    ("trace", Kind::Switch),
    ("trace-obj", Kind::Text),
    ("xdp-mode", Kind::Text),
    ("xdp-obj", Kind::Text),
];

const FETCH_FLAGS: &[Flag] = &[
    ("dir", Kind::Text),
    ("force", Kind::Switch),
    ("maxmind-key", Kind::Text),
    ("only", Kind::Text),
    ("profile", Kind::Text),
];

const LSM_FLAGS: &[Flag] = &[("env-file", Kind::Text)];

/// Accepted so that an old unit file still starts.
const RETIRED: [&str; 2] = ["lsm", "lsm-block-connect"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Node {
    Root,
    FetchData,
    Help,
    Lsm,
    Action(LsmAction),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LsmAction {
    Enable,
    Disable,
    Status,
}

impl Node {
    fn path(self) -> &'static str {
        match self {
            Self::Root => "wafio-host-agent",
            Self::FetchData => "wafio-host-agent fetch-data",
            Self::Help => "wafio-host-agent help",
            Self::Lsm => "wafio-host-agent lsm",
            Self::Action(LsmAction::Enable) => "wafio-host-agent lsm enable",
            Self::Action(LsmAction::Disable) => "wafio-host-agent lsm disable",
            Self::Action(LsmAction::Status) => "wafio-host-agent lsm status",
        }
    }

    /// What `--help` prints.
    pub(crate) fn help(self) -> &'static str {
        match self {
            Self::Root | Self::Help => include_str!("help/root.txt"),
            Self::FetchData => include_str!("help/fetch_data.txt"),
            Self::Lsm => include_str!("help/lsm.txt"),
            Self::Action(LsmAction::Enable) => include_str!("help/lsm_enable.txt"),
            Self::Action(LsmAction::Disable) => include_str!("help/lsm_disable.txt"),
            Self::Action(LsmAction::Status) => include_str!("help/lsm_status.txt"),
        }
    }

    /// The part of the help that follows an error.
    pub(crate) fn usage(self) -> &'static str {
        let help = self.help();
        help.find("Usage:\n").map_or(help, |start| &help[start..])
    }

    fn flags(self) -> &'static [Flag] {
        match self {
            Self::Root => RUN_FLAGS,
            Self::FetchData => FETCH_FLAGS,
            Self::Help => &[],
            Self::Lsm | Self::Action(_) => LSM_FLAGS,
        }
    }

    fn child(self, name: &str) -> Option<Self> {
        match (self, name) {
            (Self::Root, "fetch-data") => Some(Self::FetchData),
            (Self::Root, "help") => Some(Self::Help),
            (Self::Root, "lsm") => Some(Self::Lsm),
            (Self::Lsm, "enable") => Some(Self::Action(LsmAction::Enable)),
            (Self::Lsm, "disable") => Some(Self::Action(LsmAction::Disable)),
            (Self::Lsm, "status") => Some(Self::Action(LsmAction::Status)),
            _ => None,
        }
    }

    /// The text after an error of this command, as scripts have seen it.
    pub(crate) fn error_report(self, message: &str) -> String {
        format!("Error: {message}\n{}\n", self.usage())
    }
}

/// The flags that were given.
#[derive(Debug, Default)]
pub(crate) struct Values(BTreeMap<&'static str, Vec<String>>);

impl Values {
    pub(crate) fn text(&self, name: &str) -> Option<&str> {
        self.0.get(name)?.last().map(String::as_str)
    }

    pub(crate) fn switch(&self, name: &str) -> Option<bool> {
        self.text(name).map(|value| value == "true")
    }

    /// `Some` and empty for a flag given as `--x=`.
    pub(crate) fn list(&self, name: &str) -> Option<Vec<String>> {
        self.0.get(name).cloned()
    }

    fn set(&mut self, (name, kind): Flag, value: &str) -> Result<(), String> {
        let refused =
            |reason: String| format!("invalid argument {value:?} for \"--{name}\" flag: {reason}");
        match kind {
            Kind::Switch => {
                let on =
                    parse_bool(value).ok_or_else(|| refused("must be true or false".into()))?;
                self.0.insert(name, vec![on.to_string()]);
            }
            Kind::Text => {
                self.0.insert(name, vec![value.to_owned()]);
            }
            Kind::List => {
                let items = csv::record(value).map_err(refused)?;
                self.0.entry(name).or_default().extend(items);
            }
        }
        Ok(())
    }
}

/// The spellings Go accepts for a boolean.
pub(crate) fn parse_bool(text: &str) -> Option<bool> {
    match text {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

#[derive(Debug)]
pub(crate) enum Command {
    Run(Values),
    FetchData(Values),
    Lsm(LsmAction, Values),
    Help(Node),
    /// `help` with words that name no command.
    UnknownHelpTopic(Vec<String>),
}

impl Command {
    pub(crate) fn unknown_topic_report(words: &[String]) -> String {
        let mut quoted = String::new();
        for word in words {
            let space = if quoted.is_empty() { "" } else { " " };
            let _ = write!(quoted, "{space}`{word}`");
        }
        format!("Unknown help topic [{quoted}]\n{}", Node::Root.usage())
    }
}

/// Why the command line is refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    UnknownCommand(String),
    Usage(Node, String),
}

impl Refusal {
    pub(crate) fn report(&self) -> String {
        match self {
            Self::UnknownCommand(word) => {
                let path = Node::Root.path();
                format!(
                    "Error: unknown command {word:?} for {path:?}\nRun '{path} --help' for usage.\n"
                )
            }
            Self::Usage(node, message) => node.error_report(message),
        }
    }
}

/// A command line taken apart. The notices are printed even when it is refused.
#[derive(Debug)]
pub(crate) struct Line {
    pub(crate) notices: Vec<String>,
    pub(crate) command: Result<Command, Refusal>,
}

pub(crate) fn parse(mut args: Vec<String>) -> Line {
    let mut notices = Vec::new();
    let command = find(&mut args).and_then(|node| command(node, &args, &mut notices));
    Line { notices, command }
}

/// Picks the command and takes its words out of `args`. Flags are not checked yet.
fn find(args: &mut Vec<String>) -> Result<Node, Refusal> {
    let mut node = Node::Root;
    while let Some(at) = first_word(node, args) {
        match node.child(&args[at]) {
            Some(child) => {
                args.remove(at);
                node = child;
            }
            None if node == Node::Root => {
                return Err(Refusal::UnknownCommand(args.swap_remove(at)));
            }
            None => break,
        }
    }
    Ok(node)
}

/// The first argument that is neither a flag nor the value of one. Before the command is known, `-h` and an unknown
/// flag take the next argument, as they did in the Go agent.
fn first_word(node: Node, args: &[String]) -> Option<usize> {
    let mut at = 0;
    while let Some(arg) = args.get(at) {
        if arg == "--" {
            return None;
        }
        let takes_next = match arg.strip_prefix("--") {
            Some(name) => !name.contains('=') && !node.flags().contains(&(name, Kind::Switch)),
            None => arg.len() == 2 && arg.starts_with('-') && !arg.contains('='),
        };
        if takes_next {
            at += 1;
        } else if !arg.is_empty() && !arg.starts_with('-') {
            return Some(at);
        }
        at += 1;
    }
    None
}

#[derive(Default)]
struct Scan {
    values: Values,
    help: bool,
    words: Vec<String>,
}

impl Scan {
    fn long<'a>(
        &mut self,
        node: Node,
        arg: &str,
        rest: &mut impl Iterator<Item = &'a String>,
        notices: &mut Vec<String>,
    ) -> Result<(), String> {
        let body = &arg[2..];
        if body.starts_with(['-', '=']) {
            return Err(format!("bad flag syntax: {arg}"));
        }
        let (name, value) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (body, None),
        };
        if name == "help" {
            return self.set_help(value.unwrap_or("true"));
        }
        let Some(&flag) = node.flags().iter().find(|flag| flag.0 == name) else {
            return Err(format!("unknown flag: --{name}"));
        };
        let value = match value {
            Some(value) => value,
            None if flag.1 == Kind::Switch => "true",
            None => rest
                .next()
                .ok_or_else(|| format!("flag needs an argument: --{name}"))?,
        };
        self.values.set(flag, value)?;
        if RETIRED.contains(&flag.0) {
            notices.push(format!(
                "Flag --{name} has been deprecated, the flag does nothing: BPF-LSM loads by itself when the kernel \
                 runs it"
            ));
        }
        Ok(())
    }

    /// `-h` is the only short flag.
    fn short(&mut self, mut rest: &str) -> Result<(), String> {
        while let Some(letter) = rest.chars().next() {
            if letter != 'h' {
                return Err(format!("unknown shorthand flag: {letter:?} in -{rest}"));
            }
            match rest.strip_prefix("h=") {
                Some(value) if !value.is_empty() => return self.set_help(value),
                _ => self.help = true,
            }
            rest = &rest[1..];
        }
        Ok(())
    }

    fn set_help(&mut self, value: &str) -> Result<(), String> {
        self.help = parse_bool(value).ok_or_else(|| {
            format!("invalid argument {value:?} for \"-h, --help\" flag: must be true or false")
        })?;
        Ok(())
    }
}

fn scan(node: Node, args: &[String], notices: &mut Vec<String>) -> Result<Scan, String> {
    let mut scan = Scan::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--" {
            scan.words.extend(args.cloned());
            break;
        }
        if arg.starts_with("--") {
            scan.long(node, arg, &mut args, notices)?;
        } else if arg.len() > 1 && arg.starts_with('-') {
            scan.short(&arg[1..])?;
        } else {
            scan.words.push(arg.clone());
        }
    }
    Ok(scan)
}

fn command(node: Node, args: &[String], notices: &mut Vec<String>) -> Result<Command, Refusal> {
    let mut scan = scan(node, args, notices).map_err(|message| {
        // Cobra printed the notices only for flags that all parsed.
        notices.clear();
        Refusal::Usage(node, message)
    })?;
    if scan.help {
        return Ok(Command::Help(node));
    }
    Ok(match node {
        Node::Root => Command::Run(scan.values),
        Node::FetchData => Command::FetchData(scan.values),
        Node::Lsm => Command::Help(node),
        Node::Action(action) => match scan.words.first() {
            None => Command::Lsm(action, scan.values),
            Some(word) => {
                let message = format!("unknown command {word:?} for {:?}", node.path());
                return Err(Refusal::Usage(node, message));
            }
        },
        Node::Help => {
            let topic = scan.words.clone();
            match find(&mut scan.words) {
                Ok(found) => Command::Help(found),
                Err(_) => Command::UnknownHelpTopic(topic),
            }
        }
    })
}
