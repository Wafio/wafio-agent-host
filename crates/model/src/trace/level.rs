/// How serious an event is; the numbers are those of the BPF objects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum Severity {
    #[default]
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    pub fn from_number(number: u32) -> Option<Self> {
        [
            Self::Info,
            Self::Low,
            Self::Medium,
            Self::High,
            Self::Critical,
        ]
        .into_iter()
        .find(|severity| severity.number() == number)
    }

    pub fn number(self) -> u32 {
        self as u32
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// In any case; `None` for another text.
    pub fn from_name(name: &str) -> Option<Self> {
        (0..=4)
            .filter_map(Self::from_number)
            .find(|severity| severity.name().eq_ignore_ascii_case(name))
    }
}

/// What a policy does with an event; the numbers are those of the BPF objects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Action {
    #[default]
    Monitor = 0,
    Alert = 1,
    Kill = 2,
    /// Logs what a kill would have hit. Never set by the kernel.
    Simulate = 3,
}

impl Action {
    pub fn from_number(number: u32) -> Option<Self> {
        [Self::Monitor, Self::Alert, Self::Kill, Self::Simulate]
            .into_iter()
            .find(|action| action.number() == number)
    }

    pub fn number(self) -> u32 {
        self as u32
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Monitor => "monitor",
            Self::Alert => "alert",
            Self::Kill => "kill",
            Self::Simulate => "simulate",
        }
    }

    /// The action of a policy, in any case. `block`, which older control planes send, acts as alert; an unknown text is monitor.
    pub fn from_policy_text(text: &str) -> Self {
        match text.to_ascii_lowercase().as_str() {
            "alert" | "block" => Self::Alert,
            "kill" => Self::Kill,
            "simulate" | "dryrun" | "dry-run" | "shadow" => Self::Simulate,
            _ => Self::Monitor,
        }
    }
}
