//! The conditions of one stage of a kill chain, read as the control plane reads them.
//!
//! The control plane reads an operand that is not a string as the empty string, so `comm neq 5` holds for every process
//! with a name. The host reads it the same way, to forward and to act on the same events.

use serde_json::Value;
use wafio_host_model::trace::Severity;

use crate::{
    ChainEvent,
    condition::{ConditionSpec, TextTest},
    dest_scope::dest_scope,
    stack_text::StackText,
};

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct StageConditions(Box<[StageCheck]>);

#[derive(Clone, Debug, PartialEq)]
enum StageCheck {
    Text(EventText, TextTest),
    ExeVerified(bool),
    AtLeast(Severity),
    Below(Severity),
    /// An unknown field, operator or operand.
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum EventText {
    Name,
    Category,
    Comm,
    ParentComm,
    Filename,
    Address,
    DestinationScope,
}

impl StageConditions {
    pub(crate) fn compile<'a>(specs: impl IntoIterator<Item = Option<&'a ConditionSpec>>) -> Self {
        let checks = specs.into_iter().map(|spec| {
            spec.and_then(StageCheck::compile)
                .unwrap_or(StageCheck::Never)
        });
        Self(checks.collect())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// All of them. A stage without conditions never holds.
    pub(crate) fn hold(&self, event: &ChainEvent<'_>) -> bool {
        !self.0.is_empty() && self.0.iter().all(|check| check.holds(event))
    }
}

pub(crate) fn string_operand(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

/// `None` for an operand that is not a list.
pub(crate) fn list_operand(value: &Value) -> Option<Vec<&str>> {
    let items = value.as_array()?;
    Some(items.iter().map(string_operand).collect())
}

pub(crate) fn flag_operand(value: &Value) -> Option<bool> {
    value.as_bool().or_else(|| value.as_str()?.parse().ok())
}

pub(crate) fn severity_operand(value: &Value) -> Option<Severity> {
    let number = value
        .as_f64()
        .filter(|number| number.trunc() == *number && (0.0..=4.0).contains(number))?;
    Severity::from_number(number as u32)
}

impl StageCheck {
    fn compile(spec: &ConditionSpec) -> Option<Self> {
        let (op, value) = (spec.op.as_str(), &spec.value);
        let field = match spec.field.as_str() {
            "event_name" => EventText::Name,
            "category" => EventText::Category,
            "comm" => EventText::Comm,
            "parent_comm" => EventText::ParentComm,
            "filename" => EventText::Filename,
            "addr" => EventText::Address,
            "dest_scope" => EventText::DestinationScope,
            "exe_verified" => {
                let wanted = flag_operand(value)?;
                return match op {
                    "eq" => Some(Self::ExeVerified(wanted)),
                    "neq" => Some(Self::ExeVerified(!wanted)),
                    _ => None,
                };
            }
            // A severity is a threshold: `eq` is at least, `neq` is below.
            "severity" => {
                let threshold = severity_operand(value)?;
                return match op {
                    "eq" => Some(Self::AtLeast(threshold)),
                    "neq" => Some(Self::Below(threshold)),
                    _ => None,
                };
            }
            _ => return None,
        };
        let test = match op {
            "in" | "not_in" | "starts_with_any" => {
                let items = list_operand(value).unwrap_or_default();
                TextTest::list(op, items.into_iter().map(Box::from).collect())
            }
            _ => TextTest::single(op, string_operand(value)),
        }?;
        Some(Self::Text(field, test))
    }

    fn holds(&self, event: &ChainEvent<'_>) -> bool {
        match self {
            Self::Text(field, test) => match field {
                EventText::Name => test.holds(event.name),
                EventText::Category => test.holds(StackText::of(event.category).as_str()),
                EventText::Comm => test.holds(event.comm),
                EventText::ParentComm => test.holds(event.parent_comm),
                EventText::Filename => test.holds(&event.filename),
                EventText::Address => test.holds(StackText::address(event.address).as_str()),
                EventText::DestinationScope => test.holds(dest_scope(event.address)),
            },
            Self::ExeVerified(wanted) => event.exe_verified == *wanted,
            Self::AtLeast(threshold) => event.severity >= *threshold,
            Self::Below(threshold) => event.severity < *threshold,
            Self::Never => false,
        }
    }
}
