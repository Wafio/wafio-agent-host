//! The operators of the conditions in detection rules and in chain stages.

use serde::Deserialize;
use serde_json::Value;

use crate::{glob::Glob, wire::or_default};

/// A condition as a message carries it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct ConditionSpec {
    #[serde(deserialize_with = "or_default")]
    pub(crate) field: String,
    #[serde(deserialize_with = "or_default")]
    pub(crate) op: String,
    pub(crate) value: Value,
}

/// A test of one string field.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum TextTest {
    Is(Box<str>),
    IsNot(Box<str>),
    OneOf(Box<[Box<str>]>),
    NoneOf(Box<[Box<str>]>),
    Contains(Box<str>),
    StartsWith(Box<str>),
    StartsWithAny(Box<[Box<str>]>),
    Glob(Glob),
}

impl TextTest {
    /// `None` for an operator that does not take one string.
    pub(crate) fn single(op: &str, operand: &str) -> Option<Self> {
        let operand = Box::from(operand);
        match op {
            "eq" => Some(Self::Is(operand)),
            "neq" => Some(Self::IsNot(operand)),
            "contains" => Some(Self::Contains(operand)),
            "starts_with" => Some(Self::StartsWith(operand)),
            _ => None,
        }
    }

    /// `None` for an operator that does not take a list.
    pub(crate) fn list(op: &str, operands: Box<[Box<str>]>) -> Option<Self> {
        match op {
            "in" => Some(Self::OneOf(operands)),
            "not_in" => Some(Self::NoneOf(operands)),
            "starts_with_any" => Some(Self::StartsWithAny(operands)),
            _ => None,
        }
    }

    pub(crate) fn holds(&self, text: &str) -> bool {
        match self {
            Self::Is(wanted) => text == &**wanted,
            Self::IsNot(unwanted) => text != &**unwanted,
            Self::OneOf(wanted) => wanted.iter().any(|one| text == &**one),
            Self::NoneOf(unwanted) => !unwanted.iter().any(|one| text == &**one),
            Self::Contains(part) => text.contains(&**part),
            Self::StartsWith(prefix) => text.starts_with(&**prefix),
            Self::StartsWithAny(prefixes) => {
                prefixes.iter().any(|prefix| text.starts_with(&**prefix))
            }
            Self::Glob(glob) => glob.matches(text),
        }
    }
}
