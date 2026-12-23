//! Detection rules, prepared once and evaluated in order for each event.

use serde::Deserialize;
use serde_json::Value;
use wafio_host_model::trace::{Action, ContainerInfo, Severity, TraceEvent};

use crate::{
    classify::Assessment,
    condition::{ConditionSpec, TextTest},
    glob::Glob,
    stack_text::StackText,
    wire::or_default,
};

/// A rule as the forward filter carries it, in evaluation order.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct RuleSpec {
    #[serde(deserialize_with = "or_default")]
    id: String,
    #[serde(deserialize_with = "or_default")]
    action: String,
    #[serde(deserialize_with = "or_default")]
    conditions: Vec<Option<ConditionSpec>>,
    severity_override: Option<i64>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RuleSet(Box<[Rule]>);

#[derive(Clone, Debug)]
struct Rule {
    id: Box<str>,
    checks: Box<[Check]>,
    effect: Effect,
}

#[derive(Clone, Copy, Debug)]
enum Effect {
    Suppress,
    Escalate(Option<Severity>),
    Downgrade(Option<Severity>),
    /// The filter carries no tags, so a tag rule only ends the evaluation and counts its hit.
    Tag,
}

#[derive(Clone, Debug)]
enum Check {
    Text(TextField, TextTest),
    Number(NumberField, NumberTest),
    Flag(FlagField, FlagTest),
}

#[derive(Clone, Copy, Debug)]
enum TextField {
    Comm,
    ParentComm,
    GrandparentComm,
    EventName,
    Category,
    Filename,
    Args,
    Address,
    ContainerImage,
    ContainerName,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NumberField {
    Severity,
    Port,
    Uid,
    Gid,
    AddressFamily,
    Flags,
    Detail,
    ReturnValue,
}

#[derive(Clone, Debug)]
enum NumberTest {
    Is(f64),
    IsNot(f64),
    AtLeast(f64),
    AtMost(f64),
    AnyBit(i64),
    NoBit(i64),
    OneOf(Box<[f64]>),
    NoneOf(Box<[f64]>),
}

#[derive(Clone, Copy, Debug)]
enum FlagField {
    InContainer,
    ExeVerified,
}

/// Which of the two values pass.
#[derive(Clone, Copy, Debug)]
struct FlagTest {
    passes_false: bool,
    passes_true: bool,
}

/// What the rules decide for one event.
pub(crate) struct Ruling<'a> {
    pub(crate) suppressed: bool,
    /// The rule that matched, whether or not it changed the event.
    pub(crate) rule_id: Option<&'a str>,
    pub(crate) severity: Severity,
}

/// An event as the conditions read it.
struct Subject<'a> {
    event: &'a TraceEvent,
    classified: &'a Assessment<'a>,
    container: Option<&'a ContainerInfo>,
    category: StackText,
    address: StackText,
}

impl RuleSet {
    /// A rule with a condition that cannot be read, or with an unknown action, never matches.
    pub(crate) fn compile(specs: impl IntoIterator<Item = RuleSpec>) -> Self {
        Self(specs.into_iter().filter_map(Rule::compile).collect())
    }

    /// The first rule that matches wins. An event the kernel acted on is not looked at.
    pub(crate) fn apply(
        &self,
        event: &TraceEvent,
        classified: &Assessment<'_>,
        container: Option<&ContainerInfo>,
    ) -> Ruling<'_> {
        let mut ruling = Ruling {
            suppressed: false,
            rule_id: None,
            severity: classified.severity,
        };
        if event.action != Action::Monitor || self.0.is_empty() {
            return ruling;
        }
        let subject = Subject {
            event,
            classified,
            container,
            category: StackText::of(event.category),
            address: StackText::address(event.address),
        };
        let matched = self
            .0
            .iter()
            .find(|rule| rule.checks.iter().all(|check| check.holds(&subject)));
        let Some(rule) = matched else {
            return ruling;
        };
        ruling.rule_id = Some(&rule.id);
        match rule.effect {
            Effect::Suppress => ruling.suppressed = true,
            Effect::Escalate(Some(severity)) => ruling.severity = ruling.severity.max(severity),
            Effect::Downgrade(Some(severity)) => ruling.severity = ruling.severity.min(severity),
            Effect::Escalate(None) | Effect::Downgrade(None) | Effect::Tag => {}
        }
        ruling
    }
}

impl Rule {
    fn compile(spec: RuleSpec) -> Option<Self> {
        if spec.conditions.is_empty() || !args_name_their_event(&spec.conditions) {
            return None;
        }
        let checks = spec
            .conditions
            .iter()
            .map(|condition| Check::compile(condition.as_ref()?))
            .collect::<Option<_>>()?;
        // An override outside the scale stands for its nearest end.
        let severity = spec.severity_override.map(|number| {
            let number = u32::try_from(number.clamp(0, 4)).unwrap_or_default();
            Severity::from_number(number).unwrap_or_default()
        });
        let effect = match spec.action.as_str() {
            "suppress" => Effect::Suppress,
            "escalate" => Effect::Escalate(severity),
            "downgrade" => Effect::Downgrade(severity),
            "tag" => Effect::Tag,
            _ => return None,
        };
        Some(Self {
            id: spec.id.into(),
            checks,
            effect,
        })
    }
}

/// `args` holds the new path of a rename and other things for other events, so a rule on it must say which it means.
fn args_name_their_event(conditions: &[Option<ConditionSpec>]) -> bool {
    let conditions = || conditions.iter().flatten();
    conditions().all(|condition| condition.field != "args")
        || conditions().any(|condition| {
            condition.field == "event_name" && condition.op == "eq" && condition.value == "rename"
        })
}

impl Check {
    fn compile(spec: &ConditionSpec) -> Option<Self> {
        let (op, value) = (spec.op.as_str(), &spec.value);
        let text = |field| Some(Self::Text(field, text_test(op, value)?));
        let number = |field| Some(Self::Number(field, NumberTest::compile(field, op, value)?));
        let flag = |field| Some(Self::Flag(field, FlagTest::compile(op, value)?));
        match spec.field.as_str() {
            "comm" => text(TextField::Comm),
            "parent_comm" => text(TextField::ParentComm),
            "grandparent_comm" => text(TextField::GrandparentComm),
            "event_name" => text(TextField::EventName),
            "category" => text(TextField::Category),
            "filename" => text(TextField::Filename),
            "args" => text(TextField::Args),
            "addr" => text(TextField::Address),
            "container_image" => text(TextField::ContainerImage),
            "container_name" => text(TextField::ContainerName),
            "severity" => number(NumberField::Severity),
            "port" => number(NumberField::Port),
            "uid" => number(NumberField::Uid),
            "gid" => number(NumberField::Gid),
            "addr_family" => number(NumberField::AddressFamily),
            "flags" => number(NumberField::Flags),
            "detail" => number(NumberField::Detail),
            "ret_val" => number(NumberField::ReturnValue),
            "is_container" => flag(FlagField::InContainer),
            "exe_verified" => flag(FlagField::ExeVerified),
            _ => None,
        }
    }

    fn holds(&self, subject: &Subject<'_>) -> bool {
        match self {
            Self::Text(field, test) => test.holds(subject.text(*field)),
            Self::Number(field, test) => test.holds(subject.number(*field)),
            Self::Flag(field, test) => {
                if subject.flag(*field) {
                    test.passes_true
                } else {
                    test.passes_false
                }
            }
        }
    }
}

/// The strict reading of a stored rule: the operand has the type the field asks for.
fn text_test(op: &str, value: &Value) -> Option<TextTest> {
    match op {
        "in" | "not_in" | "starts_with_any" => {
            let items = value.as_array().filter(|items| !items.is_empty())?;
            let items = items
                .iter()
                .map(|item| item.as_str().map(Box::from))
                .collect::<Option<_>>()?;
            TextTest::list(op, items)
        }
        "glob" => Glob::parse(value.as_str()?).map(TextTest::Glob),
        _ => TextTest::single(op, value.as_str()?),
    }
}

impl NumberField {
    /// A whole number the field can be compared with.
    fn operand(self, value: &Value) -> Option<f64> {
        let limit = match self {
            Self::Severity => 4.0,
            Self::Port => 65_535.0,
            _ => f64::MAX,
        };
        value
            .as_f64()
            .filter(|number| number.trunc() == *number && (0.0..=limit).contains(number))
    }

    /// Rules stored long ago hold some numbers as strings.
    fn takes_strings(self) -> bool {
        self != Self::ReturnValue
    }
}

impl NumberTest {
    fn compile(field: NumberField, op: &str, value: &Value) -> Option<Self> {
        let from_string = value
            .as_str()
            .filter(|_| field.takes_strings())
            .and_then(|text| text.parse::<f64>().ok())
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number);
        let value = from_string.as_ref().unwrap_or(value);
        let one = || field.operand(value);
        let many = || {
            let items = value.as_array().filter(|items| !items.is_empty())?;
            items
                .iter()
                .map(|item| field.operand(item))
                .collect::<Option<Box<[f64]>>>()
        };
        let mask = || {
            let has_bits = matches!(field, NumberField::Flags | NumberField::Detail);
            // From 2^63 on the operand is no mask: the cast would make another one of it.
            one()
                .filter(|&number| has_bits && number < 9_223_372_036_854_775_808.0)
                .map(|number| number as i64)
        };
        match op {
            "eq" => one().map(Self::Is),
            "neq" => one().map(Self::IsNot),
            "gte" => one().map(Self::AtLeast),
            "lte" => one().map(Self::AtMost),
            "bit_and" => mask().map(Self::AnyBit),
            "bit_none" => mask().map(Self::NoBit),
            "in" => many().map(Self::OneOf),
            "not_in" => many().map(Self::NoneOf),
            _ => None,
        }
    }

    fn holds(&self, number: f64) -> bool {
        match self {
            Self::Is(wanted) => number == *wanted,
            Self::IsNot(unwanted) => number != *unwanted,
            Self::AtLeast(least) => number >= *least,
            Self::AtMost(most) => number <= *most,
            Self::AnyBit(mask) => number as i64 & mask != 0,
            Self::NoBit(mask) => number as i64 & mask == 0,
            Self::OneOf(wanted) => wanted.contains(&number),
            Self::NoneOf(unwanted) => !unwanted.contains(&number),
        }
    }
}

impl FlagTest {
    fn compile(op: &str, value: &Value) -> Option<Self> {
        let (listed, passes_listed) = match op {
            "eq" | "neq" => (vec![value.as_bool()?], op == "eq"),
            "in" | "not_in" => {
                let items = value.as_array().filter(|items| !items.is_empty())?;
                let listed = items.iter().map(Value::as_bool).collect::<Option<_>>()?;
                (listed, op == "in")
            }
            _ => return None,
        };
        let passes = |flag| listed.contains(&flag) == passes_listed;
        Some(Self {
            passes_false: passes(false),
            passes_true: passes(true),
        })
    }
}

impl Subject<'_> {
    fn text(&self, field: TextField) -> &str {
        let container = |part: fn(&ContainerInfo) -> &str| self.container.map_or("", part);
        match field {
            TextField::Comm => &self.event.comm,
            TextField::ParentComm => &self.event.parent_comm,
            TextField::GrandparentComm => &self.event.grandparent_comm,
            TextField::EventName => self.event.name,
            TextField::Category => self.category.as_str(),
            TextField::Filename => &self.classified.filename,
            TextField::Args => &self.classified.args,
            TextField::Address => self.address.as_str(),
            TextField::ContainerImage => container(|info| &info.image),
            TextField::ContainerName => container(|info| &info.name),
        }
    }

    fn number(&self, field: NumberField) -> f64 {
        let event = self.event;
        match field {
            NumberField::Severity => f64::from(self.classified.severity.number()),
            NumberField::Port => f64::from(event.port),
            NumberField::Uid => f64::from(event.uid),
            NumberField::Gid => f64::from(event.gid),
            NumberField::AddressFamily => f64::from(event.address_family),
            NumberField::Flags => f64::from(event.flags),
            NumberField::Detail => f64::from(event.detail),
            NumberField::ReturnValue => event.return_value as f64,
        }
    }

    fn flag(&self, field: FlagField) -> bool {
        match field {
            FlagField::InContainer => self.container.is_some(),
            FlagField::ExeVerified => self.event.exe_verified,
        }
    }
}

#[cfg(test)]
mod tests;
