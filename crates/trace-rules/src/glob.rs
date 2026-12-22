//! Shell patterns as Go's `filepath.Match` reads them on Linux: `*` and `?` stop at a `/`, `[...]` is a class with
//! `^` to negate it, and `\` escapes. The control plane matches the same patterns with that function.

/// A pattern cut at its stars.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Glob(Box<[Chunk]>);

/// What follows one run of stars, or the start of the pattern.
#[derive(Clone, Debug, PartialEq)]
struct Chunk {
    star: bool,
    items: Box<[Item]>,
}

#[derive(Clone, Debug, PartialEq)]
enum Item {
    Byte(u8),
    /// One character that is not a `/`.
    Any,
    Class {
        negated: bool,
        ranges: Box<[(char, char)]>,
    },
}

impl Glob {
    /// `None` for a malformed pattern.
    pub(crate) fn parse(pattern: &str) -> Option<Self> {
        let mut rest = pattern;
        let mut chunks = Vec::new();
        while !rest.is_empty() {
            let after_stars = rest.trim_start_matches('*');
            let star = after_stars.len() < rest.len();
            rest = after_stars;
            let mut items = Vec::new();
            loop {
                let mut chars = rest.chars();
                match chars.next() {
                    None | Some('*') => break,
                    Some('?') => items.push(Item::Any),
                    Some('[') => {
                        let (class, after) = class(chars.as_str())?;
                        items.push(class);
                        rest = after;
                        continue;
                    }
                    Some('\\') => push_literal(&mut items, chars.next()?),
                    Some(literal) => push_literal(&mut items, literal),
                }
                rest = chars.as_str();
            }
            chunks.push(Chunk {
                star,
                items: items.into(),
            });
        }
        Some(Self(chunks.into()))
    }

    /// Each chunk takes the first place it fits; a star before it moves that place on, but never past a `/`.
    pub(crate) fn matches(&self, name: &str) -> bool {
        let mut name = name.as_bytes();
        let mut chunks = self.0.iter().peekable();
        while let Some(chunk) = chunks.next() {
            let last = chunks.peek().is_none();
            if chunk.star && chunk.items.is_empty() {
                return !name.contains(&b'/');
            }
            let fits = |from: &'_ [u8]| -> Option<usize> {
                chunk
                    .take(from)
                    .map(<[u8]>::len)
                    .filter(|left| !last || *left == 0)
            };
            let mut skipped = name;
            let left = loop {
                if let Some(left) = fits(skipped) {
                    break left;
                }
                match skipped.split_first() {
                    Some((&byte, rest)) if chunk.star && byte != b'/' => skipped = rest,
                    _ => return false,
                }
            };
            name = name
                .get(name.len().saturating_sub(left)..)
                .unwrap_or_default();
        }
        name.is_empty()
    }
}

impl Chunk {
    /// What is left of `text` after the chunk, when it starts with it.
    fn take<'t>(&self, mut text: &'t [u8]) -> Option<&'t [u8]> {
        for item in &self.items {
            if text.is_empty() {
                return None;
            }
            text = match item {
                Item::Byte(byte) => text.strip_prefix(&[*byte])?,
                Item::Any => {
                    if text.starts_with(b"/") {
                        return None;
                    }
                    text.get(first_char(text).1..)?
                }
                Item::Class { negated, ranges } => {
                    let (found, width) = first_char(text);
                    let listed = ranges
                        .iter()
                        .any(|&(low, high)| low <= found && found <= high);
                    if listed == *negated {
                        return None;
                    }
                    text.get(width..)?
                }
            };
        }
        Some(text)
    }
}

/// The character `text` starts with and its length. A byte that starts none, as inside a character, counts as one.
fn first_char(text: &[u8]) -> (char, usize) {
    (1..=text.len().min(4))
        .find_map(|width| {
            let character = std::str::from_utf8(text.get(..width)?).ok()?;
            Some((character.chars().next()?, width))
        })
        .unwrap_or((char::REPLACEMENT_CHARACTER, 1))
}

fn push_literal(items: &mut Vec<Item>, literal: char) {
    let mut bytes = [0; 4];
    items.extend(literal.encode_utf8(&mut bytes).bytes().map(Item::Byte));
}

/// A class from behind its `[`, and what follows its `]`.
fn class(mut rest: &str) -> Option<(Item, &str)> {
    let negated = rest.starts_with('^');
    if negated {
        rest = rest.get(1..)?;
    }
    let mut ranges = Vec::new();
    loop {
        if !ranges.is_empty()
            && let Some(after) = rest.strip_prefix(']')
        {
            let ranges = ranges.into();
            return Some((Item::Class { negated, ranges }, after));
        }
        let (low, after) = class_char(rest)?;
        rest = after;
        let mut high = low;
        if let Some(upper) = rest.strip_prefix('-') {
            (high, rest) = class_char(upper)?;
        }
        ranges.push((low, high));
    }
}

/// One end of a range. The class must go on after it, to close.
fn class_char(rest: &str) -> Option<(char, &str)> {
    let mut chars = rest.chars();
    let mut found = chars.next()?;
    if found == '-' || found == ']' {
        return None;
    }
    if found == '\\' {
        found = chars.next()?;
    }
    let rest = chars.as_str();
    (!rest.is_empty()).then_some((found, rest))
}

#[cfg(test)]
mod tests;
