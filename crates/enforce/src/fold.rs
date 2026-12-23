//! Compares texts without regard to case and without an allocation. Terms are in lower case already.

fn lower(text: &str) -> impl Iterator<Item = char> + Clone + '_ {
    text.chars().flat_map(char::to_lowercase)
}

/// Whether `term` occurs in `text` where `accept` takes the characters before and after it.
fn occurs(text: &str, term: &str, accept: impl Fn(Option<char>, Option<char>) -> bool) -> bool {
    let mut rest = lower(text);
    let mut before = None;
    loop {
        let mut after = rest.clone();
        if term.chars().all(|wanted| after.next() == Some(wanted)) && accept(before, after.next()) {
            return true;
        }
        before = rest.next();
        if before.is_none() {
            return false;
        }
    }
}

pub(crate) fn contains(text: &str, term: &str) -> bool {
    occurs(text, term, |_, _| true)
}

/// Digits and punctuation delimit, so `python` is a word of `python3` and `nc` is none of `runc`.
pub(crate) fn contains_word(text: &str, term: &str) -> bool {
    let letter = |found: Option<char>| found.is_some_and(|c| c.is_ascii_alphabetic());
    occurs(text, term, |before, after| {
        !letter(before) && !letter(after)
    })
}

pub(crate) fn equals(text: &str, term: &str) -> bool {
    lower(text).eq(term.chars())
}
