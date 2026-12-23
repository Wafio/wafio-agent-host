//! The value of a list flag, read as Go's `encoding/csv` reads one record.

const BARE_QUOTE: &str = "bare \" in non-quoted-field";
const BAD_QUOTE: &str = "extraneous or missing \" in quoted-field";

/// The fields of the first line that is not empty.
pub(super) fn record(value: &str) -> Result<Vec<String>, String> {
    let text = value.trim_start_matches(['\r', '\n']);
    let mut fields = Vec::new();
    if text.is_empty() {
        return Ok(fields);
    }
    let error = |column: usize, reason: &str| {
        Err(format!("parse error on line 1, column {column}: {reason}"))
    };
    let mut rest = text;
    loop {
        let (field, after) = if let Some(quoted) = rest.strip_prefix('"') {
            let mut field = String::new();
            let mut left = quoted;
            loop {
                let Some((part, after)) = left.split_once('"') else {
                    return error(text.len() + 1, BAD_QUOTE);
                };
                field.push_str(part);
                match after.strip_prefix('"') {
                    Some(more) => {
                        field.push('"');
                        left = more;
                    }
                    None if after.is_empty()
                        || after.starts_with([',', '\n'])
                        || after.starts_with("\r\n") =>
                    {
                        break (field, after.trim_start_matches('\r'));
                    }
                    None => return error(text.len() - after.len(), BAD_QUOTE),
                }
            }
        } else {
            let end = rest.find([',', '\n']).unwrap_or(rest.len());
            let (field, after) = rest.split_at(end);
            if let Some(quote) = field.find('"') {
                return error(text.len() - rest.len() + quote + 1, BARE_QUOTE);
            }
            let field = if after.starts_with(',') {
                field
            } else {
                field.strip_suffix('\r').unwrap_or(field)
            };
            (field.to_owned(), after)
        };
        fields.push(field);
        match after.strip_prefix(',') {
            Some(next) => rest = next,
            None => return Ok(fields),
        }
    }
}
