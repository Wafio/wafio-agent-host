//! Reads the query and the body, with a cap on both.

use std::{borrow::Cow, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::{StatusCode, body::Incoming};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::response::Answer;

/// What the list routes take in one request. The header cap bounds the query.
pub(crate) const MAX_BODY: usize = 4 << 20;
const BODY_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) async fn body(incoming: Incoming, cap: usize) -> Result<Bytes, Answer> {
    let collected = Limited::new(incoming, cap).collect();
    match tokio::time::timeout(BODY_TIMEOUT, collected).await {
        Ok(Ok(body)) => Ok(body.to_bytes()),
        Ok(Err(error)) if error.is::<LengthLimitError>() => Err(Answer::error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body is too large",
        )),
        Ok(Err(_)) => Err(Answer::error(
            StatusCode::BAD_REQUEST,
            "could not read the request body",
        )),
        Err(_) => Err(Answer::error(
            StatusCode::REQUEST_TIMEOUT,
            "the request body took too long",
        )),
    }
}

/// A body that is a JSON object. A derived struct alone would also take an array, field by position.
pub(crate) fn object<T: DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    let value = serde_json::from_slice(body).map_err(|error| error.to_string())?;
    from_object(value)
}

pub(crate) fn from_object<T: DeserializeOwned>(value: Value) -> Result<T, String> {
    if !value.is_object() {
        return Err("expected a JSON object".to_owned());
    }
    serde_json::from_value(value).map_err(|error| error.to_string())
}

/// The query of a request target.
#[derive(Clone, Copy)]
pub(crate) struct Query<'a>(pub &'a str);

impl<'a> Query<'a> {
    /// The first value of `key`, decoded; empty without one.
    pub fn get(self, key: &str) -> Cow<'a, str> {
        let pairs = self.0.split('&');
        let value = pairs
            .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
            .find(|(name, _)| decode(name) == key)
            .map_or("", |(_, value)| value);
        decode(value)
    }

    pub fn number(self, key: &str) -> Option<i64> {
        self.get(key).parse().ok()
    }

    /// The `limit` of at least one, or `default`.
    pub fn limit(self, default: usize) -> usize {
        let limit = self.number("limit");
        limit
            .and_then(|limit| usize::try_from(limit).ok())
            .filter(|&limit| limit > 0)
            .unwrap_or(default)
    }
}

/// `+` and `%XX`; anything else stays as it is.
fn decode(text: &str) -> Cow<'_, str> {
    if !text.contains(['%', '+']) {
        return Cow::Borrowed(text);
    }
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let escaped = (byte == b'%')
            .then(|| bytes.get(at + 1..at + 3))
            .flatten()
            .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        if let Some(escaped) = escaped {
            decoded.push(escaped);
            at += 3;
        } else {
            decoded.push(if byte == b'+' { b' ' } else { byte });
            at += 1;
        }
    }
    Cow::Owned(String::from_utf8_lossy(&decoded).into_owned())
}
