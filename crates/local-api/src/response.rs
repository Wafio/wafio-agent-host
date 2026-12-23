//! JSON answers and the shape of an error.

use std::{
    convert::Infallible,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use http_body_util::{Either, Full};
use hyper::{
    Response, StatusCode,
    body::{Frame, SizeHint},
    header::{CONTENT_TYPE, HeaderValue, SERVER},
};
use serde::Serialize;
use serde_json::json;
use tokio::sync::mpsc;

/// A whole body, or the frames of an event stream.
pub(crate) type Body = Either<Full<Bytes>, Frames>;

/// Ends when its sender drops.
pub(crate) struct Frames(pub mpsc::Receiver<Bytes>);

impl hyper::body::Body for Frames {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let next = self.0.poll_recv(cx);
        next.map(|bytes| bytes.map(|bytes| Ok(Frame::data(bytes))))
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// A response with the headers every answer carries.
pub(crate) fn response(status: StatusCode, body: Body) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(SERVER, HeaderValue::from_static("wafio-agent"));
    response
}

/// What a route answers.
#[derive(Debug)]
pub(crate) struct Answer {
    pub status: StatusCode,
    json: bool,
    body: Vec<u8>,
}

impl Answer {
    pub fn json(status: StatusCode, value: &impl Serialize) -> Self {
        match serde_json::to_vec(value) {
            Ok(body) => Self {
                status,
                json: true,
                body,
            },
            Err(error) => {
                tracing::error!("local API: write an answer: {error}");
                Self {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    json: true,
                    body: br#"{"error":"json marshal failed"}"#.to_vec(),
                }
            }
        }
    }

    pub fn ok(value: &impl Serialize) -> Self {
        Self::json(StatusCode::OK, value)
    }

    pub fn error(status: StatusCode, message: impl Serialize) -> Self {
        Self::json(status, &json!({ "error": message }))
    }

    /// An error with the code that clients key on.
    pub fn coded(status: StatusCode, message: impl Serialize, code: &str) -> Self {
        Self::json(status, &json!({ "error": message, "code": code }))
    }

    /// A status with nothing to say.
    pub fn empty(status: StatusCode) -> Self {
        Self {
            status,
            json: false,
            body: Vec::new(),
        }
    }

    /// Text without a content type.
    pub fn untyped(status: StatusCode, text: &str) -> Self {
        Self {
            status,
            json: false,
            body: text.as_bytes().to_vec(),
        }
    }

    pub fn into_response(self) -> Response<Body> {
        let body = Either::Left(Full::new(Bytes::from(self.body)));
        let mut response = response(self.status, body);
        if self.json {
            let json = HeaderValue::from_static("application/json");
            response.headers_mut().insert(CONTENT_TYPE, json);
        }
        response
    }
}
