//! One HTTP request over a Unix socket or TLS, with a cap on the answer.

use std::{future::poll_fn, path::Path, pin::Pin, sync::Arc, task::Context};

use bytes::Bytes;
use http_body_util::Empty;
use hyper::{
    Request, StatusCode,
    body::{Body, Incoming},
    client::conn::http1::{self, Connection, SendRequest},
};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, UnixStream},
};
use tokio_rustls::TlsConnector;

use crate::error::Error;

pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

type Driver = Connection<TokioIo<Box<dyn Stream>>, Empty<Bytes>>;

/// An answer whose body is still on the wire.
pub(crate) struct Response {
    status: StatusCode,
    body: Incoming,
    /// Driven by whoever reads the body, so that dropping the response closes the stream.
    connection: Option<Pin<Box<Driver>>>,
    _sender: SendRequest<Empty<Bytes>>,
}

pub(crate) async fn unix(socket: &Path) -> Result<Box<dyn Stream>, Error> {
    Ok(Box::new(UnixStream::connect(socket).await?))
}

/// A TLS stream to `authority` whose certificate chains to `roots` and names `host`.
pub(crate) async fn tls(
    authority: &str,
    host: &str,
    roots: RootCertStore,
) -> Result<Box<dyn Stream>, Error> {
    // Named, not taken from the crate features: ring is the one provider of this build.
    #[expect(deprecated, reason = "the other provider is not built")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned())?;
    let tcp = TcpStream::connect(authority).await?;
    let stream = TlsConnector::from(Arc::new(config)).connect(name, tcp);
    Ok(Box::new(stream.await?))
}

fn drive(connection: &mut Option<Pin<Box<Driver>>>, context: &mut Context<'_>) {
    if let Some(driver) = connection
        && driver.as_mut().poll(context).is_ready()
    {
        // Its error reaches the caller through the response or the body.
        *connection = None;
    }
}

/// Sends the request and waits for the head of the answer.
pub(crate) async fn send(
    stream: Box<dyn Stream>,
    request: Request<Empty<Bytes>>,
) -> Result<Response, Error> {
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    let mut connection = Some(Box::pin(connection));
    let mut head = std::pin::pin!(sender.send_request(request));
    let response = poll_fn(|context| {
        drive(&mut connection, context);
        head.as_mut().poll(context)
    })
    .await?;
    Ok(Response {
        status: response.status(),
        body: response.into_body(),
        connection,
        _sender: sender,
    })
}

impl Response {
    pub(crate) fn check(&self, api: &'static str) -> Result<(), Error> {
        match self.status {
            StatusCode::OK => Ok(()),
            status => Err(Error::Status(api, status.as_u16())),
        }
    }

    /// The next piece of the body, `None` at its end. Safe to cancel.
    pub(crate) async fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        loop {
            let frame = poll_fn(|context| {
                drive(&mut self.connection, context);
                Pin::new(&mut self.body).poll_frame(context)
            })
            .await;
            let Some(frame) = frame else {
                return Ok(None);
            };
            if let Ok(data) = frame?.into_data() {
                return Ok(Some(data));
            }
        }
    }

    /// The whole body of a 200 answer of at most `cap` bytes.
    pub(crate) async fn body(mut self, api: &'static str, cap: usize) -> Result<Vec<u8>, Error> {
        self.check(api)?;
        let mut body = Vec::new();
        while let Some(chunk) = self.chunk().await? {
            if body.len() + chunk.len() > cap {
                return Err(Error::TooLarge(cap));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}
