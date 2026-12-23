//! The mutual TLS of the stream: only the given CA is trusted, and the agent presents its certificate.

use std::{error::Error, path::Path, time::Duration};

use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};

use crate::{SetupError, TlsFiles};

pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const PEM_CERTIFICATE: &[u8] = b"-----BEGIN CERTIFICATE-----";

/// Reads and checks the files. `name` is what the server certificate must be issued for.
pub(crate) fn client_config(files: &TlsFiles, name: &str) -> Result<ClientTlsConfig, SetupError> {
    let cert = read(&files.cert)?;
    let key = read(&files.key)?;
    let ca = read(&files.ca)?;
    // The TLS library skips what it cannot parse and would be left trusting nothing.
    if !ca
        .windows(PEM_CERTIFICATE.len())
        .any(|window| window == PEM_CERTIFICATE)
    {
        return Err(SetupError::Identity(
            "the CA file holds no certificate".into(),
        ));
    }
    let config = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .identity(Identity::from_pem(cert, key))
        .domain_name(name)
        .timeout(HANDSHAKE_TIMEOUT);
    // Building a connector parses the PEM and checks that the key belongs to the certificate.
    Endpoint::from_static("https://localhost")
        .tls_config(config.clone())
        .map_err(|error| SetupError::Identity(chain(&error)))?;
    Ok(config)
}

fn read(path: &Path) -> Result<Vec<u8>, SetupError> {
    std::fs::read(path).map_err(|source| SetupError::Tls {
        path: path.to_path_buf(),
        source,
    })
}

/// An error with its causes; the outer text of a transport error says nothing.
pub(crate) fn chain(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        text = format!("{text}: {error}");
        cause = error.source();
    }
    text
}
