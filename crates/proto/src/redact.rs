//! Debug of the messages that carry a credential: a log line or a panic message never prints one.

use std::fmt;

use crate::agent::v1::{CertificateInstall, Hello, KeyRotation};

impl fmt::Debug for Hello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hello")
            .field("agent_name", &self.agent_name)
            .field("agent_version", &self.agent_version)
            .field("hostname", &self.hostname)
            .field("bundle_generation", &self.bundle_generation)
            .field("agent_kind", &self.agent_kind)
            .field("features", &self.features)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for KeyRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRotation")
            .field("command_id", &self.command_id)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CertificateInstall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateInstall")
            .field("command_id", &self.command_id)
            .field("app_id", &self.app_id)
            .field("certificate_id", &self.certificate_id)
            .finish_non_exhaustive()
    }
}
