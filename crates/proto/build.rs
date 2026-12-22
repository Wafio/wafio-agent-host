//! No protoc on the build hosts: protox parses the proto and tonic-prost-build generates from the descriptor set.

const ROOT: &str = "../../proto";
const PROTO: &str = "agent/v1/agent_control.proto";

/// These carry a credential; prost ignores `debug_redact`, so lib.rs writes their Debug.
const SECRET: [&str; 3] = [
    ".wafio.agent.v1.Hello",
    ".wafio.agent.v1.KeyRotation",
    ".wafio.agent.v1.CertificateInstall",
];

fn main() {
    println!("cargo:rerun-if-changed={ROOT}/{PROTO}");
    let descriptors = protox::compile([PROTO], [ROOT]).expect("compile the protocol");
    tonic_prost_build::configure()
        .skip_debug(SECRET)
        .compile_fds(descriptors)
        .expect("generate the protocol types");
}
