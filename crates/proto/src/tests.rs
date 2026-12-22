use prost::Message;

use crate::agent::v1::{
    AgentMessage, CertificateInstall, Hello, KeyRotation, ServerMessage, agent_message,
    server_message,
};

const SECRET: &str = "wafh_do_not_print";

fn hello() -> Hello {
    Hello {
        agent_name: "web-1@ebpf".into(),
        host_key: SECRET.into(),
        features: vec!["telemetry_demand".into()],
        ..Hello::default()
    }
}

#[test]
fn hello_survives_the_wire() {
    let sent = AgentMessage {
        kind: Some(agent_message::Kind::Hello(hello())),
    };
    let received = AgentMessage::decode(sent.encode_to_vec().as_slice()).unwrap();
    assert_eq!(received, sent);
}

#[test]
fn debug_of_a_message_prints_no_credential() {
    let hello = AgentMessage {
        kind: Some(agent_message::Kind::Hello(hello())),
    };
    let rotation = ServerMessage {
        kind: Some(server_message::Kind::KeyRotation(KeyRotation {
            command_id: "cmd-1".into(),
            new_host_key: SECRET.into(),
        })),
    };
    let install = ServerMessage {
        kind: Some(server_message::Kind::CertificateInstall(
            CertificateInstall {
                command_id: "cmd-2".into(),
                key_pem: SECRET.into(),
                ..CertificateInstall::default()
            },
        )),
    };
    let key_bytes = format!("{:?}", SECRET.as_bytes());
    for (shown, visible) in [
        (format!("{hello:#?}"), "web-1@ebpf"),
        (format!("{rotation:?}"), "cmd-1"),
        (format!("{install:?}"), "cmd-2"),
    ] {
        assert!(shown.contains(visible), "{shown}");
        assert!(
            !shown.contains(SECRET) && !shown.contains(&key_bytes),
            "{shown}"
        );
    }
}
