use super::*;

#[test]
fn paths_of_each_tier() {
    use Tier::{Authentication, Credential, NetworkConfig, Normal, Persistence, SystemInfo};
    for (path, tier) in [
        ("", Normal),
        ("/tmp/ordinary", Normal),
        ("/etc/shadowing", Normal),
        ("/var/lib/wafio-waf-agent/last-bundle.json", Normal),
        ("/var/lib/wafio-waf-agent/tlsx/key.pem", Normal),
        ("/home/alice/.ssh/id_ed25519.pub", SystemInfo),
        ("/etc/letsencrypt/live/example/cert.pem", SystemInfo),
        ("/proc/self/status", SystemInfo),
        ("/etc/resolv.conf", NetworkConfig),
        ("/etc/systemd/system/example.service", Persistence),
        ("/home/alice/.bashrc", Persistence),
        ("/home/alice/.ssh/authorized_keys", Authentication),
        ("/etc/passwd", Authentication),
        ("/etc/pam.d/login", Authentication),
        ("/proc/123/environ", Authentication),
        ("/home/alice/.ssh/id_ed25519", Credential),
        ("/etc/ssh/ssh_host_ed25519_key", Credential),
        ("/etc/letsencrypt/live/example/privkey.pem", Credential),
        ("/var/lib/wafio-waf-agent/tls/0b6f3c1e/key.pem", Credential),
        ("/var/lib/wafio-waf-agent/tls/acme-account.pem", Credential),
        ("/proc/123/mem", Credential),
    ] {
        assert_eq!(Tier::of(path), tier, "{path}");
    }
}
