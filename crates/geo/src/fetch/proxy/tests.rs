use super::*;

#[test]
fn no_proxy_names_hosts_domains_addresses_blocks_and_ports() {
    let through = |no_proxy: &str, host: &str| {
        let proxy = Proxy::new(Some("proxy:3128"), Some(no_proxy)).unwrap();
        !proxy.bypasses(host, 443)
    };
    for (no_proxy, host) in [
        ("*", "db.example"),
        ("example.com", "example.com"),
        ("example.com", "DB.Example.com"),
        (".example.com", "db.example.com"),
        ("*.example.com", "db.example.com"),
        (" other , example.com:443 ", "example.com"),
        ("192.0.2.7", "192.0.2.7"),
        ("192.0.2.0/24", "192.0.2.200"),
        ("0.0.0.0/0", "192.0.2.1"),
        ("2001:db8::/32", "2001:db8::1"),
        ("[2001:db8::1]:443", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
        // This machine, whatever the list says.
        ("", "localhost"),
        ("", "127.0.0.9"),
        ("", "::1"),
        ("", "::ffff:127.0.0.1"),
    ] {
        assert!(!through(no_proxy, host), "{no_proxy} {host}");
    }
    for (no_proxy, host) in [
        ("", "db.example"),
        (",,", "db.example"),
        ("example.com", "notexample.com"),
        (".example.com", "example.com"),
        ("example.com:80", "example.com"),
        ("192.0.2.0/24", "192.0.3.1"),
        ("192.0.2.0/33", "192.0.2.1"),
        ("192.0.2.0/24", "db.example"),
        ("2001:db8::/32", "192.0.2.1"),
    ] {
        assert!(through(no_proxy, host), "{no_proxy} {host}");
    }
    assert!(Proxy::new(None, Some("*")).is_none());
    assert!(Proxy::new(Some(" "), None).is_none());
}

#[test]
fn the_setting_is_an_address_with_or_without_a_scheme_and_a_user() {
    for (url, host, port, authorization) in [
        ("http://proxy:3128", "proxy", 3128, None),
        ("HTTP://proxy/", "proxy", 80, None),
        ("[2001:db8::1]:8080", "2001:db8::1", 8080, None),
        (
            "http://user:p%40ss@proxy:3128/",
            "proxy",
            3128,
            Some("Basic dXNlcjpwQHNz"),
        ),
        ("user:p@ss@proxy:1", "proxy", 1, Some("Basic dXNlcjpwQHNz")),
        ("user@proxy:1", "proxy", 1, Some("Basic dXNlcjo=")),
    ] {
        let endpoint = endpoint(url).unwrap();
        assert_eq!(
            (endpoint.host.as_str(), endpoint.port),
            (host, port),
            "{url}"
        );
        assert_eq!(endpoint.authorization.as_deref(), authorization, "{url}");
    }
}

#[test]
fn a_setting_that_cannot_be_used_names_its_scheme_and_never_the_password() {
    for (url, wanted) in [
        ("socks5://user:secret@proxy:1080", "socks5"),
        ("https://user:secret@proxy:443", "https"),
        ("http://user:secret@", "invalid address"),
        ("http://user:secret@a b", "invalid address"),
    ] {
        let error = endpoint(url).err().unwrap();
        assert!(error.contains(wanted), "{error}");
        assert!(!error.contains("secret"), "{error}");
    }
}
