mod golden;
#[path = "../../tests/mmdb/mod.rs"]
#[expect(dead_code, reason = "the lookup tests use the rest of the writer")]
mod mmdb;
mod proxy;
mod server;

use std::{
    collections::BTreeMap, fs, io::Write, os::unix::fs::symlink, path::Path, sync::Arc,
    time::Duration,
};

use flate2::{Compression, write::GzEncoder};
use hyper::Uri;
use rustls::{
    RootCertStore, ServerConfig,
    crypto::ring,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsAcceptor;

use self::{
    mmdb::Mmdb,
    server::{Server, moved, ok, status},
};
use super::{
    archive::{Download, UnpackError, unpack},
    http::{connect, redirect_target},
    replace::{replace, staged_name},
    source::{Database, fill},
    *,
};

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// For the downloads whose bytes are no database.
fn any_file(_: &Path) -> Result<(), String> {
    Ok(())
}

/// A country database as a provider would send it, unpacked.
fn country_database() -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("country.mmdb");
    Mmdb::new("DBIP-Country-Lite", 6)
        .country("1.2.0.0/16", "ID")
        .write(&path);
    fs::read(path).unwrap()
}

/// One entry of a plain tar stream: header, data and padding.
fn entry(name: &str, kind: u8, data: &[u8]) -> Vec<u8> {
    let mut header = [0; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    header[156] = kind;
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().copied().map(u32::from).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut entry = header.to_vec();
    entry.extend_from_slice(data);
    entry.resize(512 + data.len().next_multiple_of(512), 0);
    entry
}

fn tar(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut archive = entries.concat();
    archive.resize(archive.len() + 1024, 0);
    archive
}

fn tar_gz(files: &BTreeMap<String, String>) -> Vec<u8> {
    let entries: Vec<_> = files
        .iter()
        .map(|(name, body)| entry(name, b'0', body.as_bytes()))
        .collect();
    gzip(&tar(&entries))
}

fn request(dir: &Path, server: &str) -> Request {
    Request {
        dir: dir.to_owned(),
        profile: Profile::HostAgent,
        only: None,
        force: false,
        maxmind_key: None,
        db_ip_url: format!("{server}/dbip-%s-%s.gz"),
        maxmind_url: format!("{server}/maxmind?edition_id=%s&license_key=%s"),
        today: Month {
            year: 2026,
            month: 6,
        },
        proxy: None,
        no_proxy: None,
    }
}

/// The names and contents below `geoip/`, a leftover temporary file included.
fn files(dir: &Path) -> BTreeMap<String, String> {
    let Ok(entries) = fs::read_dir(dir.join("geoip")) else {
        return BTreeMap::new();
    };
    entries
        .map(|entry| {
            let entry = entry.unwrap();
            let name = format!("geoip/{}", entry.file_name().to_str().unwrap());
            (name, fs::read_to_string(entry.path()).unwrap())
        })
        .collect()
}

#[test]
fn the_maxmind_address_names_the_edition_once() {
    assert_eq!(
        fill(MAXMIND_URL, Database::COUNTRY.maxmind, "k"),
        "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country&license_key=k&suffix=tar.gz"
    );
}

#[tokio::test]
async fn run_refuses_a_component_it_does_not_hold_before_any_download() {
    let dir = TempDir::new().unwrap();
    let database = country_database();
    let server = Server::start([("/dbip-country-2026-06.gz".into(), ok(gzip(&database)))]).await;
    let mut request = request(dir.path(), &server.url());
    for (only, unknown) in [("crs", "crs"), ("geoip-country, Malware ", "malware")] {
        request.only = Some(only.into());
        let error = run(&request).await.unwrap_err();
        assert!(matches!(&error, FetchError::UnknownComponent(name) if name == unknown));
    }
    assert!(server.requests().is_empty());

    request.only = Some(" GeoIP , geoip-country,".into());
    let report = run(&request).await.unwrap();
    let path = dir.path().join("geoip/country.mmdb");
    let expected = Component {
        name: "geoip/country.mmdb",
        path: path.clone(),
        written_bytes: database.len() as u64,
    };
    assert_eq!(report.components, [expected]);
    // The service reads the file, so it gets the mode of any new file, not the private one of a temporary file.
    let plain = fs::File::create(dir.path().join("plain")).unwrap();
    assert_eq!(
        fs::metadata(path).unwrap().permissions(),
        plain.metadata().unwrap().permissions()
    );
}

#[test]
fn a_download_that_is_not_whole_leaves_the_file_in_use() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("country.mmdb");
    fs::write(&path, "old").unwrap();

    let damaged = |mut body: Vec<u8>| {
        let checksum = body.len() - 8;
        body[checksum] ^= 1;
        body
    };
    let cut = |mut body: Vec<u8>| {
        body.truncate(body.len() - 4);
        body
    };
    let member = |kind, data: &[u8]| entry("db/GeoLite2-Country.mmdb", kind, data);
    let tar_gz = |body: Vec<u8>| Download::TarGz {
        archive: body.into(),
        member: "GeoLite2-Country.mmdb".into(),
    };
    let whole = gzip(&tar(&[
        member(b'0', b"new"),
        entry("db/README", b'0', b"x"),
    ]));
    let mut bad_header = tar(&[member(b'0', b"new")]);
    bad_header[0] ^= 1;
    let mut short_member = member(b'0', &[7; 600]);
    short_member.truncate(700);

    let cases = [
        ("cut gzip", Download::Gzip(cut(gzip(b"new")).into())),
        (
            "gzip checksum",
            Download::Gzip(damaged(gzip(b"new")).into()),
        ),
        (
            "trailing bytes",
            Download::Gzip([gzip(b"new"), b"junk".to_vec()].concat().into()),
        ),
        ("empty database", Download::Gzip(gzip(b"").into())),
        ("archive checksum", tar_gz(damaged(whole.clone()))),
        ("cut archive", tar_gz(cut(whole))),
        ("tar header", tar_gz(gzip(&bad_header))),
        ("short member", tar_gz(gzip(&short_member))),
        ("empty member", tar_gz(gzip(&tar(&[member(b'0', b"")])))),
        (
            "a link and a directory",
            tar_gz(gzip(&tar(&[member(b'2', b""), member(b'5', b"")]))),
        ),
    ];
    for (name, download) in &cases {
        let result = replace(&path, download, any_file);
        assert!(
            matches!(result, Err(FetchError::Content(_))),
            "{name}: {result:?}"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "old", "{name}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "{name}");
    }
}

#[test]
fn only_a_regular_file_of_the_name_is_taken_and_never_where_its_name_points() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("country.mmdb");
    let entries = [
        entry("PaxHeaders/GeoLite2-Country.mmdb", b'x', b"pax"),
        entry("GeoLite2-Country.mmdb", b'2', b""),
        entry("../../outside/GeoLite2-Country.mmdb", b'0', b"data"),
    ];
    let download = Download::TarGz {
        archive: gzip(&tar(&entries)).into(),
        member: "GeoLite2-Country.mmdb".into(),
    };
    assert_eq!(replace(&path, &download, any_file).unwrap(), 4);
    assert_eq!(fs::read_to_string(&path).unwrap(), "data");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn a_directory_that_cannot_hold_the_file_is_a_write_error() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("missing/country.mmdb");
    let result = replace(&path, &Download::Gzip(gzip(b"new").into()), any_file);
    assert!(matches!(result, Err(FetchError::Write { .. })));
}

#[test]
fn what_is_at_the_temporary_name_is_removed_and_never_written_through() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("country.mmdb");
    let elsewhere = dir.path().join("elsewhere");
    fs::write(&elsewhere, "kept").unwrap();
    let download = Download::Gzip(gzip(b"new").into());

    symlink(&elsewhere, staged_name(&path)).unwrap();
    assert_eq!(replace(&path, &download, any_file).unwrap(), 3);
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "kept");
    assert!(!path.is_symlink());

    // What a killed download leaves, under the process id this one has again.
    fs::write(staged_name(&path), "half").unwrap();
    assert_eq!(replace(&path, &download, any_file).unwrap(), 3);
    assert_eq!(fs::read_to_string(&path).unwrap(), "new");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[tokio::test]
async fn a_download_that_is_no_country_database_leaves_the_one_in_use() {
    let dir = TempDir::new().unwrap();
    let in_use = dir.path().join("geoip/country.mmdb");
    fs::create_dir_all(dir.path().join("geoip")).unwrap();
    fs::write(&in_use, "old").unwrap();

    let written = |database: Mmdb| {
        let path = dir.path().join("built");
        database.write(&path);
        fs::read(&path).unwrap()
    };
    let other_type = Mmdb::new("GeoLite2-ASN", 6).country("1.2.0.0/16", "ID");
    let damaged = Mmdb::new("DBIP-Country-Lite", 6)
        .country("1.2.0.0/16", "ID")
        .cycle("128.0.0.0/1");
    let bodies = [b"<html>".to_vec(), written(other_type), written(damaged)];
    for body in bodies {
        let server = Server::start([("/dbip-country-2026-06.gz".into(), ok(gzip(&body)))]).await;
        let mut request = request(dir.path(), &server.url());
        request.force = true;
        let result = run(&request).await;
        assert!(matches!(result, Err(FetchError::Content(_))), "{result:?}");
        assert_eq!(
            files(dir.path()),
            BTreeMap::from([("geoip/country.mmdb".into(), "old".into())])
        );
    }
}

#[tokio::test]
async fn an_address_that_never_answers_leaves_the_next_one_its_turn() {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let full = socket.listen(0).unwrap();
    let silent = full.local_addr().unwrap();
    // Fills the queue: Linux then drops further connection requests without an answer.
    let _queued = TcpStream::connect(silent).await.unwrap();
    let wait = Duration::from_millis(200);
    let alone = connect([silent].into_iter(), wait).await;
    assert_eq!(alone.unwrap_err().kind(), std::io::ErrorKind::TimedOut);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let next = listener.local_addr().unwrap();
    let stream = connect([silent, next].into_iter(), wait).await.unwrap();
    assert_eq!(stream.peer_addr().unwrap(), next);
}

#[test]
fn unpacking_stops_at_the_limit() {
    let plain = Download::Gzip(gzip(&[0; 100]).into());
    // The wanted member is small: what follows it counts too.
    let entries = [entry("a.mmdb", b'0', b"x"), entry("big", b'0', &[0; 4096])];
    let archive = Download::TarGz {
        archive: gzip(&tar(&entries)).into(),
        member: "a.mmdb".into(),
    };
    for (download, limit) in [(plain, 99), (archive, 2048)] {
        let result = unpack(&download, limit, &mut Vec::new());
        assert!(
            matches!(&result, Err(UnpackError::Content(reason)) if reason.contains("size limit")),
            "{result:?}"
        );
    }
}

fn reason(result: Result<impl std::fmt::Debug, FetchError>) -> String {
    match result.unwrap_err() {
        FetchError::Download { reason, .. } => reason,
        other => panic!("{other}"),
    }
}

#[tokio::test]
async fn a_body_past_the_limit_is_refused() {
    let server = Server::start([("/db".into(), ok(vec![0; 100]))]).await;
    let limits = Limits {
        body: 99,
        ..Limits::DEFAULT
    };
    let client = Client::system(limits);
    let result = client.get(&format!("{}/db", server.url())).await;
    assert_eq!(reason(result), "read the body: length limit exceeded");
}

#[tokio::test]
async fn a_silent_server_times_out() {
    // Connections queue on a listener nobody accepts from.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/db", listener.local_addr().unwrap());
    let wait = Duration::from_millis(100);
    let client = Client::system(Limits {
        probe: wait,
        download: wait,
        ..Limits::DEFAULT
    });
    assert_eq!(reason(client.head(&url).await), "timed out");
    assert_eq!(reason(client.get(&url).await), "timed out");
}

#[tokio::test]
async fn redirects_are_followed_a_few_times() {
    let other = Server::start([("/file?sig=1".into(), ok("data"))]).await;
    let server = Server::start([
        ("/a/start".into(), moved("next")),
        ("/a/next".into(), moved("/b")),
        ("/b".into(), moved(format!("{}/file?sig=1", other.url()))),
        ("/loop".into(), moved("/loop")),
        ("/nowhere".into(), status(302)),
    ])
    .await;
    let client = Client::system(Limits::DEFAULT);
    let get = async |path: &str| client.get(&format!("{}{path}", server.url())).await;
    let (status, body) = get("/a/start").await.unwrap();
    assert_eq!((status.as_u16(), &body[..]), (200, &b"data"[..]));
    assert_eq!(get("/nowhere").await.unwrap().0.as_u16(), 302);
    assert_eq!(reason(get("/loop").await), "too many redirects");
}

#[test]
fn a_redirect_never_leaves_https() {
    let from: Uri = "https://one.example/a/b?key=1".parse().unwrap();
    for (location, target) in [
        ("https://two.example/x?s=1", "https://two.example/x?s=1"),
        ("//two.example/x", "https://two.example/x"),
        ("/x", "https://one.example/x"),
        ("x?u=http://y", "https://one.example/a/x?u=http://y"),
    ] {
        assert_eq!(redirect_target(&from, location).unwrap(), target);
    }
    for location in [
        "http://two.example/x",
        "HTTP://one.example/a/b",
        "ftp://two.example/x",
    ] {
        assert!(redirect_target(&from, location).is_err(), "{location}");
    }
}

#[tokio::test]
async fn an_error_never_holds_the_licence_key() {
    let dir = TempDir::new().unwrap();
    let server = Server::start([(
        "/maxmind?edition_id=GeoLite2-Country&license_key=SECRET".into(),
        status(401),
    )])
    .await;
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr();
    let closed = format!("http://{}", closed.unwrap());
    let looping = Server::start([("/x?k=SECRET".into(), moved("ftp://h/?k=SECRET"))]).await;
    for (url, key) in [
        (server.url(), "SECRET"),
        (closed, "SECRET"),
        (server.url(), "SECRET KEY"),
    ] {
        let mut request = request(dir.path(), &url);
        request.maxmind_key = Some(key.into());
        let error = run(&request).await.unwrap_err();
        assert!(
            !format!("{error} {error:?}").contains("SECRET"),
            "{error:?}"
        );
    }
    let client = Client::system(Limits::DEFAULT);
    let error = client.get(&format!("{}/x?k=SECRET", looping.url())).await;
    assert!(!format!("{error:?}").contains("SECRET"), "{error:?}");
}

#[tokio::test]
#[expect(deprecated)] // ring, as in the client
async fn https_checks_the_certificate() {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let certificate = issued.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der());
    let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], PrivateKeyDer::Pkcs8(key))
        .unwrap();
    let tls = TlsAcceptor::from(Arc::new(config));
    let server = Server::start_with([("/db".into(), ok("data"))], Some(tls)).await;
    let url = format!("https://localhost:{}/db", server.address.port());

    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let trusting = Client::trusting(roots, Limits::DEFAULT);
    assert_eq!(&trusting.get(&url).await.unwrap().1[..], b"data");

    let result = Client::system(Limits::DEFAULT).get(&url).await;
    assert!(reason(result).contains("certificate"));
}
