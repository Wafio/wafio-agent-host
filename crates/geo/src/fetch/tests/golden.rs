//! Replays the recorded cases.

use std::{collections::BTreeMap, fs};

use serde::Deserialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use wafio_host_golden::{assert_matches, load};

use super::super::{http::USER_AGENT, source::Database, *};
use super::{
    any_file, files, gzip, request,
    server::{Reply, Server, ok, status},
    tar_gz,
};

#[derive(Deserialize)]
struct Golden {
    name: String,
    today: String,
    maxmind_key: Option<String>,
    #[serde(default)]
    force: bool,
    databases: Vec<String>,
    #[serde(default)]
    existing_files: BTreeMap<String, String>,
    server: Option<BTreeMap<String, Served>>,
    expected: Value,
}

#[derive(Deserialize)]
struct Served {
    #[serde(default)]
    status: u16,
    #[serde(default)]
    raw: String,
    gzip_of: Option<String>,
    tar_gz: Option<BTreeMap<String, String>>,
}

impl Served {
    fn reply(self) -> Reply {
        match (self.gzip_of, self.tar_gz) {
            _ if self.status != 0 => status(self.status),
            (Some(data), _) => ok(gzip(data.as_bytes())),
            (_, Some(files)) => ok(tar_gz(&files)),
            _ => ok(self.raw),
        }
    }
}

/// The agent asks for the country database only; the recorded cases also cover the other two.
const DATABASES: [(&str, Database); 3] = [
    ("country", Database::COUNTRY),
    (
        "city",
        Database {
            component: "geoip/city.mmdb",
            file: "city.mmdb",
            db_ip: "city",
            maxmind: "GeoLite2-City",
        },
    ),
    (
        "asn",
        Database {
            component: "geoip/asn.mmdb",
            file: "asn.mmdb",
            db_ip: "asn",
            maxmind: "GeoLite2-ASN",
        },
    ),
];

/// gzip libraries word their errors differently.
fn comparable(reason: &str) -> &str {
    match reason.starts_with("gzip: ") {
        true => "gzip",
        false => reason,
    }
}

#[tokio::test]
async fn golden_fetch() {
    for case in load::<Vec<Golden>>("fetch") {
        let dir = TempDir::new().unwrap();
        for (name, content) in &case.existing_files {
            let path = dir.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
        let replies = case.server.unwrap_or_default();
        let replies = replies
            .into_iter()
            .map(|(path, served)| (path, served.reply()));
        let server = Server::start(replies).await;
        let mut request = request(dir.path(), &server.url());
        let (year, rest) = case.today.split_once('-').unwrap();
        request.today = Month {
            year: year.parse().unwrap(),
            month: rest[..2].parse().unwrap(),
        };
        request.force = case.force;
        request.maxmind_key = case.maxmind_key;

        let client = Client::system(Limits::DEFAULT);
        let mut results = Vec::new();
        for (name, database) in &DATABASES {
            if !case.databases.iter().any(|asked| asked == name) {
                continue;
            }
            results.push(match fetch(&request, database, &client, any_file).await {
                Ok(done) => json!({
                    "component": done.name,
                    "skipped": done.written_bytes == 0,
                    "size": done.written_bytes,
                }),
                Err(error) => {
                    let reason = match &error {
                        FetchError::Download { reason, .. } | FetchError::Content(reason) => reason,
                        other => panic!("{}: {other}", case.name),
                    };
                    json!({
                        "component": database.component,
                        "skipped": false,
                        "size": 0,
                        "error": comparable(reason),
                    })
                }
            });
        }

        let mut expected = case.expected;
        for result in expected["results"].as_array_mut().into_iter().flatten() {
            // A kept file has no written bytes, and an error here names the host, not the provider and database.
            if result["skipped"] == true {
                result["size"] = json!(0);
            }
            if let Some(error) = result["error"].as_str() {
                let reason = error.split_once(": ").map_or(error, |(_, reason)| reason);
                result["error"] = json!(comparable(reason));
            }
        }
        let actual = json!({
            "requests": server.requests(),
            "results": results,
            "files": files(dir.path()),
        });
        assert_matches(&case.name, &expected, &actual);
        let requests = server.requests.lock().unwrap();
        assert!(requests.iter().all(|(_, agent)| agent == USER_AGENT));
    }
}

#[test]
fn golden_fetch_defaults() {
    #[derive(Deserialize)]
    struct Setting {
        name: String,
        expected: String,
    }
    for setting in load::<Vec<Setting>>("fetch_defaults") {
        let actual = match setting.name.as_str() {
            "dbip_url_format" => DB_IP_URL,
            "maxmind_url_format" => MAXMIND_URL,
            "user_agent" => USER_AGENT,
            "directory" => DEFAULT_DIR,
            other => panic!("unknown setting {other}"),
        };
        assert_eq!(actual, setting.expected, "{}", setting.name);
    }
}
