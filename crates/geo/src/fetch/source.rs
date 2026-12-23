//! The two providers: which address to ask, and what their answers mean.

use hyper::StatusCode;

use super::{
    FetchError, Request,
    archive::Download,
    http::{Client, failed},
};

/// One database, its file and what each provider calls it.
pub(super) struct Database {
    pub component: &'static str,
    pub file: &'static str,
    pub db_ip: &'static str,
    pub maxmind: &'static str,
}

impl Database {
    pub const COUNTRY: Self = Self {
        component: "geoip/country.mmdb",
        file: "country.mmdb",
        db_ip: "country",
        maxmind: "GeoLite2-Country",
    };
}

/// From MaxMind when there is a licence key, from DB-IP without one.
pub(super) async fn download(
    client: &Client,
    request: &Request,
    database: &Database,
) -> Result<Download, FetchError> {
    match request.maxmind_key.as_deref().filter(|key| !key.is_empty()) {
        Some(key) => maxmind(client, request, database, key).await,
        None => db_ip(client, request, database).await,
    }
}

async fn db_ip(
    client: &Client,
    request: &Request,
    database: &Database,
) -> Result<Download, FetchError> {
    let url_of = |month: String| fill(&request.db_ip_url, database.db_ip, &month);
    let mut unreachable = None;
    // The file of a month appears some days into it, so the month before is asked too.
    for month in [request.today, request.today.previous()] {
        let url = url_of(month.to_string());
        match client.head(&url).await {
            Ok(StatusCode::OK) => {
                return match client.get(&url).await? {
                    (StatusCode::OK, body) => Ok(Download::Gzip(body)),
                    (status, _) => Err(failed(&url, format!("HTTP {}", status.as_u16()))),
                };
            }
            Ok(status) => tracing::debug!(%month, %status, "no database of this month"),
            Err(error) => {
                tracing::debug!(%month, %error, "no database of this month");
                unreachable = Some(error);
            }
        }
    }
    let mut reason = "no accessible URL found for current/previous month".to_owned();
    // Why no answer came, such as a proxy setting that cannot be used.
    if let Some(FetchError::Download { reason: cause, .. }) = unreachable {
        reason = format!("{reason}: {cause}");
    }
    Err(failed(&url_of(request.today.to_string()), reason))
}

async fn maxmind(
    client: &Client,
    request: &Request,
    database: &Database,
    key: &str,
) -> Result<Download, FetchError> {
    let url = fill(&request.maxmind_url, database.maxmind, key);
    let (status, body) = client.get(&url).await?;
    match status.as_u16() {
        200 => Ok(Download::TarGz {
            archive: body,
            member: format!("{}.mmdb", database.maxmind),
        }),
        code @ (401 | 403) => Err(failed(
            &url,
            format!("HTTP {code} \u{2014} invalid MaxMind license key"),
        )),
        code => Err(failed(&url, format!("HTTP {code}"))),
    }
}

/// Puts two values in the places of the two `%s` of an address template.
pub(super) fn fill(template: &str, first: &str, second: &str) -> String {
    template.replacen("%s", first, 1).replacen("%s", second, 1)
}
