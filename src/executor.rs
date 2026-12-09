use std::net::IpAddr;
use std::time::Duration;

use monty::{MontyRun, RunProgress};
use monty_types::{CompileOptions, MontyObject, PrintWriter, ResourceLimits, ResourceTracker};

pub const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;

#[derive(thiserror::Error, Debug)]
pub enum ExecError {
    #[error("execution failed: {0}")]
    Runtime(String),
    #[error("not a valid public http(s) URL")]
    NotAUrl,
}

/// DNS resolver that only returns globally routable addresses.
///
/// Installed on the shared [`reqwest::Client`] so the addresses actually
/// connected to are the ones checked for publicness at resolution time.
/// This closes the DNS-rebinding gap between [`validate_public_url`] and
/// the connection, and also covers auto-followed redirects.
#[derive(Clone, Default)]
pub struct PublicResolver;

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|addr| is_public_ip(addr.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "host has no public addresses",
                )
                .into());
            }
            let boxed: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(boxed)
        })
    }
}

/// Reads a response body in chunks, failing as soon as it would exceed
/// [`MAX_RESPONSE_BYTES`] instead of buffering an unbounded response.
pub async fn read_body_capped(resp: reqwest::Response) -> Result<Vec<u8>, ExecError> {
    let mut resp = resp;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                    return Err(ExecError::Runtime("response too large".into()));
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(buf),
            Err(e) => return Err(ExecError::Runtime(format!("read failed: {e}"))),
        }
    }
}

pub async fn run_code(code: &str, client: &reqwest::Client) -> Result<MontyObject, ExecError> {
    let runner = MontyRun::new(
        code.to_owned(),
        "snippet.py",
        vec!["fetch_data".to_owned(), "html_select".to_owned()],
        CompileOptions::default(),
    )
    .map_err(|e| ExecError::Runtime(e.to_string()))?;

    let limits = ResourceLimits {
        max_feed_duration: Some(Duration::from_secs(15)),
        max_turn_duration: Some(Duration::from_secs(15)),
        max_total_sleep: Some(Duration::from_secs(30)),
        max_memory: Some(64 * 1024 * 1024),
        ..ResourceLimits::default()
    };
    let max_suspensions = limits.max_suspensions;

    // Placeholders only — sandboxed code can't do anything except suspend and ask us.
    let fetch = MontyObject::function("fetch_data".to_owned(), None);
    let select = MontyObject::function("html_select".to_owned(), None);

    let mut progress = runner
        .start(
            vec![fetch, select],
            ResourceTracker::new(limits),
            PrintWriter::Disabled,
        )
        .map_err(|e| ExecError::Runtime(e.to_string()))?;

    let mut suspensions = 0usize;
    loop {
        progress = match progress {
            RunProgress::Complete(value) => return Ok(value),
            RunProgress::FunctionCall(call) => {
                // monty only stores max_suspensions; the host must enforce it.
                suspensions += 1;
                if suspensions > max_suspensions {
                    return Err(ExecError::Runtime("too many host calls".into()));
                }
                let arg = |i: usize| {
                    call.args
                        .arg(i)
                        .and_then(|o| o.as_str())
                        .unwrap_or_default()
                        .to_owned()
                };
                let result = match call.function_name.as_str() {
                    "fetch_data" => fetch_data(client, &arg(0)).await?,
                    "html_select" => {
                        let attr = call.args.arg(2).and_then(|o| o.as_str());
                        html_select(&arg(0), &arg(1), attr)
                    }
                    _ => return Err(ExecError::Runtime("unknown host fn".into())),
                };
                call.resume(result, PrintWriter::Disabled)
                    .map_err(|e| ExecError::Runtime(e.to_string()))?
            }
            other => {
                return Err(ExecError::Runtime(format!(
                    "unsupported suspension: {other:?}"
                )));
            }
        };
    }
}

async fn fetch_data(client: &reqwest::Client, url: &str) -> Result<MontyObject, ExecError> {
    validate_public_url(url).await?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| ExecError::Runtime(format!("fetch failed: {e}")))?;
    let status = resp.status();
    if !status.is_success() {
        return Ok(MontyObject::string(format!("HTTP {status}")));
    }
    let bytes = read_body_capped(resp).await?;
    Ok(MontyObject::string(
        String::from_utf8_lossy(&bytes).to_string(),
    ))
}

/// `html_select(html, selector)` returns the text of the first match;
/// `html_select(html, selector, attr)` returns that attribute instead
/// (e.g. `"href"`), or `""` when the element lacks it.
fn html_select(html: &str, selector: &str, attr: Option<&str>) -> MontyObject {
    let document = scraper::Html::parse_document(html);
    let missing = MontyObject::string(String::new());
    let Ok(sel) = scraper::Selector::parse(selector) else {
        return missing;
    };
    let Some(el) = document.select(&sel).next() else {
        return missing;
    };
    match attr {
        Some(attr) => MontyObject::string(el.attr(attr).unwrap_or_default().to_owned()),
        None => MontyObject::string(el.text().collect::<Vec<_>>().join(" ").trim().to_owned()),
    }
}

/// SSRF chokepoint: scheme check + DNS resolution + private-range rejection.
/// Every outbound request in this service goes through here.
pub async fn validate_public_url(url: &str) -> Result<(), ExecError> {
    let parsed = url::Url::parse(url).map_err(|_| ExecError::NotAUrl)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ExecError::NotAUrl);
    }
    let host = parsed.host_str().ok_or(ExecError::NotAUrl)?;

    if let Ok(ip) = host.parse::<IpAddr>() {
        return if is_public_ip(ip) {
            Ok(())
        } else {
            Err(ExecError::NotAUrl)
        };
    }

    let port = parsed.port_or_known_default().unwrap_or(80);
    let addrs: Vec<IpAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| ExecError::NotAUrl)?
        .map(|a| a.ip())
        .collect();

    if addrs.is_empty() || !addrs.iter().all(|ip| is_public_ip(*ip)) {
        return Err(ExecError::NotAUrl);
    }
    Ok(())
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_loopback()
                && !ip.is_private()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_unspecified()
        }
        IpAddr::V6(ip) => {
            !ip.is_loopback()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
                && !ip.is_multicast()
                && !ip.is_unspecified()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> reqwest::Client {
        reqwest::Client::builder()
            .dns_resolver(PublicResolver)
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn final_expression_is_the_result() {
        let value = run_code("x = 1\nx + 1", &client()).await.unwrap();
        assert_eq!(value.as_ref().as_int(), Some(2));
    }

    #[tokio::test]
    async fn main_pattern_works_when_called() {
        let code = "def main():\n    return \"https://example.com\"\n\nmain()\n";
        let value = run_code(code, &client()).await.unwrap();
        assert_eq!(value.as_ref().as_str(), Some("https://example.com"));
    }

    #[tokio::test]
    async fn bare_def_is_not_a_url() {
        // defining main() without calling it must not yield the URL string
        let code = "def main():\n    return \"https://example.com\"\n";
        if let Ok(value) = run_code(code, &client()).await {
            assert_ne!(value.as_ref().as_str(), Some("https://example.com"));
        }
    }

    #[tokio::test]
    async fn loopback_fetch_is_blocked() {
        let err = run_code("fetch_data(\"http://127.0.0.1/\")", &client())
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::NotAUrl));
    }

    #[tokio::test]
    async fn host_functions_are_injected() {
        // fetch_data/html_select exist as names even without network access
        let value = run_code("fetch_data.__name__ if hasattr(fetch_data, '__name__') else 'fn'", &client()).await;
        assert!(value.is_ok());
    }

    #[tokio::test]
    async fn html_select_text_and_attr() {
        let code = concat!(
            "html = '<a class=\"dl\" href=\"https://example.com/file.zip\">Get it</a>'\n",
            "text = html_select(html, 'a.dl')\n",
            "href = html_select(html, 'a.dl', 'href')\n",
            "missing = html_select(html, 'a.dl', 'title')\n",
            "[text, href, missing]",
        );
        let value = run_code(code, &client()).await.unwrap();
        let items = value.as_ref().items().unwrap();
        assert_eq!(items[0].as_str(), Some("Get it"));
        assert_eq!(items[1].as_str(), Some("https://example.com/file.zip"));
        assert_eq!(items[2].as_str(), Some(""));
    }
}
