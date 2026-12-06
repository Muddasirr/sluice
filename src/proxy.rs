//! Forwarding requests to upstream services.

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, Uri, header, uri::Authority, uri::Scheme};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use std::sync::Arc;
use std::time::Duration;

pub type HttpClient = Client<HttpConnector, Body>;

/// A pooled HTTP/1.1 client shared by every request.
pub fn client() -> HttpClient {
    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    connector.set_connect_timeout(Some(Duration::from_secs(2)));
    Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(256)
        .build(connector)
}

/// A route ready to serve: the upstream URL is parsed once, at load time.
#[derive(Debug)]
pub struct Route {
    pub prefix: Arc<str>,
    pub scheme: Scheme,
    pub authority: Authority,
    pub strip_prefix: bool,
    pub timeout: Duration,
}

impl Route {
    /// Whether this route serves `path`, matching whole path segments.
    pub fn matches(&self, path: &str) -> bool {
        let p = &*self.prefix;
        p == "/"
            || path == p
            || (path.starts_with(p) && path.as_bytes().get(p.len()) == Some(&b'/'))
    }

    /// The URI to send upstream for a client request URI.
    pub fn upstream_uri(&self, uri: &Uri) -> Result<Uri, axum::http::Error> {
        let mut path = uri.path();
        if self.strip_prefix && &*self.prefix != "/" {
            path = &path[self.prefix.len()..];
        }
        let path = if path.is_empty() { "/" } else { path };
        let pq = match uri.query() {
            Some(q) => format!("{path}?{q}"),
            None => path.to_string(),
        };
        Uri::builder()
            .scheme(self.scheme.clone())
            .authority(self.authority.clone())
            .path_and_query(pq)
            .build()
    }
}

/// Removes headers that describe one connection, not the message. They must
/// not be forwarded (RFC 9110, section 7.6.1), and that includes every header
/// named in `Connection`.
pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in listed {
        headers.remove(name);
    }
    for name in [
        header::CONNECTION,
        HeaderName::from_static("keep-alive"),
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn route(prefix: &str, strip: bool) -> Route {
        Route {
            prefix: prefix.into(),
            scheme: Scheme::HTTP,
            authority: Authority::from_static("orders:8080"),
            strip_prefix: strip,
            timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn matches_whole_segments() {
        let r = route("/orders", false);
        assert!(r.matches("/orders"));
        assert!(r.matches("/orders/7"));
        assert!(!r.matches("/ordersx"));
        assert!(!r.matches("/order"));
        assert!(route("/", false).matches("/anything"));
    }

    #[test]
    fn builds_upstream_uris() {
        let uri: Uri = "/orders/7?expand=items".parse().unwrap();
        assert_eq!(
            route("/orders", false).upstream_uri(&uri).unwrap(),
            "http://orders:8080/orders/7?expand=items"
        );
        assert_eq!(
            route("/orders", true).upstream_uri(&uri).unwrap(),
            "http://orders:8080/7?expand=items"
        );
        assert_eq!(
            route("/orders", true)
                .upstream_uri(&"/orders".parse().unwrap())
                .unwrap(),
            "http://orders:8080/"
        );
    }

    #[test]
    fn strips_hop_by_hop_headers() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, x-secret-hop"),
        );
        h.insert("x-secret-hop", HeaderValue::from_static("1"));
        h.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        h.insert("x-keep", HeaderValue::from_static("1"));
        strip_hop_by_hop(&mut h);
        assert_eq!(h.len(), 1);
        assert!(h.contains_key("x-keep"));
    }
}
