//! The TOML configuration file. Secrets are never in it: the JWT secret is
//! read from the environment variable the file names.

use hyper::Uri;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where the gateway accepts traffic.
    pub listen: SocketAddr,
    /// Where /metrics and /healthz are served; keep it off the public network.
    pub admin_listen: SocketAddr,
    pub auth: AuthConfig,
    pub plans: HashMap<String, PlanConfig>,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// Name of the environment variable that holds the HS256 secret.
    pub secret_env: String,
    pub issuer: Option<String>,
    pub audience: Option<String>,
    #[serde(default = "default_leeway")]
    pub leeway_secs: u64,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanConfig {
    pub rate_per_sec: f64,
    pub burst: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Path prefix, matched on whole segments: /orders matches /orders/7, not /ordersx.
    pub prefix: String,
    /// Base URL of the service, such as http://orders:8080.
    pub upstream: String,
    /// Remove the prefix before forwarding: /orders/7 reaches the upstream as /7.
    #[serde(default)]
    pub strip_prefix: bool,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_leeway() -> u64 {
    30
}

fn default_timeout_ms() -> u64 {
    10_000
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Config> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        Config::parse(&text)
    }

    pub fn parse(text: &str) -> anyhow::Result<Config> {
        let config: Config = toml::from_str(text)?;
        let problems = config.problems();
        if !problems.is_empty() {
            anyhow::bail!("invalid config: {}", problems.join("; "));
        }
        Ok(config)
    }

    /// Every problem with the config, so they can all be fixed at once.
    fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.plans.is_empty() {
            out.push("at least one plan is required".to_string());
        }
        for (name, p) in &self.plans {
            if !(p.rate_per_sec > 0.0 && p.rate_per_sec.is_finite()) {
                out.push(format!("plan {name}: rate_per_sec must be positive"));
            }
            if p.burst == 0 || p.burst > 1_000_000 {
                out.push(format!("plan {name}: burst must be between 1 and 1000000"));
            }
        }
        let mut seen = HashSet::new();
        for r in &self.routes {
            let p = &r.prefix;
            if !p.starts_with('/') || (p.len() > 1 && p.ends_with('/')) {
                out.push(format!(
                    "route {p}: prefix must start with / and not end with /"
                ));
            }
            if !seen.insert(p.as_str()) {
                out.push(format!("route {p}: duplicate prefix"));
            }
            match r.upstream.parse::<Uri>() {
                Ok(u)
                    if u.scheme_str() == Some("http")
                        && u.authority().is_some()
                        && matches!(u.path(), "" | "/")
                        && u.query().is_none() => {}
                _ => out.push(format!(
                    "route {p}: upstream must look like http://host:port with no path"
                )),
            }
            if r.timeout_ms == 0 || r.timeout_ms > 120_000 {
                out.push(format!(
                    "route {p}: timeout_ms must be between 1 and 120000"
                ));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
        listen = "127.0.0.1:8080"
        admin_listen = "127.0.0.1:9091"
        [auth]
        secret_env = "SLUICE_JWT_SECRET"
        [plans.free]
        rate_per_sec = 5
        burst = 10
    "#;

    #[test]
    fn parses_a_valid_file() {
        let c = Config::parse(&format!(
            "{BASE}\n[[routes]]\nprefix = \"/orders\"\nupstream = \"http://orders:8080\"\nstrip_prefix = true"
        ))
        .unwrap();
        assert_eq!(c.routes[0].timeout_ms, 10_000);
        assert!(c.routes[0].strip_prefix);
        assert_eq!(c.auth.leeway_secs, 30);
    }

    #[test]
    fn lists_every_problem() {
        let err = Config::parse(&format!(
            "{BASE}
            [plans.broken]
            rate_per_sec = 0
            burst = 0
            [[routes]]
            prefix = \"orders/\"
            upstream = \"https://x/y\"
            timeout_ms = 0
            [[routes]]
            prefix = \"orders/\"
            upstream = \"http://a:1\""
        ))
        .unwrap_err()
        .to_string();
        for want in [
            "rate_per_sec must be positive",
            "burst must be between",
            "prefix must start with /",
            "duplicate prefix",
            "upstream must look like",
            "timeout_ms must be",
        ] {
            assert!(err.contains(want), "{err} should mention {want}");
        }
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(Config::parse(&format!("{BASE}\nlisten_port = 1")).is_err());
    }
}
