//! Mints a test token: cargo run --example token -- <tenant> <plan> [ttl_secs]
//! The secret comes from SLUICE_JWT_SECRET, the same variable the gateway reads.
use jsonwebtoken::{EncodingKey, Header, encode};
use std::time::{SystemTime, UNIX_EPOCH};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (tenant, plan) = match &args[..] {
        [t, p, ..] => (t.as_str(), p.as_str()),
        _ => anyhow::bail!("usage: token <tenant> <plan> [ttl_secs]"),
    };
    let ttl: u64 = args.get(2).map(|s| s.parse()).transpose()?.unwrap_or(3600);
    let secret = std::env::var("SLUICE_JWT_SECRET")?;
    let exp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + ttl;
    let claims = serde_json::json!({
        "sub": "cli", "tenant": tenant, "plan": plan, "exp": exp, "iss": "sluice-demo"
    });
    let key = EncodingKey::from_secret(secret.as_bytes())?;
    println!("{}", encode(&Header::default(), &claims, &key)?);
    Ok(())
}
