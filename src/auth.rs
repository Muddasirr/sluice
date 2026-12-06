//! Bearer-token authentication: an HS256 JWT that names the tenant and its plan.

use axum::http::{HeaderValue, StatusCode};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, errors::ErrorKind};
use serde::{Deserialize, Serialize};

/// The claims sluice needs. Other claims in the token are ignored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Claims {
    /// The user or service making the call.
    pub sub: String,
    /// The tenant the caller belongs to; rate limits are per tenant.
    pub tenant: String,
    /// The tenant's plan, a key of `[plans]` in the config.
    pub plan: String,
    pub exp: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    Missing,
    Invalid,
    Expired,
    BadTenant,
}

impl AuthError {
    pub fn status(self) -> StatusCode {
        match self {
            AuthError::BadTenant => StatusCode::FORBIDDEN,
            _ => StatusCode::UNAUTHORIZED,
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            AuthError::Missing => "missing bearer token",
            AuthError::Invalid => "invalid token",
            AuthError::Expired => "token expired",
            AuthError::BadTenant => "tenant id is not valid",
        }
    }

    /// A short label for metrics.
    pub fn label(self) -> &'static str {
        match self {
            AuthError::Missing => "missing",
            AuthError::Invalid => "invalid",
            AuthError::Expired => "expired",
            AuthError::BadTenant => "bad_tenant",
        }
    }
}

pub struct Verifier {
    key: DecodingKey,
    validation: Validation,
}

/// HS256 keys shorter than the hash output are easy to brute-force.
pub const MIN_SECRET_BYTES: usize = 32;

impl Verifier {
    pub fn new(
        secret: &[u8],
        issuer: Option<&str>,
        audience: Option<&str>,
        leeway_secs: u64,
    ) -> anyhow::Result<Verifier> {
        if secret.len() < MIN_SECRET_BYTES {
            anyhow::bail!("the JWT secret must be at least {MIN_SECRET_BYTES} bytes");
        }
        // Pin the algorithm: a token cannot pick "none" or another algorithm.
        let mut validation = Validation::new(Algorithm::HS256);
        validation.leeway = leeway_secs;
        validation.set_required_spec_claims(&["exp", "sub"]);
        if let Some(iss) = issuer {
            validation.set_issuer(&[iss]);
        }
        match audience {
            Some(aud) => validation.set_audience(&[aud]),
            None => validation.validate_aud = false,
        }
        Ok(Verifier {
            key: DecodingKey::from_secret(secret)?,
            validation,
        })
    }

    pub fn verify(&self, header: Option<&HeaderValue>) -> Result<Claims, AuthError> {
        let value = header
            .and_then(|h| h.to_str().ok())
            .ok_or(AuthError::Missing)?;
        let token = value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
            .ok_or(AuthError::Missing)?
            .trim();
        let data =
            decode::<Claims>(token, &self.key, &self.validation).map_err(|e| match e.kind() {
                ErrorKind::ExpiredSignature => AuthError::Expired,
                _ => AuthError::Invalid,
            })?;
        if !valid_tenant(&data.claims.tenant) {
            return Err(AuthError::BadTenant);
        }
        Ok(data.claims)
    }
}

/// Tenant ids are 2-63 lowercase letters, digits or dashes, not starting
/// with a dash. They end up in headers, logs and limiter keys, so anything
/// else is refused.
pub fn valid_tenant(id: &str) -> bool {
    let bytes = id.as_bytes();
    (2..=63).contains(&bytes.len())
        && bytes[0] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use std::time::{SystemTime, UNIX_EPOCH};

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn token(claims: &serde_json::Value, secret: &[u8], alg: Algorithm) -> HeaderValue {
        let t = encode(
            &Header::new(alg),
            claims,
            &EncodingKey::from_secret(secret).unwrap(),
        )
        .unwrap();
        HeaderValue::from_str(&format!("Bearer {t}")).unwrap()
    }

    fn claims(tenant: &str, exp: u64) -> serde_json::Value {
        serde_json::json!({"sub": "u1", "tenant": tenant, "plan": "free", "exp": exp, "iss": "codet", "aud": "api"})
    }

    fn verifier() -> Verifier {
        Verifier::new(SECRET, Some("codet"), Some("api"), 0).unwrap()
    }

    #[test]
    fn accepts_a_valid_token() {
        let c = verifier()
            .verify(Some(&token(
                &claims("acme", now() + 60),
                SECRET,
                Algorithm::HS256,
            )))
            .unwrap();
        assert_eq!((c.tenant.as_str(), c.plan.as_str()), ("acme", "free"));
    }

    #[test]
    fn rejects_bad_tokens() {
        let v = verifier();
        let fresh = now() + 60;
        assert_eq!(v.verify(None), Err(AuthError::Missing));
        assert_eq!(
            v.verify(Some(&HeaderValue::from_static("Basic abc"))),
            Err(AuthError::Missing)
        );
        assert_eq!(
            v.verify(Some(&HeaderValue::from_static("Bearer not.a.jwt"))),
            Err(AuthError::Invalid)
        );
        let other_key = b"another-secret-another-secret-xx";
        assert_eq!(
            v.verify(Some(&token(
                &claims("acme", fresh),
                other_key,
                Algorithm::HS256
            ))),
            Err(AuthError::Invalid)
        );
        assert_eq!(
            v.verify(Some(&token(
                &claims("acme", fresh),
                SECRET,
                Algorithm::HS512
            ))),
            Err(AuthError::Invalid),
            "a token must not choose its own algorithm"
        );
        assert_eq!(
            v.verify(Some(&token(
                &claims("acme", now() - 120),
                SECRET,
                Algorithm::HS256
            ))),
            Err(AuthError::Expired)
        );
        let mut wrong_aud = claims("acme", fresh);
        wrong_aud["aud"] = "billing".into();
        assert_eq!(
            v.verify(Some(&token(&wrong_aud, SECRET, Algorithm::HS256))),
            Err(AuthError::Invalid)
        );
        assert_eq!(
            v.verify(Some(&token(
                &claims("Acme Corp", fresh),
                SECRET,
                Algorithm::HS256
            ))),
            Err(AuthError::BadTenant)
        );
    }

    #[test]
    fn short_secrets_are_refused() {
        assert!(Verifier::new(b"short", None, None, 0).is_err());
    }

    #[test]
    fn tenant_ids() {
        for ok in ["acme", "a1", "acme-eu-2"] {
            assert!(valid_tenant(ok), "{ok}");
        }
        for bad in [
            "a",
            "-acme",
            "Acme",
            "acme corp",
            "acme_1",
            "ácme",
            &"a".repeat(64),
        ] {
            assert!(!valid_tenant(bad), "{bad}");
        }
    }
}
