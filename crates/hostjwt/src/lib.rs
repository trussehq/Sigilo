//! The host's JWT, as the directory and the token issuer check it (spec/06 §6.1, spec/07 §7.3).

use jsonwebtoken::{jwk::JwkSet, Algorithm, DecodingKey, Validation};
use serde::Deserialize;

#[derive(Deserialize)]
struct Claims {
    sub: String,
    auth_time: Option<u64>,
    amr: Option<Vec<String>>,
}

/// Who the JWT says the caller is.
pub struct Authed {
    pub subject: String,
    pub auth_time: Option<u64>,
    pub amr: Vec<String>,
}

/// Checks the signature against the host's keys, the audience, the issuer if one is configured, and the expiry.
///
/// shortcut: the keys are given once; OIDC discovery and refresh come later.
pub fn verify(jwks: &JwkSet, audience: &str, issuer: Option<&str>, token: &str) -> Option<Authed> {
    let header = jsonwebtoken::decode_header(token).ok()?;
    // The algorithm comes from our own list, and the key family has to match it: a token can't pick HS256.
    if !matches!(header.alg, Algorithm::RS256 | Algorithm::PS256 | Algorithm::ES256 | Algorithm::EdDSA) {
        return None;
    }
    let jwk = match &header.kid {
        Some(kid) => jwks.find(kid)?,
        None => (jwks.keys.len() == 1).then(|| &jwks.keys[0])?,
    };
    let mut validation = Validation::new(header.alg);
    validation.set_audience(&[audience]);
    validation.set_required_spec_claims(&["exp", "sub", "aud"]);
    if let Some(issuer) = issuer {
        validation.set_issuer(&[issuer]);
    }
    let claims = jsonwebtoken::decode::<Claims>(token, &DecodingKey::from_jwk(jwk).ok()?, &validation).ok()?.claims;
    Some(Authed { subject: claims.sub, auth_time: claims.auth_time, amr: claims.amr.unwrap_or_default() })
}
