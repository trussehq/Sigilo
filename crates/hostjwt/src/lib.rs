//! The host's JWT, as the directory and the token issuer check it (spec/06 §6.1, spec/07 §7.3).

use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

use jsonwebtoken::{jwk::JwkSet, Algorithm, DecodingKey, Validation};
use serde::Deserialize;

/// The host's signing keys, which the host rotates: a handle that is read on every request and replaced
/// when a fresh copy arrives.
#[derive(Clone)]
pub struct Jwks(Arc<RwLock<Arc<JwkSet>>>);

impl Jwks {
    pub fn new(keys: JwkSet) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(keys))))
    }

    /// The keys right now.
    pub fn current(&self) -> Arc<JwkSet> {
        self.0.read().expect("nobody panics holding the lock").clone()
    }

    pub fn replace(&self, keys: JwkSet) {
        *self.0.write().expect("nobody panics holding the lock") = Arc::new(keys);
    }

    /// Reads a JWKS from `url`.
    pub async fn fetch(url: &str) -> Result<JwkSet, String> {
        let response = http().get(url).send().await.map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!("{url} answered {}", response.status()));
        }
        response.json().await.map_err(|e| e.to_string())
    }

    /// The `jwks_uri` of the host's OIDC discovery document (`{issuer}/.well-known/openid-configuration`).
    pub async fn discover(issuer: &str) -> Result<String, String> {
        let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
        let response = http().get(&url).send().await.map_err(|e| e.to_string())?;
        let document: serde_json::Value = response.json().await.map_err(|e| e.to_string())?;
        document["jwks_uri"].as_str().map(str::to_string).ok_or_else(|| format!("{url} has no jwks_uri"))
    }

    /// The keys of a running host: from `url`, or if none is given from the `jwks_uri` of `issuer`'s OIDC
    /// discovery document; and read again every `refresh` from then on.
    pub async fn load(url: Option<&str>, issuer: Option<&str>, refresh: Duration) -> Result<Self, String> {
        let url = match (url, issuer) {
            (Some(url), _) => url.to_string(),
            (None, Some(issuer)) => Self::discover(issuer).await?,
            (None, None) => return Err("give the host's JWKS URL or its issuer".into()),
        };
        let keys = Self::new(Self::fetch(&url).await?);
        keys.keep_fresh(url, refresh);
        Ok(keys)
    }

    /// Reads the keys again every `every`, for as long as the process lives. A read that fails keeps the
    /// keys it has. shortcut: a token with a `kid` that isn't here yet waits for the next read.
    pub fn keep_fresh(&self, url: String, every: Duration) {
        let keys = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.tick().await;
            loop {
                tick.tick().await;
                match Jwks::fetch(&url).await {
                    Ok(fresh) if !fresh.keys.is_empty() => keys.replace(fresh),
                    _ => eprintln!("the host's keys couldn't be refreshed"),
                }
            }
        });
    }
}

fn http() -> reqwest::Client {
    reqwest::Client::builder().timeout(Duration::from_secs(10)).build().expect("a client with a timeout")
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::State, routing::get, Json, Router};
    use serde_json::{json, Value};

    fn jwk(kid: &str) -> Value {
        json!({ "kty": "OKP", "crv": "Ed25519", "kid": kid, "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" })
    }

    #[tokio::test]
    async fn the_keys_are_found_by_discovery_and_read_again() {
        let served = Arc::new(RwLock::new(json!({ "keys": [jwk("one")] })));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let discovery = json!({ "jwks_uri": format!("{base}/keys") });
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(move || async move { Json(discovery) }))
            .route(
                "/keys",
                get(|State(keys): State<Arc<RwLock<Value>>>| async move { Json(keys.read().unwrap().clone()) }),
            )
            .with_state(served.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        // Found through the issuer's discovery document, with nothing but the issuer.
        let keys = Jwks::load(None, Some(&base), Duration::from_millis(200)).await.unwrap();
        assert!(keys.current().find("one").is_some());

        // The host rotates its key; the next read picks it up.
        *served.write().unwrap() = json!({ "keys": [jwk("two")] });
        for _ in 0..50 {
            if keys.current().find("two").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(keys.current().find("two").is_some() && keys.current().find("one").is_none());

        // An empty answer, as a broken host would give, doesn't leave it without keys.
        *served.write().unwrap() = json!({ "keys": [] });
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(keys.current().find("two").is_some());

        assert!(Jwks::load(None, None, Duration::from_secs(1)).await.is_err());
    }
}
