//! The token issuer's HTTP API, from the client's side (spec/07).

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde_json::{json, Value};
use sigilo_proto::token::{challenge_digest, TokenKey, TokenRequest, TokenResponse};
use tls_codec::{Deserialize, Serialize};

use crate::Error;

/// A key the issuer publishes, and when it signs.
#[derive(Clone)]
pub struct IssuerKeyInfo {
    pub key: TokenKey,
    pub not_before: u64,
    pub not_after: u64,
}

/// A connection to the token issuer, with the host's JWT of the user.
pub struct Issuer {
    http: reqwest::Client,
    base: String,
    /// Where `keys()` reads the list from: the issuer itself, or a mirror every user sees alike (spec/07 §7.5).
    key_source: String,
    token: String,
    challenge_digest: [u8; 32],
}

impl Issuer {
    /// `issuer_name` and `origin_name` are the names the issuer and the delivery service are configured with:
    /// together they make the fixed challenge every token answers (spec/07 §7.2).
    pub fn new(base_url: &str, host_token: &str, issuer_name: &str, origin_name: &str) -> Self {
        Self {
            http: reqwest::Client::new(),
            base: base_url.trim_end_matches('/').into(),
            key_source: base_url.trim_end_matches('/').into(),
            token: host_token.into(),
            challenge_digest: challenge_digest(issuer_name, origin_name),
        }
    }

    /// Reads the keys from the directory's mirror (`GET /v0/token-keys` there) instead of from the issuer. The
    /// mirror gives everyone the same list, so tokens the issuer signs with another key won't unblind.
    pub fn with_key_source(mut self, url: &str) -> Self {
        self.key_source = url.trim_end_matches('/').into();
        self
    }

    /// The host's JWT expires: give it the new one.
    pub fn set_token(&mut self, host_token: &str) {
        self.token = host_token.into();
    }

    pub fn challenge_digest(&self) -> [u8; 32] {
        self.challenge_digest
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> Result<Value, Error> {
        let response = request.send().await.map_err(Error::transport)?;
        let status = response.status();
        let answer: Value = response.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            Ok(answer)
        } else {
            let message = answer["error"].as_str().unwrap_or("no reason given").to_string();
            Err(Error::Issuer(status.as_u16(), message))
        }
    }

    /// The keys whose tokens are still good (`GET /v0/token-keys`). The client only ever uses keys it got here.
    pub async fn keys(&self) -> Result<Vec<IssuerKeyInfo>, Error> {
        let answer = self.send(self.http.get(format!("{}/v0/token-keys", self.key_source))).await?;
        answer["keys"]
            .as_array()
            .ok_or_else(|| Error::transport("no keys"))?
            .iter()
            .map(|k| {
                let spki = B64.decode(k["public_key"].as_str().unwrap_or_default()).map_err(Error::transport)?;
                let key = TokenKey::from_spki(&spki).map_err(|e| Error::transport(e.0))?;
                // The ID the issuer names has to be the one the key gives.
                if B64.encode(key.key_id()) != k["token_key_id"].as_str().unwrap_or_default() {
                    return Err(Error::transport("the issuer's key ID isn't the key's"));
                }
                Ok(IssuerKeyInfo {
                    key,
                    not_before: k["not_before"].as_u64().ok_or_else(|| Error::transport("no not_before"))?,
                    not_after: k["not_after"].as_u64().ok_or_else(|| Error::transport("no not_after"))?,
                })
            })
            .collect()
    }

    /// Sends token requests (`POST /v0/tokens`, at most 32) and returns the answers in the same order.
    pub async fn issue(&self, requests: &[TokenRequest]) -> Result<Vec<TokenResponse>, Error> {
        let encoded: Vec<String> =
            requests.iter().map(|r| B64.encode(r.tls_serialize_detached().expect("in-memory serialization"))).collect();
        let request = self
            .http
            .post(format!("{}/v0/tokens", self.base))
            .bearer_auth(&self.token)
            .json(&json!({ "token_requests": encoded }));
        let answer = self.send(request).await?;
        let responses = answer["token_responses"].as_array().ok_or_else(|| Error::transport("no responses"))?;
        if responses.len() != requests.len() {
            return Err(Error::transport("the issuer answered a different number of requests"));
        }
        responses
            .iter()
            .map(|r| {
                let bytes = B64.decode(r.as_str().unwrap_or_default()).map_err(Error::transport)?;
                TokenResponse::tls_deserialize_exact(bytes).map_err(Error::transport)
            })
            .collect()
    }
}
