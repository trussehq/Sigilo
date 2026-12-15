//! The signed webhook between a Sigilo service and its host (spec/06 §6.7): the host decides who may contact whom
//! and how many tokens each user gets, and asks the services to remove users, with the same signature in both directions.

use std::time::Duration;

use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::Value;
use sha2::Sha256;

/// How far a signature's time may be from ours, in seconds.
pub const SKEW: u64 = 300;

fn mac(key: &[u8], at: u64, body: &[u8]) -> Option<Hmac<Sha256>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
    mac.update(format!("{at}.").as_bytes());
    mac.update(body);
    Some(mac)
}

/// The `Sigilo-Signature` header: `t=<unix seconds>,v1=<hex HMAC-SHA256 over "t.<body>">`.
pub fn sign(key: &[u8], at: u64, body: &[u8]) -> String {
    let tag = mac(key, at, body).expect("HMAC takes any key length").finalize().into_bytes();
    let hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
    format!("t={at},v1={hex}")
}

/// Checks a `Sigilo-Signature` header against the body, at time `now`.
pub fn verify(key: &[u8], header: &str, body: &[u8], now: u64) -> Result<(), &'static str> {
    let (mut time, mut tag_hex) = (None, None);
    for part in header.split(',') {
        match part.split_once('=') {
            Some(("t", t)) => time = t.parse::<u64>().ok(),
            Some(("v1", v)) => tag_hex = Some(v),
            _ => {}
        }
    }
    let (time, tag_hex) = time.zip(tag_hex).ok_or("malformed signature")?;
    if now.abs_diff(time) > SKEW {
        return Err("the signature is too old");
    }
    let tag: Vec<u8> = (0..tag_hex.len() / 2)
        .map(|i| u8::from_str_radix(tag_hex.get(2 * i..2 * i + 2).unwrap_or("zz"), 16))
        .collect::<Result<_, _>>()
        .map_err(|_| "malformed signature")?;
    mac(key, time, body).ok_or("no key")?.verify_slice(&tag).map_err(|_| "wrong signature")
}

/// What the host answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub struct Answer {
    #[serde(default)]
    pub allow: bool,
    /// For `issue_tokens`: how many tokens per period this user gets, instead of the configured number.
    pub quota: Option<u32>,
}

/// The host's policy URL, and the key it shares with us.
pub struct Webhook {
    http: reqwest::Client,
    url: String,
    key: Vec<u8>,
    timeout: Duration,
}

impl Webhook {
    pub fn new(url: &str, key: Vec<u8>, timeout: Duration) -> Self {
        Self { http: reqwest::Client::new(), url: url.into(), key, timeout }
    }

    /// Asks the host. Anything but a clean 200 with an answer, a timeout included, is a no (spec/06 §6.7).
    pub async fn ask(&self, body: &Value) -> Answer {
        let bytes = body.to_string().into_bytes();
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let request = self
            .http
            .post(&self.url)
            .timeout(self.timeout)
            .header("sigilo-signature", sign(&self.key, at, &bytes))
            .header("content-type", "application/json")
            .body(bytes);
        let Ok(response) = request.send().await else { return Answer::default() };
        if !response.status().is_success() {
            return Answer::default();
        }
        response.json().await.unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_holds_only_for_its_key_body_and_time() {
        let header = sign(b"key", 1000, b"body");
        assert_eq!(verify(b"key", &header, b"body", 1000), Ok(()));
        assert_eq!(verify(b"key", &header, b"body", 1000 + SKEW), Ok(()));
        assert!(verify(b"key", &header, b"body", 1000 + SKEW + 1).is_err());
        assert!(verify(b"other", &header, b"body", 1000).is_err());
        assert!(verify(b"key", &header, b"bodY", 1000).is_err());
        assert!(verify(b"key", "t=1000", b"body", 1000).is_err());
        assert!(verify(b"key", "t=1000,v1=zz", b"body", 1000).is_err());
    }
}
