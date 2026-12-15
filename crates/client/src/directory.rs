//! The directory's HTTP API, from the client's side (spec/06).

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sigilo_proto::mls::{DeviceCredential, DeviceRevocationTbs, HostRemovalTbs, Revocation};
use tls_codec::{Deserialize, Serialize, VLBytes};

use crate::Error;

/// A connection to the directory, with the host's JWT of the user.
pub struct Directory {
    http: reqwest::Client,
    base: String,
    token: String,
}

/// A device in a user's list, with the key its credential is checked against.
#[derive(Debug, Clone)]
pub struct Listed {
    pub credential: DeviceCredential,
    pub signature_key: Vec<u8>,
}

/// What the directory says about a user. None of it is trusted until it's checked against the identity key
/// the client has pinned.
#[derive(Debug)]
pub struct Contact {
    pub identity_key: Option<Vec<u8>>,
    pub identity_changed_at: Option<u64>,
    pub devices: Vec<Listed>,
    pub revocations: Vec<(DeviceRevocationTbs, Vec<u8>)>,
}

/// A removal the host asked for, signed by the directory (spec/06 §6.8).
#[derive(Debug, Clone)]
pub struct HostRemoval {
    pub n: u64,
    pub removal: HostRemovalTbs,
    pub signature: Vec<u8>,
}

fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode(value: &Value) -> Result<Vec<u8>, Error> {
    let text = value.as_str().ok_or_else(|| Error::transport("the directory's answer isn't what was expected"))?;
    URL_SAFE_NO_PAD.decode(text).map_err(Error::transport)
}

fn tls<T: Deserialize>(value: &Value) -> Result<T, Error> {
    T::tls_deserialize_exact(decode(value)?).map_err(Error::transport)
}

fn key_out(key: &[u8]) -> String {
    encode(&VLBytes::new(key.to_vec()).tls_serialize_detached().expect("in-memory serialization"))
}

impl Directory {
    pub fn new(base_url: &str, host_token: &str) -> Self {
        Self { http: reqwest::Client::new(), base: base_url.trim_end_matches('/').into(), token: host_token.into() }
    }

    /// The host's JWT expires: give it the new one.
    pub fn set_token(&mut self, host_token: &str) {
        self.token = host_token.into();
    }

    async fn send(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<Value, Error> {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.map_err(Error::transport)?;
        let status = response.status();
        let answer: Value = response.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            Ok(answer)
        } else {
            let message = answer["error"].as_str().unwrap_or("no reason given").to_string();
            Err(Error::Directory(status.as_u16(), message))
        }
    }

    /// Registers the host user and returns their `user_id`; the same subject always gets the same one.
    pub async fn register(&self) -> Result<[u8; 16], Error> {
        let answer = self.send(reqwest::Method::POST, "/v0/register", None).await?;
        decode(&answer["user_id"])?.try_into().map_err(|_| Error::transport("a user_id is 16 bytes"))
    }

    /// The `user_id` of a host user (spec/06 §6.4).
    pub async fn lookup(&self, subject: &str) -> Result<[u8; 16], Error> {
        let path = format!("/v0/lookup?subject={}", encode_query(subject));
        let answer = self.send(reqwest::Method::GET, &path, None).await?;
        decode(&answer["user_id"])?.try_into().map_err(|_| Error::transport("a user_id is 16 bytes"))
    }

    /// Sets the user's identity key, or replaces it (which needs a recent login with a second factor).
    pub async fn set_identity(&self, identity_key: &VerifyingKey, replace: bool) -> Result<(), Error> {
        let body = json!({ "identity_key": key_out(identity_key.as_bytes()), "replace": replace });
        self.send(reqwest::Method::PUT, "/v0/me/identity", Some(body)).await.map(drop)
    }

    /// Registers a device, with its credential and signature key (`Device::registration`).
    pub async fn register_device(
        &self,
        registration: &(Vec<u8>, Vec<u8>),
        host_device: Option<&str>,
    ) -> Result<(), Error> {
        let body = json!({
            "credential": encode(&registration.0),
            "device_signature_key": key_out(&registration.1),
            "host_device": host_device,
        });
        self.send(reqwest::Method::POST, "/v0/me/devices", Some(body)).await.map(drop)
    }

    /// Uploads KeyPackages of a device: some one-time ones and a last resort (spec/06 §6.5).
    pub async fn put_key_packages(
        &self,
        device_id: [u8; 16],
        one_time: &[Vec<u8>],
        last_resort: &[u8],
    ) -> Result<(), Error> {
        let body = json!({ "one_time": one_time.iter().map(|k| encode(k)).collect::<Vec<_>>(), "last_resort": encode(last_resort) });
        let path = format!("/v0/me/devices/{}/key-packages", encode(&device_id));
        self.send(reqwest::Method::PUT, &path, Some(body)).await.map(drop)
    }

    /// How many one-time KeyPackages of the device are left to hand out.
    pub async fn key_package_count(&self, device_id: [u8; 16]) -> Result<u64, Error> {
        let path = format!("/v0/me/devices/{}/key-packages/count", encode(&device_id));
        let answer = self.send(reqwest::Method::GET, &path, None).await?;
        answer["count"].as_u64().ok_or_else(|| Error::transport("no count"))
    }

    /// Revokes one of the user's devices with the identity key (spec/01 §1.6).
    pub async fn revoke(
        &self,
        identity: &SigningKey,
        user_id: [u8; 16],
        device_id: [u8; 16],
        at: u64,
    ) -> Result<(), Error> {
        let revocation = Revocation::sign(identity, user_id, device_id, at);
        let tbs = DeviceRevocationTbs { user_id, device_id, revoked_at: at };
        let body = json!({
            "revocation": encode(&tbs.tls_serialize_detached().map_err(Error::mls)?),
            "signature": encode(revocation.signature.as_slice()),
        });
        self.send(reqwest::Method::POST, "/v0/me/revocations", Some(body)).await.map(drop)
    }

    /// The identity key, devices and revocations the directory serves for a user (spec/06 §6.4).
    pub async fn contact(&self, user_id: [u8; 16]) -> Result<Contact, Error> {
        let answer = self.send(reqwest::Method::GET, &format!("/v0/users/{}/devices", encode(&user_id)), None).await?;
        let identity_key = match &answer["identity_key"] {
            Value::Null => None,
            key => Some(tls::<VLBytes>(key)?.as_slice().to_vec()),
        };
        let devices = answer["devices"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|d| {
                let credential =
                    DeviceCredential::tls_deserialize_exact(decode(&d["credential"])?).map_err(Error::transport)?;
                let signature_key = tls::<VLBytes>(&d["device_signature_key"])?.as_slice().to_vec();
                Ok(Listed { credential, signature_key })
            })
            .collect::<Result<_, Error>>()?;
        let revocations = answer["revocations"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| Ok((tls::<DeviceRevocationTbs>(&r["revocation"])?, decode(&r["signature"])?)))
            .collect::<Result<_, Error>>()?;
        Ok(Contact { identity_key, identity_changed_at: answer["identity_changed_at"].as_u64(), devices, revocations })
    }

    /// One KeyPackage per device of the user (spec/06 §6.6).
    pub async fn claim(&self, user_id: [u8; 16]) -> Result<Vec<Vec<u8>>, Error> {
        let path = format!("/v0/users/{}/key-packages/claim", encode(&user_id));
        let answer = self.send(reqwest::Method::POST, &path, None).await?;
        answer["key_packages"].as_array().into_iter().flatten().map(decode).collect()
    }

    /// The host's removals after number `after`: the same list for everyone (spec/06 §6.8).
    pub async fn removals(&self, after: u64) -> Result<Vec<HostRemoval>, Error> {
        let answer = self.send(reqwest::Method::GET, &format!("/v0/removals?after={after}"), None).await?;
        answer["removals"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                Ok(HostRemoval {
                    n: r["n"].as_u64().ok_or_else(|| Error::transport("no n"))?,
                    removal: tls(&r["removal"])?,
                    signature: decode(&r["signature"])?,
                })
            })
            .collect()
    }
}

/// A host subject can be anything: escape it for a query string.
fn encode_query(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
