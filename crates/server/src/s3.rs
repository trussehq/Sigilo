//! Any S3-compatible object storage, as the [`ObjectStore`] of attachments and backup entries (spec/05 §5.8).
//! Buckets are addressed by path (`endpoint/bucket/object`), which every such storage accepts.

use std::{future::Future, pin::Pin, time::Duration};

use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};

use crate::{Links, ObjectStore, StoreError};

/// How long an upload or download URL works. The storage checks it when a request starts, so a long transfer
/// that began in time runs to its end.
const URL_TTL: Duration = Duration::from_secs(3600);

/// Where the storage is and what to sign with.
pub struct S3Config {
    /// The address clients reach the storage at. Its host is part of what gets signed.
    pub endpoint: String,
    /// The address this service reaches it at, if that is another one.
    pub internal_endpoint: Option<String>,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
}

pub struct S3Store {
    public: Bucket,
    internal: Bucket,
    credentials: Credentials,
    http: reqwest::Client,
}

impl S3Store {
    pub fn new(config: S3Config) -> Result<Self, String> {
        let bucket = |endpoint: &str| {
            let url = reqwest::Url::parse(endpoint).map_err(|_| "the storage's endpoint isn't a URL".to_string())?;
            Bucket::new(url, UrlStyle::Path, config.bucket.clone(), config.region.clone()).map_err(|e| e.to_string())
        };
        Ok(Self {
            public: bucket(&config.endpoint)?,
            internal: bucket(config.internal_endpoint.as_deref().unwrap_or(&config.endpoint))?,
            credentials: Credentials::new(config.access_key, config.secret_key),
            http: reqwest::Client::builder().timeout(Duration::from_secs(30)).build().map_err(|e| e.to_string())?,
        })
    }
}

impl ObjectStore for S3Store {
    fn urls(&self, object: &str, size: u64, lifetime: u32) -> Result<Links, StoreError> {
        let ttl = match lifetime {
            0 => URL_TTL,
            seconds => URL_TTL.min(Duration::from_secs(seconds.into())),
        };
        let mut upload = self.public.put_object(Some(&self.credentials), object);
        // Signed, so the storage takes exactly the bytes that were declared, and counted against the quota.
        upload.headers_mut().insert("content-length", size.to_string());
        let download = self.public.get_object(Some(&self.credentials), object);
        Ok(Links { upload: upload.sign(ttl).into(), download: download.sign(ttl).into() })
    }

    fn delete<'a>(&'a self, object: &'a str) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>> {
        Box::pin(async move {
            // S3 answers 204 whether the object was there or not.
            let url = self.internal.delete_object(Some(&self.credentials), object).sign(Duration::from_secs(60));
            let answer = self.http.delete(url).send().await.map_err(|_| StoreError)?;
            answer.error_for_status().map(drop).map_err(|_| StoreError)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_upload_url_is_signed_for_its_size_and_doesnt_outlive_the_object() {
        let store = S3Store::new(S3Config {
            endpoint: "https://files.example".into(),
            internal_endpoint: None,
            bucket: "sigilo".into(),
            region: "us-east-1".into(),
            access_key: "key".into(),
            secret_key: "secret".into(),
        })
        .unwrap();
        let short = store.urls("attachments/ab", 1024, 60).unwrap();
        assert!(short.upload.starts_with("https://files.example/sigilo/attachments/ab?"), "{}", short.upload);
        assert!(short.upload.contains("X-Amz-SignedHeaders=content-length%3Bhost"), "{}", short.upload);
        assert!(short.upload.contains("X-Amz-Expires=60&") && short.download.contains("X-Amz-Expires=60&"));
        let kept = store.urls("boxes/cd", 1, 0).unwrap();
        assert!(kept.upload.contains("X-Amz-Expires=3600&"), "{}", kept.upload);
    }
}
