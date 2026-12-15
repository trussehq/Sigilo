//! One WebSocket to the delivery service (spec/05 §5.2 and §5.3).

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use sigilo_proto::{crypto::sign_with_label, frames::*};
use tls_codec::{Deserialize, Serialize, VLBytes};
use tokio::net::TcpStream;
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};

use crate::Error;

pub struct Connection {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    nonce: [u8; 32],
    last_request_id: u64,
}

impl Connection {
    pub async fn connect(url: &str) -> Result<Self, Error> {
        let (mut socket, _) = connect_async(url).await.map_err(Error::transport)?;
        let hello = Hello::tls_deserialize_exact(receive(&mut socket).await?).map_err(Error::transport)?;
        if hello.version != 0 {
            return Err(Error::Refused("unknown protocol version"));
        }
        Ok(Self { socket, nonce: hello.nonce, last_request_id: 0 })
    }

    /// Sends a request, signed with `key` when the operation needs one.
    pub async fn request(
        &mut self,
        request_type: RequestType,
        body: &impl Serialize,
        key: Option<&SigningKey>,
    ) -> Result<Vec<u8>, Error> {
        let body = VLBytes::new(body.tls_serialize_detached().map_err(Error::transport)?);
        self.last_request_id += 1;
        let request_id = self.last_request_id;
        let signature = match key {
            Some(key) => {
                let tbs = SignedRequestTbs { nonce: self.nonce, request_id, request_type, body: body.clone() }
                    .tls_serialize_detached()
                    .map_err(Error::transport)?;
                sign_with_label(key, "request", &tbs)
            }
            None => Vec::new(),
        };
        let frame = ClientFrame { request_id, request_type, body, signature: VLBytes::new(signature) }
            .tls_serialize_detached()
            .map_err(Error::transport)?;
        self.socket.send(Message::Binary(frame.into())).await.map_err(Error::transport)?;
        let response = Response::tls_deserialize_exact(receive(&mut self.socket).await?).map_err(Error::transport)?;
        if response.request_id != request_id {
            return Err(Error::Refused("response to another request"));
        }
        match response.status {
            Status::Ok => Ok(response.body.as_slice().to_vec()),
            status => Err(Error::Server(status)),
        }
    }
}

async fn receive(socket: &mut WebSocketStream<MaybeTlsStream<TcpStream>>) -> Result<Vec<u8>, Error> {
    while let Some(message) = socket.next().await {
        if let Message::Binary(bytes) = message.map_err(Error::transport)? {
            return Ok(bytes.to_vec());
        }
    }
    Err(Error::Refused("connection closed"))
}
