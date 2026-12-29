//! One WebSocket to the delivery service (spec/05 §5.2 and §5.3).

use std::collections::VecDeque;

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
    /// What the server pushed while this side was waiting for the answer to something else.
    pushed: VecDeque<Pushed>,
    closed: bool,
}

impl Connection {
    pub async fn connect(url: &str) -> Result<Self, Error> {
        let (mut socket, _) = connect_async(url).await.map_err(Error::transport)?;
        let hello = Hello::tls_deserialize_exact(receive(&mut socket).await?).map_err(Error::transport)?;
        if hello.version != 0 {
            return Err(Error::Refused("unknown protocol version"));
        }
        Ok(Self { socket, nonce: hello.nonce, last_request_id: 0, pushed: VecDeque::new(), closed: false })
    }

    /// Whether the socket failed or lost its place: nothing more can be done with it, connect again. An error
    /// the server answered with doesn't close it.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    async fn read(&mut self) -> Result<Vec<u8>, Error> {
        receive(&mut self.socket).await.inspect_err(|_| self.closed = true)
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
        let sent = self.socket.send(Message::Binary(frame.into())).await;
        sent.inspect_err(|_| self.closed = true).map_err(Error::transport)?;
        let response = loop {
            let response = Response::tls_deserialize_exact(self.read().await?).map_err(Error::transport)?;
            // What the server pushes can come between a request and its answer: keep it for `next_push`.
            if response.request_id == 0 {
                self.pushed.push_back(push_of(&response)?);
                continue;
            }
            break response;
        };
        if response.request_id != request_id {
            self.closed = true;
            return Err(Error::Refused("response to another request"));
        }
        match response.status {
            Status::Ok => Ok(response.body.as_slice().to_vec()),
            status => Err(Error::Server(status)),
        }
    }
    pub(crate) fn forget_ended(&mut self, queue_id: [u8; 16]) {
        self.pushed.retain(|pushed| !matches!(pushed, Pushed::Ended(id) if *id == queue_id));
    }

    /// The next thing the server pushes for a queue this connection subscribed to (spec/05 §5.4): one that
    /// came earlier while waiting for an answer, or the next one to arrive. It's the only thing to read
    /// while idle, so it works in a `select!` with whatever else the application waits for.
    pub async fn next_push(&mut self) -> Result<Pushed, Error> {
        if let Some(push) = self.pushed.pop_front() {
            return Ok(push);
        }
        let response = Response::tls_deserialize_exact(self.read().await?).map_err(Error::transport)?;
        if response.request_id != 0 {
            return Err(Error::Refused("an answer nobody asked for"));
        }
        push_of(&response)
    }
}

/// What the server sends on its own.
#[derive(Debug)]
pub enum Pushed {
    Item(Push),
    /// The key this connection subscribed to the queue with was replaced: nothing more comes until it subscribes
    /// with the new one.
    Ended([u8; 16]),
}

fn push_of(response: &Response) -> Result<Pushed, Error> {
    let body = response.body.as_slice();
    match response.status {
        Status::Ok => Push::tls_deserialize_exact(body).map(Pushed::Item).map_err(Error::transport),
        Status::BadSignature => body.try_into().map(Pushed::Ended).map_err(Error::transport),
        status => Err(Error::Server(status)),
    }
}

async fn receive(socket: &mut WebSocketStream<MaybeTlsStream<TcpStream>>) -> Result<Vec<u8>, Error> {
    while let Some(message) = socket.next().await {
        if let Message::Binary(bytes) = message.map_err(Error::transport)? {
            return Ok(bytes.to_vec());
        }
    }
    // The link is gone, which is not the service refusing anything: callers that treat a refusal as "no" (a restore
    // that skips a group it can't open) must not take it for one.
    Err(Error::Transport("connection closed".into()))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn a_wss_address_is_spoken_to_over_tls() {
        // Nothing answers the handshake: what matters is that it's tried, not refused for lack of TLS.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("wss://{}/v0/ws", listener.local_addr().unwrap());
        tokio::spawn(async move { drop(listener.accept().await) });
        let error = super::Connection::connect(&url).await.err().expect("nobody is there");
        assert!(!format!("{error:?}").contains("TLS support"), "{error:?}");
    }
}
