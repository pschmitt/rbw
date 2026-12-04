use futures_util::{SinkExt as _, StreamExt as _};

#[derive(Clone, Copy, Debug)]
pub enum Message {
    Sync,
    Logout,
}

type WsMessage = tokio_tungstenite::tungstenite::Message;
type Ws = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;
type WsWrite = futures_util::stream::SplitSink<Ws, WsMessage>;
type WsRead = futures_util::stream::SplitStream<Ws>;
type Channels = std::sync::Arc<
    tokio::sync::RwLock<Vec<tokio::sync::mpsc::UnboundedSender<Message>>>,
>;

// Timing of connecting and reconnecting; a struct so tests can shorten it.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    // Upper bound for establishing one connection (TCP, TLS, upgrade and
    // handshake). Without it a black-holed server hangs the caller forever.
    pub connect_timeout: std::time::Duration,
    pub initial_backoff: std::time::Duration,
    pub max_backoff: std::time::Duration,
    // After this many reconnects in a row fail the task gives up; the next
    // sync notices (`is_connected`) and connects again with a fresh token
    // (the url carries the access token, which may have expired).
    pub max_failures: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            connect_timeout: std::time::Duration::from_secs(15),
            initial_backoff: std::time::Duration::from_secs(1),
            max_backoff: std::time::Duration::from_secs(60),
            max_failures: 8,
        }
    }
}

// A live notifications connection: a task that reads the websocket and
// reconnects (with backoff) when it drops. Created without holding the
// agent state lock (`open`) and then installed into the `Handler`.
pub struct Connection {
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Connection {
    pub async fn open(
        url: &str,
        channels: Channels,
        policy: Policy,
    ) -> anyhow::Result<Self> {
        let url = url::Url::parse(url)?;
        let first = connect(&url, policy.connect_timeout)
            .await
            .map_err(anyhow::Error::msg)?;
        let (shutdown, shutdown_r) = tokio::sync::oneshot::channel();
        let handle =
            tokio::spawn(supervise(url, channels, first, shutdown_r, policy));
        Ok(Self {
            shutdown: Some(shutdown),
            handle,
        })
    }

    fn is_alive(&self) -> bool {
        !self.handle.is_finished()
    }

    // Ask the task to close the socket and wait briefly for it; call this
    // without the state lock.
    pub async fn close(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if tokio::time::timeout(
            std::time::Duration::from_secs(3),
            &mut self.handle,
        )
        .await
        .is_err()
        {
            self.handle.abort();
        }
    }
}

pub struct Handler {
    connection: Option<Connection>,
    sending_channels: Channels,
}

impl Handler {
    pub fn new() -> Self {
        Self {
            connection: None,
            sending_channels: std::sync::Arc::new(tokio::sync::RwLock::new(
                Vec::new(),
            )),
        }
    }

    pub fn channels(&self) -> Channels {
        self.sending_channels.clone()
    }

    // Install a connection opened with `Connection::open`, returning the
    // one it replaces so the caller can `close` it after releasing the
    // state lock. The receivers handed out by `get_channel` stay valid
    // across connections.
    pub fn replace(&mut self, connection: Connection) -> Option<Connection> {
        self.connection.replace(connection)
    }

    pub fn is_connected(&self) -> bool {
        self.connection.as_ref().is_some_and(Connection::is_alive)
    }

    pub async fn get_channel(
        &self,
    ) -> tokio::sync::mpsc::UnboundedReceiver<Message> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.sending_channels.write().await.push(tx);
        rx
    }
}

async fn connect(
    url: &url::Url,
    timeout: std::time::Duration,
) -> Result<(WsWrite, WsRead), String> {
    let attempt = async {
        let (ws_stream, _response) =
            tokio_tungstenite::connect_async(url.clone())
                .await
                .map_err(|e| e.to_string())?;
        let (mut write, read) = ws_stream.split();
        write
            .send(WsMessage::Text(
                "{\"protocol\":\"messagepack\",\"version\":1}\x1e".into(),
            ))
            .await
            .map_err(|e| e.to_string())?;
        Ok::<_, String>((write, read))
    };
    tokio::time::timeout(timeout, attempt)
        .await
        .map_err(|_| format!("timed out after {timeout:?}"))?
}

async fn broadcast(channels: &Channels, message: Message) {
    // a dropped receiver shouldn't kill the read task; prune dead ones
    channels
        .write()
        .await
        .retain(|channel| channel.send(message).is_ok());
}

async fn supervise(
    url: url::Url,
    channels: Channels,
    first: (WsWrite, WsRead),
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
    policy: Policy,
) {
    let mut next = Some(first);
    let mut backoff = policy.initial_backoff;
    let mut failures = 0_u32;
    loop {
        let (mut write, mut read) = if let Some(connected) = next.take() {
            connected
        } else {
            match connect(&url, policy.connect_timeout).await {
                Ok(connected) => {
                    backoff = policy.initial_backoff;
                    failures = 0;
                    log::info!("notifications websocket reconnected");
                    // anything announced while we were away is lost
                    broadcast(&channels, Message::Sync).await;
                    connected
                }
                Err(e) => {
                    failures += 1;
                    log::warn!(
                        "notifications websocket reconnect failed: {e}"
                    );
                    if failures >= policy.max_failures {
                        log::warn!(
                            "giving up on the notifications websocket until \
                             the next sync"
                        );
                        return;
                    }
                    tokio::select! {
                        () = tokio::time::sleep(backoff) => {}
                        _ = &mut shutdown => return,
                    }
                    backoff = (backoff * 2).min(policy.max_backoff);
                    continue;
                }
            }
        };

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    let _ = write.send(WsMessage::Close(None)).await;
                    let _ = write.close().await;
                    return;
                }
                message = read.next() => match message {
                    Some(Ok(message)) => {
                        if let Some(message) = parse_message(message) {
                            broadcast(&channels, message).await;
                        }
                    }
                    Some(Err(e)) => {
                        log::warn!("notifications websocket error: {e}");
                        break;
                    }
                    None => {
                        log::warn!("notifications websocket closed");
                        break;
                    }
                },
            }
        }
        // Don't hammer a server that accepts and immediately drops us.
        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            _ = &mut shutdown => return,
        }
        backoff = (backoff * 2).min(policy.max_backoff);
    }
}

fn parse_message(
    message: tokio_tungstenite::tungstenite::Message,
) -> Option<Message> {
    let tokio_tungstenite::tungstenite::Message::Binary(data) = message
    else {
        return None;
    };

    // the first few bytes with the 0x80 bit set, plus one byte terminating the length contain the length of the message
    let len_buffer_length = data.iter().position(|&x| (x & 0x80) == 0)? + 1;

    let unpacked_messagepack =
        rmpv::decode::read_value(&mut &data[len_buffer_length..]).ok()?;

    let unpacked_message = unpacked_messagepack.as_array()?;
    let message_type = unpacked_message.first()?.as_u64()?;
    // invocation
    if message_type != 1 {
        return None;
    }
    let target = unpacked_message.get(3)?.as_str()?;
    if target != "ReceiveMessage" {
        return None;
    }

    let args = unpacked_message.get(4)?.as_array()?;
    let map = args.first()?.as_map()?;
    for (k, v) in map {
        if k.as_str()? == "Type" {
            let ty = v.as_i64()?;
            return match ty {
                11 => Some(Message::Logout),
                _ => Some(Message::Sync),
            };
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> Policy {
        Policy {
            connect_timeout: std::time::Duration::from_millis(300),
            initial_backoff: std::time::Duration::from_millis(10),
            max_backoff: std::time::Duration::from_millis(50),
            max_failures: 5,
        }
    }

    #[tokio::test]
    async fn open_times_out_on_a_silent_server() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // accepts the TCP connection but never answers the upgrade
        let _server = tokio::spawn(async move {
            let _held = listener.accept().await;
            std::future::pending::<()>().await;
        });
        let handler = Handler::new();
        let res = Connection::open(
            &format!("ws://{addr}/hub"),
            handler.channels(),
            fast(),
        )
        .await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn reconnects_after_the_server_drops_us() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _server = tokio::spawn(async move {
            // the first connection is dropped right after the handshake,
            // later ones are kept open
            #[allow(clippy::collection_is_never_read)]
            let mut keep = Vec::new();
            let mut n = 0;
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                if n > 0 {
                    keep.push(ws);
                }
                n += 1;
            }
        });
        let url = format!("ws://{addr}/hub");
        let mut handler = Handler::new();
        let mut rx = handler.get_channel().await;
        let conn = Connection::open(&url, handler.channels(), fast())
            .await
            .unwrap();
        assert!(handler.replace(conn).is_none());

        // the Sync announced after reconnecting
        let message = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            rx.recv(),
        )
        .await;
        assert!(matches!(message, Ok(Some(Message::Sync))));
        assert!(handler.is_connected());

        // replacing a connection keeps the receivers handed out earlier
        let second = Connection::open(&url, handler.channels(), fast())
            .await
            .unwrap();
        handler.replace(second).unwrap().close().await;
        assert!(handler.is_connected());
        assert_eq!(handler.channels().read().await.len(), 1);
    }
}
