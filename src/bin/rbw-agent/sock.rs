use anyhow::Context as _;
use tokio::io::AsyncWriteExt as _;

pub struct Sock(tokio::net::UnixStream);

impl Sock {
    pub fn new(s: tokio::net::UnixStream) -> Self {
        Self(s)
    }

    // The underlying stream, so that pinentry prompts can watch for the client
    // disconnecting and cancel accordingly.
    pub fn inner(&mut self) -> &mut tokio::net::UnixStream {
        let Self(sock) = self;
        sock
    }

    pub async fn send(
        &mut self,
        res: &rbw::protocol::Response,
    ) -> anyhow::Result<()> {
        if let rbw::protocol::Response::Error { error } = res {
            log::warn!("{error}");
        }

        let Self(sock) = self;
        sock.write_all(
            serde_json::to_string(res)
                .context("failed to serialize message")?
                .as_bytes(),
        )
        .await
        .context("failed to write message to socket")?;
        sock.write_all(b"\n")
            .await
            .context("failed to write message to socket")?;
        Ok(())
    }

    pub async fn recv_login_secret(
        &mut self,
    ) -> anyhow::Result<rbw::locked::Password> {
        use tokio::io::AsyncReadExt as _;
        let len = usize::from(self.0.read_u16().await?);
        anyhow::ensure!(
            (1..=rbw::locked::CAPACITY).contains(&len),
            "invalid login input length"
        );
        let mut bytes = rbw::locked::Vec::try_new()?;
        bytes.zero();
        self.0.read_exact(&mut bytes.data_mut()[..len]).await?;
        bytes.truncate(len);
        std::str::from_utf8(bytes.data())
            .context("login input is not UTF-8")?;
        Ok(rbw::locked::Password::new(bytes))
    }

    pub async fn recv(
        &mut self,
    ) -> anyhow::Result<std::result::Result<rbw::protocol::Request, String>>
    {
        let Self(sock) = self;
        // Only reading the request is bounded: once it is in, the handler
        // may take as long as it needs (pinentry, network, ...).
        let line =
            read_request_line(sock, MAX_REQUEST, READ_IDLE_TIMEOUT).await?;
        Ok(parse_request(&line))
    }
}

// The longest request line the agent accepts. The largest legitimate
// requests are attachment uploads and downloads, whose bytes travel as a
// JSON array of numbers (up to four characters per byte), so this is
// generous; it only stops a client from making the agent buffer without
// bound.
const MAX_REQUEST: usize = 1 << 30;
// How long the agent waits for the next piece of a request before it drops
// the connection, so an idle client can't hold a request slot (and keep a
// re-exec from draining) forever.
const READ_IDLE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(30);

// Read up to and including the next newline into a buffer that is wiped
// when dropped, since the line can hold a master password. Growing the
// buffer copies into a new wiped one rather than letting `realloc` leave the
// old bytes behind. Gives up after `idle` without any data, or past `max`
// bytes.
async fn read_request_line<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    max: usize,
    idle: std::time::Duration,
) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    use tokio::io::AsyncReadExt as _;

    let mut line = zeroize::Zeroizing::new(Vec::with_capacity(4096));
    let mut chunk = zeroize::Zeroizing::new([0_u8; 4096]);
    loop {
        let n = tokio::time::timeout(idle, reader.read(&mut chunk[..]))
            .await
            .context("timed out waiting for the request")?
            .context("failed to read message from socket")?;
        if n == 0 {
            // EOF: whatever arrived without a newline is the request.
            return Ok(line);
        }
        let (used, done) = chunk[..n]
            .iter()
            .position(|b| *b == b'\n')
            .map_or((n, false), |i| (i + 1, true));
        anyhow::ensure!(line.len() + used <= max, "request is too large");
        if line.capacity() - line.len() < used {
            let mut bigger = zeroize::Zeroizing::new(Vec::with_capacity(
                (line.capacity() * 2).max(line.len() + used),
            ));
            bigger.extend_from_slice(&line);
            line = bigger;
        }
        line.extend_from_slice(&chunk[..used]);
        if done {
            return Ok(line);
        }
    }
}

// A request that doesn't parse is answered with an error that says why in
// terms of versions. The serde message itself is not passed on: for a field
// of the wrong type it quotes the value, which can be a password.
fn parse_request(
    line: &[u8],
) -> std::result::Result<rbw::protocol::Request, String> {
    if line.iter().all(u8::is_ascii_whitespace) {
        return Err("empty request: the client closed the connection \
             without sending anything"
            .to_owned());
    }
    serde_json::from_slice(line).map_err(|_| {
        let action = serde_json::from_slice::<serde_json::Value>(line)
            .ok()
            .and_then(|v| {
                v.get("action")?
                    .get("type")?
                    .as_str()
                    .map(|t| t.chars().take(40).collect::<String>())
            });
        let version = rbw::protocol::version_string(rbw::protocol::VERSION);
        action.map_or_else(
            || {
                format!(
                    "rbw-agent {version} could not parse the request: it \
                     is not a valid rbw request (or comes from an \
                     incompatible rbw version; restart the agent with \
                     `rbw stop-agent`)"
                )
            },
            |action| {
                format!(
                    "rbw-agent {version} doesn't understand the request \
                     (action `{action}`, or its fields): the rbw client \
                     and the agent are probably different versions; \
                     restart the agent with `rbw stop-agent`"
                )
            },
        )
    })
}

// Whether the process on the other end of `stream` runs as the same user as
// the agent. The socket lives in a private directory, so this is a second
// line of defense: nothing else may talk to an agent that holds the keys.
pub fn peer_is_same_user(stream: &tokio::net::UnixStream) -> bool {
    stream.peer_cred().is_ok_and(|cred| {
        same_user(cred.uid(), rustix::process::getuid().as_raw())
    })
}

fn same_user(peer: u32, own: u32) -> bool {
    peer == own
}

pub fn listen() -> anyhow::Result<tokio::net::UnixListener> {
    let path = rbw::dirs::socket_file();
    // if the socket already doesn't exist, that's fine
    let _ = std::fs::remove_file(&path);
    let sock = tokio::net::UnixListener::bind(&path)
        .context("failed to listen on socket")?;
    log::debug!("listening on socket {}", path.to_string_lossy());
    Ok(sock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn request_line_is_read_up_to_the_newline() {
        let (mut client, mut agent) = tokio::io::duplex(64);
        client.write_all(b"{\"a\":1}\nrest").await.unwrap();
        let line = read_request_line(
            &mut agent,
            100,
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(&line[..], b"{\"a\":1}\n");
    }

    #[tokio::test]
    async fn request_line_is_bounded_and_times_out() {
        let (mut client, mut agent) = tokio::io::duplex(8192);
        client.write_all(&[b'x'; 5000]).await.unwrap();
        let err = read_request_line(
            &mut agent,
            100,
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("too large"), "{err:#}");

        // The client stays connected but sends nothing more.
        let (_idle_client, mut agent) = tokio::io::duplex(64);
        let err = read_request_line(
            &mut agent,
            100,
            std::time::Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err:#}");
    }

    #[tokio::test]
    async fn long_request_lines_survive_buffer_growth() {
        let (mut client, mut agent) = tokio::io::duplex(1 << 20);
        let mut data = vec![b'y'; 300_000];
        data.push(b'\n');
        client.write_all(&data).await.unwrap();
        let line = read_request_line(
            &mut agent,
            1 << 20,
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(&line[..], &data[..]);
    }

    #[test]
    fn unparsable_requests_explain_themselves() {
        let empty = parse_request(b"").unwrap_err();
        assert!(empty.contains("closed the connection"), "{empty}");
        let unknown = parse_request(
            br#"{"tty":null,"environment":null,"action":{"type":"FutureAction","password":"hunter2"}}"#,
        )
        .unwrap_err();
        assert!(unknown.contains("FutureAction"), "{unknown}");
        assert!(unknown.contains("different versions"), "{unknown}");
        assert!(!unknown.contains("hunter2"), "{unknown}");
        // A known action with a field of the wrong type must not echo it.
        let wrong = parse_request(
            br#"{"tty":null,"environment":null,"action":{"type":"Unlock","password":12345}}"#,
        )
        .unwrap_err();
        assert!(!wrong.contains("12345"), "{wrong}");
        assert!(parse_request(b"not json").unwrap_err().contains("parse"));
        assert!(parse_request(
            br#"{"tty":null,"environment":null,"action":{"type":"Version"}}"#
        )
        .is_ok());
    }

    #[tokio::test]
    async fn only_the_same_user_is_served() {
        assert!(same_user(1000, 1000) && !same_user(0, 1000));
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        assert!(peer_is_same_user(&a));
    }

    #[tokio::test]
    async fn login_input_frames_are_bounded_and_read_individually() {
        let (mut client, agent) = tokio::net::UnixStream::pair().unwrap();
        let mut agent = Sock::new(agent);
        client
            .write_all(b"\0\x05first\0\x06second\xff\xff")
            .await
            .unwrap();

        assert_eq!(
            agent.recv_login_secret().await.unwrap().password(),
            b"first"
        );
        assert_eq!(
            agent.recv_login_secret().await.unwrap().password(),
            b"second"
        );
        assert!(agent.recv_login_secret().await.is_err());
    }
}
