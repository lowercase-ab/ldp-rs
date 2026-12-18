//! TLS for the client protocol (and the pieces the cluster's own
//! certificates share with it, in `ldp_control::tls`). The trust rules
//! themselves live in `ldp_wire::tls`, which the compile-time query macros
//! share.
//!
//! A connection string carries the fingerprint of the cluster's root
//! certificate (`?pin=`, see [`split_pin`]): the client trusts a node whose
//! certificate chain carries that root and whose own certificate the root
//! signed, for the name [`SERVER_NAME`] (nodes move between addresses, so
//! certificates name the cluster, not a host).
//!
//! TLS 1.3 only, AES-256-GCM, and X25519MLKEM768 (hybrid post-quantum key
//! exchange) only.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

pub use ldp_wire::tls::{SERVER_NAME, crypto, fingerprint, server_name, split_pin};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

/// Client settings that trust a server whose chain carries the root with
/// fingerprint `pin`, and a node certificate that root signed.
pub fn pinned_client(pin: &str) -> Arc<rustls::ClientConfig> {
    const MAX_CACHED_CONFIGS: usize = 64;
    static CONFIGS: OnceLock<parking_lot::Mutex<Vec<(String, Arc<rustls::ClientConfig>)>>> = OnceLock::new();
    let configs = CONFIGS.get_or_init(Default::default);
    {
        let mut list = configs.lock();
        if let Some(pos) = list.iter().position(|(p, _)| p == pin) {
            let entry = list.remove(pos);
            let cfg = entry.1.clone();
            list.push(entry);
            return cfg;
        }
    }
    let config = Arc::new(ldp_wire::tls::pinned_config(pin));
    let mut list = configs.lock();
    if let Some(pos) = list.iter().position(|(p, _)| p == pin) {
        return list[pos].1.clone();
    }
    if list.len() >= MAX_CACHED_CONFIGS {
        list.remove(0);
    }
    list.push((pin.to_string(), config.clone()));
    config
}

/// Open TLS to a node of the cluster with root fingerprint `pin`.
pub async fn connect(tcp: TcpStream, pin: &str) -> io::Result<Stream> {
    let connector = tokio_rustls::TlsConnector::from(pinned_client(pin));
    Ok(Stream::Client(Box::new(connector.connect(server_name(), tcp).await?)))
}

/// Dial `addr` and open TLS to it (a node of the cluster with root
/// fingerprint `pin`).
pub async fn dial(addr: &str, pin: &str) -> io::Result<Stream> {
    let tcp = TcpStream::connect(addr).await?;
    tcp.set_nodelay(true).ok();
    connect(tcp, pin).await
}

/// A connection, plaintext or TLS (either end).
pub enum Stream {
    Plain(TcpStream),
    Client(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    Server(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

/// The read half of a [`Stream`].
pub enum RdHalf {
    Plain(OwnedReadHalf),
    Client(ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>),
    Server(ReadHalf<tokio_rustls::server::TlsStream<TcpStream>>),
}

/// The write half of a [`Stream`]. TLS buffers what is written: flush.
pub enum WrHalf {
    Plain(OwnedWriteHalf),
    Client(WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>),
    Server(WriteHalf<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl Stream {
    pub fn into_split(self) -> (RdHalf, WrHalf) {
        match self {
            Stream::Plain(s) => {
                let (r, w) = s.into_split();
                (RdHalf::Plain(r), WrHalf::Plain(w))
            }
            Stream::Client(s) => {
                let (r, w) = tokio::io::split(*s);
                (RdHalf::Client(r), WrHalf::Client(w))
            }
            Stream::Server(s) => {
                let (r, w) = tokio::io::split(*s);
                (RdHalf::Server(r), WrHalf::Server(w))
            }
        }
    }
}

macro_rules! dispatch {
    ($self:ident, $s:ident => $e:expr) => {
        match $self.get_mut() {
            Self::Plain($s) => {
                let $s = Pin::new($s);
                $e
            }
            Self::Client($s) => {
                let $s = Pin::new($s);
                $e
            }
            Self::Server($s) => {
                let $s = Pin::new($s);
                $e
            }
        }
    };
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        dispatch!(self, s => s.poll_read(cx, buf))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        dispatch!(self, s => s.poll_write(cx, buf))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        dispatch!(self, s => s.poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        dispatch!(self, s => s.poll_shutdown(cx))
    }
}

impl AsyncRead for RdHalf {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        dispatch!(self, s => s.poll_read(cx, buf))
    }
}

impl AsyncWrite for WrHalf {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        dispatch!(self, s => s.poll_write(cx, buf))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        dispatch!(self, s => s.poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        dispatch!(self, s => s.poll_shutdown(cx))
    }
}
