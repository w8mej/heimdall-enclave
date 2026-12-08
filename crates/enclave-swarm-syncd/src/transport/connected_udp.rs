//! QUIC client sockets connected to their one peer (B8.2).
//!
//! Installed UID 702 runs under a seatbelt profile that grants
//! `network-bind`/`network-inbound` only for local UDP 4433, plus outbound
//! UDP to 443 and 4433. A client endpoint bound to `0.0.0.0:0` is refused
//! at bind (`EPERM`), and an unconnected socket's replies are refused at
//! receive. A connected socket needs neither grant: `connect` assigns the
//! ephemeral port, and the kernel delivers only the peer's datagrams.
//! (Measured with `sandbox-exec` on macOS 26, 2026-11-23.)
//!
//! macOS refuses `sendmsg` with a destination on a connected socket
//! (`EISCONN`), and quinn's own socket always names one, so this is a
//! minimal [`quinn::AsyncUdpSocket`] that sends with plain `send` and labels
//! every datagram with the peer. One endpoint serves one connection, so a
//! single write waker suffices. Every L2 client endpoint (single-peer and
//! striped) is built here, in the development fleet too, so the installed
//! path is the tested one.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::os::fd::FromRawFd;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use enclave_core::err;
use enclave_core::error::EnclaveResult;

/// A client endpoint whose socket is connected to `peer`. Call inside a
/// Tokio runtime.
pub(crate) fn client_endpoint(peer: SocketAddr) -> EnclaveResult<quinn::Endpoint> {
    let socket = connect(peer).map_err(|e| err!(EIO, "L2_ENDPOINT", "{e}"))?;
    let io =
        tokio::net::UdpSocket::from_std(socket).map_err(|e| err!(EIO, "L2_ENDPOINT", "{e}"))?;
    quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        Arc::new(Connected { io, peer }),
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| err!(EIO, "L2_ENDPOINT", "{e}"))
}

/// An unbound, non-blocking UDP socket connected to `peer`.
fn connect(peer: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let domain = if peer.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    // SAFETY: plain socket(2); the result is checked before use.
    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, libc::IPPROTO_UDP) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor this function owns; the UdpSocket
    // takes sole ownership and closes it on every path below.
    let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    // std's `connect` is connect(2) on the existing descriptor: no bind.
    socket.connect(peer)?;
    socket.set_nonblocking(true)?;
    // SAFETY: fcntl on a descriptor `socket` owns.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

struct Connected {
    io: tokio::net::UdpSocket,
    peer: SocketAddr,
}

impl fmt::Debug for Connected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connected")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Writable(Arc<Connected>);

impl quinn::UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

impl quinn::AsyncUdpSocket for Connected {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(Writable(self))
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        if transmit.destination != self.peer {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "L2_PEER_ONLY"));
        }
        self.io.try_send(transmit.contents).map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(buf), Some(slot)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        loop {
            std::task::ready!(self.io.poll_recv_ready(cx))?;
            match self.io.try_recv(buf) {
                Ok(len) => {
                    *slot = quinn::udp::RecvMeta {
                        addr: self.peer,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                // A connected socket reports the peer's ICMP unreachable;
                // an unconnected one never would. Keep waiting, so the
                // caller's deadline (not a stray ICMP) ends the attempt.
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_is_connected_without_an_explicit_bind_and_hears_only_its_peer() {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let stranger = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = connect(peer.local_addr().unwrap()).unwrap();
        assert_eq!(socket.peer_addr().unwrap(), peer.local_addr().unwrap());
        let local = socket.local_addr().unwrap();
        assert_ne!(local.port(), 0, "connect assigned the ephemeral port");
        stranger.send_to(b"stranger", local).unwrap();
        peer.send_to(b"peer", local).unwrap();
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 16];
        let n = socket.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"peer");
    }

    #[test]
    fn a_quic_handshake_completes_over_a_connected_client_socket() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let der = rustls::pki_types::CertificateDer::from(cert.serialize_der().unwrap());
            let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der());
            let server_config =
                quinn::ServerConfig::with_single_cert(vec![der.clone()], key.into()).unwrap();
            let server =
                quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = server.local_addr().unwrap();
            let accept = tokio::spawn(async move {
                let conn = server.accept().await.unwrap().await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let got = recv.read_to_end(64).await.unwrap();
                send.write_all(&got).await.unwrap();
                send.finish().unwrap();
                conn.closed().await;
            });
            let mut roots = rustls::RootCertStore::empty();
            roots.add(der).unwrap();
            let client_crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let mut endpoint = client_endpoint(addr).unwrap();
            endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).unwrap(),
            )));
            let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(b"over a connected socket").await.unwrap();
            send.finish().unwrap();
            assert_eq!(
                recv.read_to_end(64).await.unwrap(),
                b"over a connected socket"
            );
            conn.close(0u32.into(), b"done");
            endpoint.wait_idle().await;
            accept.await.unwrap();
        });
    }

    // Seatbelt proof (manual): the server runs unsandboxed and writes its
    // address and certificate to $depot_SANDBOX_QUIC_DIR; the client runs
    // under `sandbox-exec` with CAS's UDP grants only (bind and inbound on
    // local 4433, outbound to 443 and 4433 plus the server's port).
    fn rendezvous() -> PathBuf {
        PathBuf::from(std::env::var("depot_SANDBOX_QUIC_DIR").expect("depot_SANDBOX_QUIC_DIR"))
    }
    use std::path::PathBuf;

    #[test]
    #[ignore = "manual seatbelt proof: server half"]
    fn sandbox_proof_server() {
        let dir = rendezvous();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let der = cert.serialize_der().unwrap();
            let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.serialize_private_key_der());
            let config =
                quinn::ServerConfig::with_single_cert(vec![der.clone().into()], key.into())
                    .unwrap();
            let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
            std::fs::write(dir.join("cert.der"), &der).unwrap();
            std::fs::write(dir.join("addr"), server.local_addr().unwrap().to_string()).unwrap();
            let conn = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let got = recv.read_to_end(64).await.unwrap();
            send.write_all(&got).await.unwrap();
            send.finish().unwrap();
            conn.closed().await;
        });
    }

    #[test]
    #[ignore = "manual seatbelt proof: client half (run under sandbox-exec)"]
    fn sandbox_proof_client() {
        let dir = rendezvous();
        let addr: SocketAddr = std::fs::read_to_string(dir.join("addr"))
            .unwrap()
            .parse()
            .unwrap();
        let der =
            rustls::pki_types::CertificateDer::from(std::fs::read(dir.join("cert.der")).unwrap());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(der).unwrap();
            let crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let mut endpoint = client_endpoint(addr).unwrap();
            endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
            )));
            let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(b"sandboxed").await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(64).await.unwrap(), b"sandboxed");
            conn.close(0u32.into(), b"done");
            endpoint.wait_idle().await;
            // The old client bind is what the sandbox refuses.
            if std::env::var_os("depot_SANDBOX_EXPECT_BIND_REFUSED").is_some() {
                assert!(quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).is_err());
            }
        });
    }
}
