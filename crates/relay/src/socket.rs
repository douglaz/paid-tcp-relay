//! The TCP socket under each side of a tunnel.

use crate::{net::Io, timing::Limits};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, Interest, ReadBuf},
    net::TcpStream,
};
use tokio_io_timeout::TimeoutWriter;

/// How many bytes that are not sent yet a socket may hold and still take more. The kernel would keep megabytes for a
/// slow reader, and `write_stall` would see late whether the reader goes on. At the rates of limits.toml this is still
/// more than the relay needs to refill in time.
const UNSENT: u32 = 65536;

/// So many bytes less to send are progress, at the end of a stream.
const STEP: u32 = 4096;

/// A socket whose silent peer is noticed, whose stalled writes end it, and whose small writes go out at once. `eof`
/// tells whether a shutdown lets the other side see the end of the stream at once. A client sees it only when the
/// socket is dropped: it has the Close, and not everything between it and the relay carries bytes in one
/// direction when the other one has ended.
pub fn transport(tcp: TcpStream, limits: &Limits, eof: bool) -> io::Result<Limited<Socket>> {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(limits.keepalive_idle)
        .with_interval(limits.keepalive_interval)
        .with_retries(limits.keepalive_probes);
    socket2::SockRef::from(&tcp).set_tcp_keepalive(&keepalive)?;
    tcp.set_nodelay(true)?;
    hold_back(&tcp, UNSENT)?;
    Ok(limit_writes(Socket { tcp, eof, left: 2 * UNSENT / STEP }, limits.write_stall))
}

pub type Limited<T> = Pin<Box<TimeoutWriter<T>>>;

/// Below TLS, so that each short socket write resets the bound.
pub fn limit_writes<T: Io>(io: T, stall: Duration) -> Limited<T> {
    let mut writer = TimeoutWriter::new(io);
    writer.set_timeout(Some(stall));
    Box::pin(writer)
}

/// A TCP stream whose shutdown is done only when all that was written has been sent. So whoever waits for that
/// knows when the time of the other side begins. Each step on the way is an `Interrupted`, after which `poll_shutdown`
/// goes on: that way the bound on writes is one for progress here, too.
pub struct Socket {
    tcp: TcpStream,
    eof: bool,
    /// Steps to the end.
    left: u32,
}

/// Lets the socket count as writable only while it holds less than this that is not sent.
fn hold_back(tcp: &TcpStream, bytes: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    socket2::SockRef::from(tcp).set_tcp_notsent_lowat(bytes)?;
    #[cfg(not(target_os = "linux"))]
    let _ = (tcp, bytes);
    Ok(())
}

/// Whether the socket is writable now, or broken. The kernel wakes the task when that changes.
fn writable(tcp: &TcpStream) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use std::os::fd::AsFd;
        if poll(&mut [PollFd::new(tcp.as_fd(), PollFlags::POLLOUT)], PollTimeout::ZERO)? == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
    }
    let _ = tcp;
    Ok(())
}

impl AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for Socket {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.left > 0 {
            // The kernel calls a socket writable when it holds less than half of this.
            hold_back(&self.tcp, 2 * STEP * (self.left - 1) + 1)?;
            loop {
                ready!(self.tcp.poll_write_ready(cx))?;
                match self.tcp.try_io(Interest::WRITABLE, || writable(&self.tcp)) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    done => break done?,
                }
            }
            self.left -= 1;
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        if self.eof { Pin::new(&mut self.tcp).poll_shutdown(cx) } else { Poll::Ready(Ok(())) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_small_write_goes_out_at_once() {
        // Both sockets of a tunnel pass through here.
        let (listener, _) = crate::testing::destination().await;
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap().into_std().unwrap();
        let same = TcpStream::from_std(tcp.try_clone().unwrap()).unwrap();
        assert!(!tcp.nodelay().unwrap());
        // With the most that can be configured, which the system has to take.
        let limits = "keepalive_idle = \"32767s\"\nkeepalive_interval = \"32767s\"\nkeepalive_probes = 127";
        let limits = Limits::with(toml::from_str(limits).unwrap()).unwrap();
        let _transport = transport(same, &limits, true).unwrap();
        assert!(tcp.nodelay().unwrap());
    }
}
