use std::{iter, sync::Arc, time::Duration};

use anyhow::Context;
use async_trait::async_trait;
use bytes::Bytes;
use tokio::{
    net::UdpSocket,
    sync::mpsc::{Receiver, channel},
    task::JoinHandle,
};
use tracing::{debug, trace};

use crate::{
    message::IsakmpMessageCodec,
    transport::{IsakmpTransport, TransportMessage},
};

const NATT_PORT: u16 = 4500;

// RFC 7383 §2.5.1: with no knowledge of the path MTU, IKE fragments over IPv4 should fit in 576-byte IP
// datagrams, which leaves this much after the IPv4 and UDP headers.
const MAX_IKE_DATAGRAM: usize = 576 - 20 - 8;

/// Returns the IKE message carried by a datagram received with `marker_len` bytes of Non-ESP Marker
/// (RFC 3948 §2.2), or `None` for anything else sharing the port: a datagram too short for the
/// marker, such as the one-byte NAT-keepalive (RFC 3948 §2.3), or an ESP packet, whose SPI in place
/// of the marker is never zero.
fn strip_non_esp_marker(data: &[u8], marker_len: usize) -> Option<&[u8]> {
    let (marker, message) = data.split_at_checked(marker_len)?;
    marker.iter().all(|b| *b == 0).then_some(message)
}

pub struct UdpTransport<M> {
    socket: Arc<UdpSocket>,
    codec: Box<dyn IsakmpMessageCodec<M> + Send + Sync>,
    message_offset: usize,
    receiver: Receiver<Bytes>,
    reader: Option<JoinHandle<anyhow::Result<()>>>,
}

impl<M> UdpTransport<M> {
    pub fn new(socket: Arc<UdpSocket>, codec: Box<dyn IsakmpMessageCodec<M> + Send + Sync>) -> Self {
        let port = socket.peer_addr().map(|a| a.port()).unwrap_or_default();
        let (tx, rx) = channel(16);

        let message_offset = if port == NATT_PORT { 4 } else { 0 };

        let socket2 = socket.clone();

        let reader = tokio::spawn(async move {
            let mut receive_buffer = vec![0u8; 65536];

            while let Ok((len, _)) = socket2.recv_from(&mut receive_buffer).await {
                let Some(data) = strip_non_esp_marker(&receive_buffer[..len], message_offset) else {
                    debug!("Discarding non-IKE datagram, len: {}", len);
                    continue;
                };
                debug!("Received ISAKMP message, len: {}", len);
                tx.send(Bytes::copy_from_slice(data)).await?;
            }
            Ok::<_, anyhow::Error>(())
        });

        Self {
            socket,
            codec,
            message_offset,
            receiver: rx,
            reader: Some(reader),
        }
    }
}

#[async_trait]
impl<M: TransportMessage> IsakmpTransport<M> for UdpTransport<M> {
    async fn send(&mut self, message: &M) -> anyhow::Result<()> {
        let datagrams = self
            .codec
            .encode_datagrams(message, MAX_IKE_DATAGRAM - self.message_offset)?;

        trace!("Sending ISAKMP message: {:#?}", message);

        for data in datagrams {
            debug!(
                "Sending ISAKMP message, len: {}, to: {}",
                data.len(),
                self.socket.peer_addr()?
            );
            trace!("Sending raw bytes: {}", hex::encode(&data));

            if self.message_offset > 0 {
                let mut send_buffer = Vec::with_capacity(self.message_offset + data.len());
                send_buffer.extend(iter::repeat_n(0, self.message_offset));
                send_buffer.extend(&data);
                self.socket.send(&send_buffer).await?;
            } else {
                self.socket.send(&data).await?;
            }
        }

        Ok(())
    }

    async fn receive(&mut self, timeout: Duration) -> anyhow::Result<M> {
        let received_message = loop {
            let data = tokio::time::timeout(timeout, self.receiver.recv())
                .await?
                .context("Receive error")?;

            trace!("Received raw bytes: {}", hex::encode(&data));

            match self.codec.decode(&data)? {
                Some(msg) => {
                    trace!("Received ISAKMP message: {:#?}", msg);
                    msg.check_informational()?;
                    break msg;
                }
                None => continue,
            }
        };

        Ok(received_message)
    }

    fn disconnect(&mut self) {}
}

impl<M> Drop for UdpTransport<M> {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.take() {
            reader.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_non_esp_marker() {
        assert_eq!(strip_non_esp_marker(&[0, 0, 0, 0, 1, 2], 4), Some(&[1, 2][..]));
        assert_eq!(strip_non_esp_marker(&[0, 0, 0, 0], 4), Some(&[][..]));
        // NAT-keepalive
        assert_eq!(strip_non_esp_marker(&[0xff], 4), None);
        // ESP with a non-zero SPI
        assert_eq!(strip_non_esp_marker(&[0, 0, 0x10, 0, 1, 2], 4), None);
        // no marker on port 500
        assert_eq!(strip_non_esp_marker(&[1, 2], 0), Some(&[1, 2][..]));
    }
}
