//! A gRPC body passed on one whole message at a time, so each can be looked at and changed while the call goes on.

use std::{
    io::{Read, Write},
    pin::Pin,
    task::{ready, Context, Poll},
};

use bytes::Bytes;
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use http::HeaderMap;
use hyper::body::{Body, Frame};

/// An error any body source can become.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A gRPC message's prefix: a compressed flag and the big-endian length of the message.
const GRPC_PREFIX_LEN: usize = 5;
/// The flag of a compressed gRPC message.
const GRPC_FLAG_COMPRESSED: u8 = 1;
/// The header naming the compression of the messages that follow it, and the one compression the proxy opens.
const GRPC_ENCODING_HEADER: &str = "grpc-encoding";
const GRPC_ENCODING_GZIP: &str = "gzip";

/// Whether the messages that follow `headers` are compressed with gzip, when they are compressed.
pub fn is_gzip(headers: &HeaderMap) -> bool {
    headers.get(GRPC_ENCODING_HEADER).is_some_and(|value| {
        value
            .as_bytes()
            .eq_ignore_ascii_case(GRPC_ENCODING_GZIP.as_bytes())
    })
}

/// Makes the new message from one message (without its prefix, and decompressed), or `None` when it goes on as it is.
pub type Rewrite = Box<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

/// One gRPC message (its prefix and body) rewritten, or `None` when it goes on as it is. A compressed one is only opened
/// when the call is gzip, and is compressed again.
fn rewrite_framed(message: &[u8], gzip: bool, rewrite: &Rewrite) -> Option<Vec<u8>> {
    let (flag, body) = (*message.first()?, message.get(GRPC_PREFIX_LEN..)?);
    let rewritten = if flag & GRPC_FLAG_COMPRESSED == 0 {
        rewrite(body)?
    } else if gzip {
        let mut plain = Vec::new();
        GzDecoder::new(body).read_to_end(&mut plain).ok()?;
        let rewritten = rewrite(&plain)?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&rewritten).ok()?;
        encoder.finish().ok()?
    } else {
        return None;
    };
    let mut out = Vec::with_capacity(GRPC_PREFIX_LEN + rewritten.len());
    out.push(flag);
    out.extend_from_slice(&u32::try_from(rewritten.len()).ok()?.to_be_bytes());
    out.extend_from_slice(&rewritten);
    Some(out)
}

/// A body passed on one whole gRPC message at a time, each rewritten. Bytes after the last whole message, and the trailers,
/// go on as they came.
pub struct MessageBody<B> {
    inner: B,
    buffer: Vec<u8>,
    trailers: Option<HeaderMap>,
    ended: bool,
    gzip: bool,
    rewrite: Rewrite,
}

impl<B> MessageBody<B> {
    pub fn new(inner: B, gzip: bool, rewrite: Rewrite) -> Self {
        Self {
            inner,
            buffer: Vec::new(),
            trailers: None,
            ended: false,
            gzip,
            rewrite,
        }
    }

    /// The next whole message in the buffer, rewritten.
    fn next_message(&mut self) -> Option<Bytes> {
        let prefix = self.buffer.get(..GRPC_PREFIX_LEN)?;
        let length = u32::from_be_bytes(prefix[1..].try_into().ok()?) as usize;
        let total = GRPC_PREFIX_LEN.checked_add(length)?;
        if self.buffer.len() < total {
            return None;
        }
        let message: Vec<u8> = self.buffer.drain(..total).collect();
        let rewritten = rewrite_framed(&message, self.gzip, &self.rewrite);
        Some(Bytes::from(rewritten.unwrap_or(message)))
    }
}

impl<B> Body for MessageBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        loop {
            if let Some(message) = this.next_message() {
                return Poll::Ready(Some(Ok(Frame::data(message))));
            }
            if this.ended {
                if !this.buffer.is_empty() {
                    let rest = std::mem::take(&mut this.buffer);
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from(rest)))));
                }
                return Poll::Ready(
                    this.trailers
                        .take()
                        .map(|trailers| Ok(Frame::trailers(trailers))),
                );
            }
            match ready!(Pin::new(&mut this.inner).poll_frame(context)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => this.buffer.extend_from_slice(&data),
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            this.trailers = Some(trailers);
                            this.ended = true;
                        }
                    }
                },
                Some(Err(error)) => return Poll::Ready(Some(Err(error.into()))),
                None => this.ended = true,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        (self.ended || self.inner.is_end_stream())
            && self.buffer.is_empty()
            && self.trailers.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use std::collections::VecDeque;

    fn grpc(flag: u8, message: &[u8]) -> Vec<u8> {
        let mut out = vec![flag];
        out.extend_from_slice(&(message.len() as u32).to_be_bytes());
        out.extend_from_slice(message);
        out
    }

    /// Makes `old` `newer` and leaves every other message.
    fn rewrite() -> Rewrite {
        Box::new(|message| (message == b"old").then(|| b"newer".to_vec()))
    }

    #[test]
    fn rewrites_a_gzip_message() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"old").unwrap();
        let message = grpc(GRPC_FLAG_COMPRESSED, &encoder.finish().unwrap());
        assert!(rewrite_framed(&message, false, &rewrite()).is_none());
        let out = rewrite_framed(&message, true, &rewrite()).unwrap();
        let mut plain = Vec::new();
        GzDecoder::new(&out[GRPC_PREFIX_LEN..])
            .read_to_end(&mut plain)
            .unwrap();
        assert_eq!(plain, b"newer");
    }

    /// A body that gives its frames one by one.
    struct Frames(VecDeque<Frame<Bytes>>);

    impl Body for Frames {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            Poll::Ready(self.0.pop_front().map(Ok))
        }
    }

    #[tokio::test]
    async fn a_body_split_across_frames_is_rewritten_and_keeps_its_trailers() {
        let first = grpc(0, b"old");
        let second = grpc(0, b"other");
        let whole = [first.clone(), second.clone()].concat();
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        // Cut inside the first message's prefix and inside the second message.
        let frames = VecDeque::from([
            Frame::data(Bytes::copy_from_slice(&whole[..3])),
            Frame::data(Bytes::copy_from_slice(&whole[3..first.len() + 4])),
            Frame::data(Bytes::copy_from_slice(&whole[first.len() + 4..])),
            Frame::trailers(trailers),
        ]);
        let collected = MessageBody::new(Frames(frames), false, rewrite())
            .collect()
            .await
            .unwrap();
        assert_eq!(collected.trailers().unwrap()["grpc-status"], "0");
        let expected = [grpc(0, b"newer"), second].concat();
        assert_eq!(collected.to_bytes().to_vec(), expected);
    }
}
