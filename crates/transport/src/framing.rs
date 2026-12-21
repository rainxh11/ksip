//! Bounded stream framing for SIP over byte streams.
//!
//! Each message requires exactly one Content-Length (or compact `l`). The
//! decoder closes on ambiguity rather than attempting stream resynchronization.
use ksip_sip::{Message, ParseError, ParseLimits};

const HARD_BUFFER_LIMIT: usize = 1024 * 1024;
const HARD_EVENT_LIMIT: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    InvalidLimits,
    BufferLimit,
    HeaderLimit,
    InvalidLength,
    MessageTooLarge,
    Malformed(ParseError),
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    Message(Message),
    /// One CRLF was consumed. The transport decides whether to answer a keepalive.
    KeepAlive,
}

/// Incremental decoder with explicit input and per-call output bounds.
pub struct StreamDecoder {
    limits: ParseLimits,
    max_buffer: usize,
    max_events: usize,
    pending: Vec<u8>,
    closed: bool,
}

impl StreamDecoder {
    pub fn new(
        limits: ParseLimits,
        max_buffer: usize,
        max_events: usize,
    ) -> Result<Self, FrameError> {
        if limits.max_message_bytes == 0
            || limits.max_header_bytes == 0
            || limits.max_header_bytes > limits.max_message_bytes
            || limits.max_body_bytes > limits.max_message_bytes
            || max_buffer < limits.max_message_bytes
            || max_buffer > HARD_BUFFER_LIMIT
            || max_events == 0
            || max_events > HARD_EVENT_LIMIT
        {
            return Err(FrameError::InvalidLimits);
        }
        Ok(Self {
            limits,
            max_buffer,
            max_events,
            pending: Vec::new(),
            closed: false,
        })
    }

    /// Append a bounded chunk and emit at most the configured number of events.
    /// Call with an empty slice to drain any queued complete frames. Any framing
    /// or parsing error closes the decoder; callers must close the connection.
    pub fn feed(&mut self, input: &[u8]) -> Result<Vec<StreamEvent>, FrameError> {
        if self.closed {
            return Err(FrameError::Closed);
        }
        let result = self.feed_inner(input);
        if result.is_err() {
            self.pending.clear();
            self.closed = true;
        }
        result
    }

    pub fn buffered_bytes(&self) -> usize {
        self.pending.len()
    }

    fn feed_inner(&mut self, input: &[u8]) -> Result<Vec<StreamEvent>, FrameError> {
        let total = self
            .pending
            .len()
            .checked_add(input.len())
            .ok_or(FrameError::BufferLimit)?;
        if total > self.max_buffer {
            return Err(FrameError::BufferLimit);
        }
        self.pending.extend_from_slice(input);
        let mut events = Vec::new();
        while events.len() < self.max_events && !self.pending.is_empty() {
            if self.pending.starts_with(b"\r\n") {
                self.pending.drain(..2);
                events.push(StreamEvent::KeepAlive);
                continue;
            }
            if self.pending == b"\r" {
                break;
            }
            let Some(end) = self.pending.windows(4).position(|w| w == b"\r\n\r\n") else {
                if self.pending.len() >= self.limits.max_header_bytes {
                    return Err(FrameError::HeaderLimit);
                }
                break;
            };
            let header_end = end + 4;
            if header_end > self.limits.max_header_bytes {
                return Err(FrameError::HeaderLimit);
            }
            let length = content_length(&self.pending[..end])?;
            if length > self.limits.max_body_bytes {
                return Err(FrameError::MessageTooLarge);
            }
            let frame_end = header_end
                .checked_add(length)
                .ok_or(FrameError::MessageTooLarge)?;
            if frame_end > self.limits.max_message_bytes {
                return Err(FrameError::MessageTooLarge);
            }
            if self.pending.len() < frame_end {
                break;
            }
            let message = Message::parse_datagram(&self.pending[..frame_end], &self.limits)
                .map_err(FrameError::Malformed)?;
            self.pending.drain(..frame_end);
            events.push(StreamEvent::Message(message));
        }
        Ok(events)
    }
}

fn content_length(header: &[u8]) -> Result<usize, FrameError> {
    let text = std::str::from_utf8(header).map_err(|_| FrameError::InvalidLength)?;
    let mut found = None;
    for line in text.split("\r\n").skip(1) {
        let (name, value) = line.split_once(':').ok_or(FrameError::InvalidLength)?;
        if name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("l") {
            if found.is_some() {
                return Err(FrameError::InvalidLength);
            }
            let value = value.trim_matches([' ', '\t']);
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(FrameError::InvalidLength);
            }
            found = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| FrameError::InvalidLength)?,
            );
        }
    }
    found.ok_or(FrameError::InvalidLength)
}
