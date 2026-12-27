//! Native answer leases. A new To-tag must not invalidate a sibling's
//! in-flight relay operation, cached response, or dialog target.
use super::*;

pub(super) struct Answer {
    pub id: TransactionId,
    pub tag: String,
    state: State,
}

enum State {
    Pending {
        response: Box<Message>,
        deadline: u64,
        final_response: Option<Box<Message>>,
    },
    Early {
        bytes: Vec<u8>,
        original_response: Box<Message>,
        rewritten_sdp: Vec<u8>,
    },
    Ready(Vec<u8>),
    Failed,
}

fn work(tx: &Transaction, id: TransactionId, message: &Message, peer: SocketAddr) -> MediaWork {
    let Some(Action::Media(mut work)) = media_work(tx, MediaPhase::Answer, message, peer) else {
        unreachable!("only validated, tagged INVITE responses are staged")
    };
    work.id = id;
    // This operation has its own reserved ID and can never be retried.
    work.revision = 1;
    work
}

pub(super) fn failure(id: TransactionId, revision: u64) -> Action {
    Action::MediaFailure {
        id,
        revision,
        phase: MediaPhase::Answer,
    }
}

pub(super) fn stage(
    tx: &mut Transaction,
    id: TransactionId,
    tag: &str,
    response: Message,
    peer: SocketAddr,
    now: u64,
) -> Outcome {
    let job = work(tx, id, &response, peer);
    tx.fork_answers.push(Answer {
        id,
        tag: tag.to_owned(),
        state: State::Pending {
            response: Box::new(response),
            deadline: now.saturating_add(2000),
            final_response: None,
        },
    });
    handled(vec![Action::Media(job)])
}

pub(super) enum Final {
    Pending,
    Ready(Vec<u8>, bool),
    Invalid,
    Ignored,
}

impl Answer {
    pub fn permits_bodyless_provisional(&self) -> bool {
        matches!(self.state, State::Early { .. })
    }

    /// Reuse only an already committed answer, preserving the current response
    /// identity. A different provisional must never receive stale cached bytes.
    pub fn provisional(&mut self, message: &Message) -> Option<Vec<u8>> {
        let State::Early {
            bytes,
            original_response,
            rewritten_sdp,
        } = &mut self.state
        else {
            return None;
        };
        if original_response.as_ref() == message {
            return Some(bytes.clone());
        }
        if message.body() != original_response.body()
            || message.requires_100rel() != Ok(true)
            || original_response.requires_100rel() != Ok(true)
            || !matches!((message.rseq(), original_response.rseq()), (Ok(Some(next)), Ok(Some(previous))) if next > previous)
        {
            return None;
        }
        let rewritten = message.with_sdp_body(rewritten_sdp).ok()?;
        *bytes = rewritten.serialize();
        **original_response = message.clone();
        Some(bytes.clone())
    }

    pub fn abandon_early(&mut self) -> bool {
        let early = match &self.state {
            State::Pending { response, .. } => {
                matches!(response.start_line(), StartLine::Response { status, .. } if *status < 200)
            }
            State::Early { .. } => true,
            State::Ready(_) | State::Failed => false,
        };
        if early {
            self.state = State::Failed;
        }
        early
    }
    pub fn final_response(&mut self, message: Message) -> Final {
        match &mut self.state {
            State::Pending {
                response,
                final_response,
                ..
            } => {
                if final_response.is_some()
                    || matches!(response.start_line(), StartLine::Response { status, .. } if *status >= 200)
                {
                    return Final::Pending;
                }
                if !message.body().is_empty()
                    && (message.body() != response.body()
                        || message.with_sdp_body(message.body()).is_err())
                {
                    return Final::Invalid;
                }
                *final_response = Some(Box::new(message));
                Final::Pending
            }
            State::Early {
                original_response,
                rewritten_sdp,
                ..
            } => {
                if !message.body().is_empty() && message.body() != original_response.body() {
                    return Final::Invalid;
                }
                let result = if message.body().is_empty() {
                    Some(message)
                } else {
                    message.with_sdp_body(rewritten_sdp).ok()
                };
                match result {
                    Some(message) => {
                        let bytes = message.serialize();
                        self.state = State::Ready(bytes.clone());
                        Final::Ready(bytes, true)
                    }
                    None => Final::Invalid,
                }
            }
            State::Ready(bytes) => Final::Ready(bytes.clone(), false),
            State::Failed => Final::Ignored,
        }
    }
    pub fn deadline(&self) -> Option<u64> {
        match self.state {
            State::Pending { deadline, .. } => Some(deadline),
            _ => None,
        }
    }

    pub fn current(&self, tx: &Transaction, job: &MediaWork, now: u64) -> bool {
        let State::Pending {
            response, deadline, ..
        } = &self.state
        else {
            return false;
        };
        self.id == job.id
            && now < *deadline
            && tx.destination.is_some_and(|peer| {
                fork_media_ownership::same_work(job, &work(tx, self.id, response, peer))
            })
    }
}

impl Engine {
    pub(super) fn finish_fork_answer(
        &mut self,
        id: TransactionId,
        revision: u64,
        generation: u64,
        result: Result<Vec<u8>, ()>,
        now: u64,
        timeout: bool,
    ) -> Vec<Action> {
        if revision != 1 {
            return Vec::new();
        }
        let Some((tx, index)) = self
            .transactions
            .iter_mut()
            .filter(|tx| tx.generation == generation)
            .find_map(|tx| {
                let index = tx.fork_answers.iter().position(|answer| answer.id == id)?;
                Some((tx, index))
            })
        else {
            return Vec::new();
        };
        let tx: &mut super::Transaction = tx;
        let answer = &mut tx.fork_answers[index];
        if answer
            .deadline()
            .is_none_or(|deadline| (now >= deadline) != timeout)
        {
            return Vec::new();
        }
        let State::Pending {
            response,
            final_response,
            ..
        } = std::mem::replace(&mut answer.state, State::Failed)
        else {
            return Vec::new();
        };
        let parent = tx.id;
        let source = tx.source;
        let dialog = self.dialogs.iter().position(|d| {
            d.media_id == parent && d.generation == generation && d.callee_tag == answer.tag
        });
        let rewritten = result.ok().and_then(|body| {
            response
                .with_sdp_body(&body)
                .ok()
                .map(|message| (message, body))
        });
        let mut actions = Vec::new();
        if let (Some(index), Some((message, rewritten_sdp))) = (dialog, rewritten) {
            let StartLine::Response { status, .. } = message.start_line() else {
                unreachable!("staged an INVITE response")
            };
            let d = &mut self.dialogs[index];
            let early = *status < 200;
            d.media_ready = !early;
            if !early && let Some(stream) = self.dialog_events.as_mut() {
                d.event = stream.confirm(
                    parent,
                    generation,
                    now,
                    &d.call_id,
                    &d.caller_tag,
                    &d.callee_tag,
                );
            }
            let bytes = message.serialize();
            let identity = early.then(|| (*response).clone());
            answer.state = if early {
                State::Early {
                    bytes: bytes.clone(),
                    original_response: response,
                    rewritten_sdp,
                }
            } else {
                State::Ready(bytes.clone())
            };
            let final_bytes = final_response.and_then(|response| {
                let status = match response.start_line() {
                    StartLine::Response { status, .. } => *status,
                    _ => return None,
                };
                let target = contact_target(&response);
                match answer.final_response(*response) {
                    Final::Ready(bytes, _) => Some((status, bytes, target)),
                    _ => None,
                }
            });
            if let Some((status, _, target)) = &final_bytes {
                d.media_ready = true;
                if let Some(target) = target {
                    d.callee_target = target.clone();
                }
                if let Some(stream) = self.dialog_events.as_mut() {
                    d.event = stream.confirm(
                        parent,
                        generation,
                        now,
                        &d.call_id,
                        &d.caller_tag,
                        &d.callee_tag,
                    );
                }
                tx.last_status = Some(*status);
                tx.deadline = now.saturating_add(LIFETIME);
            }
            actions = self
                .fork_response(
                    parent,
                    *status,
                    handled(vec![Action::Send {
                        peer: source,
                        bytes: bytes.clone(),
                    }]),
                    now,
                    false,
                )
                .actions;
            if let Some(identity) = identity {
                self.observe_media_prack(parent, &identity, &bytes, &actions, now);
            }
            if let Some((status, bytes, _)) = final_bytes {
                actions.extend(
                    self.fork_response(
                        parent,
                        status,
                        handled(vec![Action::Send {
                            peer: source,
                            bytes,
                        }]),
                        now,
                        false,
                    )
                    .actions,
                );
            }
        } else {
            actions.push(failure(id, revision));
            if let Some(index) = dialog {
                actions.push(dialog_delete(&self.dialogs.remove(index)));
            }
            // Never expose the unrewritten response or let a failed tag
            // retire a different answer which is still being processed.
            if tx
                .fork_answers
                .iter()
                .all(|a| matches!(a.state, State::Failed))
                && let Some(reply) = local(&tx.original, source, 500, "Server Internal Error")
            {
                actions.extend(
                    self.fork_response(parent, 500, handled(vec![reply]), now, false)
                        .actions,
                );
            }
        }
        self.ticket_fork_cleanups(&mut actions);
        actions
    }
}
