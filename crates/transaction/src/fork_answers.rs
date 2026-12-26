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
        },
    });
    handled(vec![Action::Media(job)])
}

impl Answer {
    pub fn deadline(&self) -> Option<u64> {
        match self.state {
            State::Pending { deadline, .. } => Some(deadline),
            _ => None,
        }
    }

    pub fn replay(&self, peer: SocketAddr) -> Outcome {
        match &self.state {
            State::Ready(bytes) => handled(vec![Action::Send {
                peer,
                bytes: bytes.clone(),
            }]),
            _ => handled(Vec::new()),
        }
    }

    pub fn current(&self, tx: &Transaction, job: &MediaWork, now: u64) -> bool {
        let State::Pending { response, deadline } = &self.state else {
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
        let answer = &mut tx.fork_answers[index];
        if answer
            .deadline()
            .is_none_or(|deadline| (now >= deadline) != timeout)
        {
            return Vec::new();
        }
        let State::Pending { response, .. } = std::mem::replace(&mut answer.state, State::Failed)
        else {
            return Vec::new();
        };
        let parent = tx.id;
        let source = tx.source;
        let dialog = self.dialogs.iter().position(|d| {
            d.media_id == parent && d.generation == generation && d.callee_tag == answer.tag
        });
        let rewritten = result
            .ok()
            .and_then(|body| response.with_sdp_body(&body).ok());
        let mut actions = Vec::new();
        if let (Some(index), Some(message)) = (dialog, rewritten) {
            let StartLine::Response { status, .. } = message.start_line() else {
                unreachable!("staged an INVITE response")
            };
            let d = &mut self.dialogs[index];
            d.media_ready = true;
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
            let bytes = message.serialize();
            answer.state = State::Ready(bytes.clone());
            actions = self
                .fork_response(
                    parent,
                    *status,
                    handled(vec![Action::Send {
                        peer: source,
                        bytes,
                    }]),
                    now,
                )
                .actions;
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
                    self.fork_response(parent, 500, handled(vec![reply]), now)
                        .actions,
                );
            }
        }
        self.ticket_fork_cleanups(&mut actions);
        actions
    }
}
