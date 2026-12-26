//! Direct registrar calls use the existing native transaction owner and policy pool.
use super::*;
use ksip_transaction::{
    Action, Engine, RegisteredAdmission, RouteDecision,
    flow::{Endpoint, FlowId, ReliableTransport},
};

fn endpoint(flow: &registration::Flow) -> Endpoint {
    Endpoint::Reliable {
        peer: flow.peer,
        transport: if flow.secure {
            ReliableTransport::Wss
        } else {
            ReliableTransport::Ws
        },
        id: FlowId::new(flow.id.get()).expect("nonzero socket identity"),
    }
}

fn bind(
    engine: &mut Engine,
    web: &WebListeners,
    writers: &RefCell<HashMap<SocketAddr, StreamFlow>>,
    flow: &registration::Flow,
) -> bool {
    let Some(output) = web.flows.writer(flow.id) else {
        return false;
    };
    let mut writers = writers.borrow_mut();
    let ep = endpoint(flow);
    if let Some(existing) = writers.get(&flow.peer) {
        return existing.alive()
            && existing.endpoint(flow.peer) == ep
            && engine.bind_registered_web(ep);
    }
    if writers.try_reserve(1).is_err() || !engine.bind_registered_web(ep) {
        return false;
    }
    writers.insert(
        flow.peer,
        StreamFlow {
            id: flow.id.get(),
            tls: flow.secure,
            output: StreamOutput::Web {
                output,
                alive: flow.alive.clone(),
            },
        },
    );
    true
}

/// Keep a closed writer until the last transaction releases its pinned endpoint.
/// Removing it sooner could allow the same peer address to resolve to UDP.
pub(super) fn reap(state: &mut LoopState) {
    let Some(engine) = state.engine.as_mut() else {
        return;
    };
    let now = elapsed_ms(state.clock_start);
    state.stream_flows.borrow_mut().retain(|peer, flow| {
        if !matches!(flow.output, StreamOutput::Web { .. }) {
            return true;
        }
        let ep = flow.endpoint(*peer);
        if !flow.alive() {
            // This profile excludes media. Closing a socket ends its dialogs locally.
            let _ = engine.disconnect_dialog_endpoint(ep, now);
        }
        !engine.release_reliable_endpoint(ep)
    });
}

pub(super) fn receive(
    state: &mut LoopState,
    source: registration::Flow,
    message: ksip_sip::Message,
) {
    let (Some(engine), Some(web), Some(config), Some(registrar), Some(workers), Some(generations)) = (
        state.engine.as_mut(),
        state.web.as_ref(),
        state.config.as_ref(),
        state.registrar.as_mut(),
        state.proxy_workers.as_ref(),
        state.generations.as_ref(),
    ) else {
        return;
    };
    let now = elapsed_ms(state.clock_start);
    let ep = endpoint(&source);
    let correlated = engine.is_correlated_endpoint(&message, ep);
    if !state.admission.allow(source.peer.ip(), now, correlated) {
        return;
    }
    let (outcome, context) = if correlated {
        (engine.receive_endpoint(message, ep, now), None)
    } else {
        if state.drain_requested.load(Ordering::Acquire) {
            return;
        }
        let Some(settings) = config.websocket.as_ref().filter(|w| w.registrar_calls) else {
            return;
        };
        let Some(listener) = (if source.secure {
            settings.wss.as_ref().map(|tls| tls.listen)
        } else {
            settings.ws_listen
        }) else {
            return;
        };
        let Ok(fields) = message.location_invite_websocket(&config.domain, source.secure) else {
            return;
        };
        let admission = RegisteredAdmission {
            source_aor: fields.source_aor,
            source_contact: fields.caller_contact_uri.to_owned(),
            recipient_aor: fields.recipient_aor,
        };
        let Some(proof) = registrar.web_proof(&admission, &source, now / 1000) else {
            // Never challenge or reveal a callee to an unregistered socket.
            if registrar.source_active_flow(
                &admission.source_aor,
                &admission.source_contact,
                &source,
                now / 1000,
            ) && let Ok(response) = message.local_response(480, "Temporarily Unavailable")
                && web.flows.send(source.id, response).is_err()
            {
                state.proxy_send_errors = state.proxy_send_errors.saturating_add(1);
            }
            return;
        };
        if !bind(engine, web, &state.stream_flows, &source) {
            return;
        }
        (
            engine.receive_registered_web(message, ep, admission, now),
            Some((Box::new(proof), listener)),
        )
    };
    let dispatch = Dispatch {
        cluster_routes: None,
        workers,
        generations,
        reload: None,
        media: None,
        logger: &state.logger,
        media_failures: &state.media_failures,
        stream_flows: &state.stream_flows,
    };
    drive_admitted(
        engine,
        dispatch,
        &state.socket,
        outcome.actions,
        now,
        &mut state.proxy_send_errors,
        context,
    );
}

pub(super) fn complete(
    engine: &mut Engine,
    registrar: Option<&mut registration::Server>,
    web: Option<&WebListeners>,
    writers: &RefCell<HashMap<SocketAddr, StreamFlow>>,
    result: proxy::Completion,
    now: u64,
) -> Vec<Action> {
    let (Some(proof), Some(admission), Some(registrar), Some(web)) =
        (result.web, result.admission, registrar, web)
    else {
        return Vec::new();
    };
    let (id, revision) = (result.id, result.revision);
    if engine.registered_web_source(id) != Some(endpoint(proof.source()))
        || !registrar.web_current(&proof, &admission, now / 1000)
    {
        engine.abandon_pending(id, revision);
        return Vec::new();
    }
    let decision = match result.decision {
        proxy::WorkDecision::Location(uri) if bind(engine, web, writers, proof.destination()) => {
            return engine.complete_registered_web(
                id,
                revision,
                &uri,
                &admission,
                proof.destination_uri(),
                endpoint(proof.destination()),
                now,
            );
        }
        proxy::WorkDecision::Native(decision) => decision,
        _ => RouteDecision::Failed,
    };
    engine.complete_route(id, revision, decision, now)
}
