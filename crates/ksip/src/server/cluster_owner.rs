//! Recheck delivery grants on the serialized owner loop before any send.
use super::{Dispatch, LoopState, drive_actions, elapsed_ms};
use ksip_sip::ParseLimits;

pub(super) fn deliver(state: &mut LoopState) {
    let Some(settings) = state
        .config
        .as_ref()
        .and_then(|c| c.registrar.as_ref())
        .and_then(|r| r.cluster.as_ref())
    else {
        return;
    };
    if settings.role != "owner" {
        return;
    }
    let (Some(cluster), Some(registrar), Some(engine), Some(workers), Some(generations)) = (
        &state.cluster,
        &mut state.registrar,
        &mut state.engine,
        &state.proxy_workers,
        &state.generations,
    ) else {
        return;
    };
    let pending = match cluster.borrow_mut().take_delivery() {
        Ok(Some(pending)) => pending,
        _ => return,
    };
    let now = elapsed_ms(state.clock_start);
    let mono = now / 1000;
    let mut outcome = None;
    pending.admit(|request| {
        let Some(identity) = ksip_transaction::cluster_hop::Identity::new(
            request.owner().node.get(), request.owner().epoch.get(), request.scope().tenant(),
            request.scope().aor(), request.revision(), request.flow().get()) else { return false; };
        let Ok(message) = ksip_sip::Message::parse_datagram(request.packet(), &ParseLimits::default()) else { return false; };
        if let Some(existing) = engine.receive_cluster_existing(message.clone(), &identity, now) {
            let accepted = existing.handled;
            outcome = Some(existing);
            return accepted;
        }
        let cluster = cluster.borrow();
        let Ok((contact, peer, native_revision)) = cluster.recheck(request.scope(), request.revision(), request.flow(), mono) else { return false; };
        if !registrar.cluster_recheck(request.scope().aor(), contact, peer, native_revision, mono) { return false; }
        let initial = engine.receive_cluster_initial(message, identity, contact, peer, now);
        let accepted = initial.actions.iter().any(|action| matches!(action, ksip_transaction::Action::Send { peer: target, .. } if *target == peer));
        if accepted { outcome = Some(initial); }
        accepted
    });
    if let Some(outcome) = outcome {
        let dispatch = Dispatch {
            workers,
            generations,
            reload: state.reload.as_ref(),
            media: state.media.as_ref(),
            logger: &state.logger,
            media_failures: &state.media_failures,
            stream_flows: &state.stream_flows,
            cluster_routes: None,
        };
        drive_actions(
            engine,
            dispatch,
            &state.socket,
            outcome.actions,
            now,
            &mut state.proxy_send_errors,
        );
    }
}
