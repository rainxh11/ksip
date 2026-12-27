//! Direct PBX delivery to two already connected mobile registrations.
//! A single policy job authorizes the exact pair under one registrar revision.
use super::*;

#[derive(PartialEq, Eq)]
pub(super) struct Leg {
    event: DeviceEvent,
    contact: String,
    endpoint: Endpoint,
    advertised: SocketAddr,
}

pub(super) type Pair = [Leg; 2];

impl Leg {
    fn native(&self) -> (Endpoint, &str, SocketAddr) {
        (self.endpoint, &self.contact, self.advertised)
    }

    fn dialog(&self, action: &Action) -> Result<(String, late::Leg), &'static str> {
        let Action::Send { peer, bytes } = action else {
            return Err("invalid live branch");
        };
        if *peer != self.endpoint.peer() {
            return Err("mismatched live branch");
        }
        let message = Message::parse_datagram(bytes, &ParseLimits::default())
            .map_err(|_| "invalid live INVITE")?;
        let call_id = message
            .transaction_fields()
            .map_err(|_| "invalid live call")?
            .call_id
            .to_owned();
        let alias = contact_uri(&message).ok_or("missing live contact")?;
        let face = message
            .header_values("record-route")
            .next()
            .and_then(|rr| rr.strip_prefix('<')?.strip_suffix('>'))
            .ok_or("missing live listener")?
            .to_owned();
        Ok((
            call_id,
            late::Leg {
                endpoint: self.endpoint,
                alias,
                face,
            },
        ))
    }
}

impl ParkHost {
    pub(super) fn live_pair(
        &self,
        ctx: &mut Context<'_>,
        tenant: &str,
        aor: &str,
        now: u64,
    ) -> Option<(Pair, u64)> {
        let calls = ctx.calls?;
        let snapshot = ctx.registrar.snapshot(now, aor, Some("INVITE")).ok()?;
        if snapshot.bindings.len() < 2 {
            return None;
        }
        // The registrar sorts by descending q. Only ordinary authenticated
        // registrations qualify. A wake/decline cannot join an unrelated call.
        let mut ranked = BTreeMap::new();
        for (key, event) in &self.devices {
            if !event.active
                || event.aor != aor
                || event.tenant != tenant
                || self.ordinary.get(key) != Some(&event.revision)
            {
                continue;
            }
            let Ok(proof) = ctx
                .devices
                .recheck_route(now, event, ctx.registrar, |id| ctx.flows.is_live(id))
            else {
                continue;
            };
            if !calls.authorizes_leg(ctx, &proof) {
                continue;
            }
            let Some(rank) = snapshot.bindings.iter().position(|b| {
                b.metadata.flow_id == Some(proof.flow) && b.binding.uri == proof.contact
            }) else {
                continue;
            };
            let endpoint = flow_endpoint(ctx, proof.flow)?;
            let advertised = if ctx.flows.flow(proof.flow)?.secure {
                self.wss_advertised?
            } else {
                self.ws_advertised?
            };
            let leg = Leg {
                event: proof.event,
                contact: proof.contact,
                endpoint,
                advertised,
            };
            if ranked.insert(rank, leg).is_some() {
                return None;
            }
        }
        let mut legs = ranked.into_values();
        let a = legs.next()?;
        let b = legs.find(|other| {
            other.endpoint.flow() != a.endpoint.flow()
                && other.contact != a.contact
                && other.event.device != a.event.device
        })?;
        Some(([a, b], snapshot.revision))
    }

    pub(super) fn finish_live(
        &mut self,
        ctx: &mut Context<'_>,
        job: u64,
        mut pending: Pending,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let Target::Live(pair) = &pending.target else {
            return Err("missing live pair");
        };
        let valid = self
            .live_pair(
                ctx,
                &pending.identity.tenant,
                &pending.identity.aor,
                now_ms / 1000,
            )
            .is_some_and(|(current, revision)| {
                revision == pending.registration_baseline && current == **pair
            });
        if !valid {
            let actions = pending.engine.complete_route(
                pending.transaction,
                pending.revision,
                RouteDecision::Reply {
                    status: 480,
                    reason: "Temporarily Unavailable".into(),
                },
                now_ms,
            );
            pending.waiting = false;
            self.pending.insert(job, pending);
            return Self::send_pbx(ctx, actions);
        }
        let result = self.path.fork_live(
            pending.engine,
            pending.transaction,
            pending.revision,
            pending.identity.clone(),
            [pair[0].native(), pair[1].native()],
            now_ms,
            pending.generation.clone(),
        );
        let (id, actions) = match result {
            Ok(value) => value,
            Err(failure) => {
                pending.engine = *failure.engine;
                pending.waiting = false;
                self.pending.insert(job, pending);
                return Self::send_pbx(ctx, failure.actions);
            }
        };
        let [first, second] = actions.as_slice() else {
            return Err("incomplete live fork");
        };
        let (call_id, primary) = pair[0].dialog(first)?;
        let (other_id, second) = pair[1].dialog(second)?;
        if call_id != other_id {
            return Err("mismatched live call");
        }
        self.calls.insert(
            id,
            Call {
                trace: pending.trace,
                generation_id: pending.generation.id,
                tenant: pending.identity.tenant,
                aor: pending.identity.aor,
                call_id,
                wake: None,
                saved: None,
                deadline_ms: 0,
                endpoint: Some(primary.endpoint),
                ws_face: Some(primary.face),
                ws_alias: Some(primary.alias),
                pbx_alias: None,
                second: Some(second),
                cancel: true,
            },
        );
        self.send_path(ctx, id, actions)
    }
}
