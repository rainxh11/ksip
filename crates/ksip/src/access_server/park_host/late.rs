//! One additional ordinary mobile registration may join a ringing call.
//! Only the access owner touches the watch and its pending authorization.
use super::*;
use ksip::access::device::DeviceProof;

pub(super) struct Leg {
    pub endpoint: Endpoint,
    pub alias: String,
    pub face: String,
}

pub(super) struct Watch {
    first: DeviceEvent,
    endpoint: Endpoint,
    advertised: SocketAddr,
    saved: ksip_runtime::Continuation,
    dirty: bool,
    pending: bool,
}

pub(super) struct Pending {
    parked: u64,
    revision: u64,
    endpoint: Endpoint,
    device: DeviceEvent,
    deadline: u64,
}

impl Watch {
    pub(super) fn new(
        first: DeviceEvent,
        endpoint: Endpoint,
        advertised: SocketAddr,
        saved: ksip_runtime::Continuation,
    ) -> Self {
        // Recheck after insertion even when REGISTER raced the first grant.
        Self {
            first,
            endpoint,
            advertised,
            saved,
            dirty: true,
            pending: false,
        }
    }

    fn eligible(&self, event: &DeviceEvent) -> bool {
        event.active
            && event.device != self.first.device
            && event.aor == self.first.aor
            && event.tenant == self.first.tenant
            && event.registration_revision > self.first.registration_revision
    }

    pub(super) fn notify(&mut self, event: &DeviceEvent) {
        self.dirty |= self.eligible(event);
    }
}

impl ParkHost {
    fn second_candidate(
        &self,
        ctx: &mut Context<'_>,
        id: u64,
        now_ms: u64,
    ) -> Option<(DeviceProof, Endpoint)> {
        let watch = self.late.get(&id)?;
        let now = now_ms / 1000;
        // The registrar sorts active INVITE contacts by q. Events are hints,
        // not authorization, and refreshes of the first device never qualify.
        let snapshot = ctx
            .registrar
            .snapshot(now, &watch.first.aor, Some("INVITE"))
            .ok()?;
        let mut selected = None;
        for event in self.devices.values().filter(|e| watch.eligible(e)) {
            if self.ordinary.get(&event.device.get().get()) != Some(&event.revision) {
                continue;
            }
            let Ok(proof) = ctx
                .devices
                .recheck_route(now, event, ctx.registrar, |id| ctx.flows.is_live(id))
            else {
                continue;
            };
            let Some(endpoint) = flow_endpoint(ctx, proof.flow) else {
                continue;
            };
            if endpoint == watch.endpoint || endpoint.flow() == watch.endpoint.flow() {
                continue;
            }
            let Some(rank) = snapshot.bindings.iter().position(|binding| {
                binding.binding.uri == proof.contact && binding.metadata.flow_id == Some(proof.flow)
            }) else {
                continue;
            };
            if selected.as_ref().is_none_or(|(best, _, _)| rank < *best) {
                selected = Some((rank, proof, endpoint));
            }
        }
        selected.map(|(_, proof, endpoint)| (proof, endpoint))
    }

    fn close_second(&mut self, id: u64) {
        self.late.remove(&id);
        self.path.close_second(id);
    }

    pub(super) fn service_second(&mut self, ctx: &mut Context<'_>, start: Instant, now_ms: u64) {
        self.late.retain(|id, _| self.path.second_open(*id, now_ms));
        self.late_jobs.retain(|_, job| {
            if now_ms >= job.deadline {
                self.late.remove(&job.parked);
                self.path.close_second(job.parked);
            }
            self.late.contains_key(&job.parked)
        });
        let ready: Vec<_> = self
            .late
            .iter_mut()
            .filter_map(|(id, w)| (!w.pending && std::mem::take(&mut w.dirty)).then_some(*id))
            .collect();
        for id in ready {
            let Some((proof, endpoint)) = self.second_candidate(ctx, id, now_ms) else {
                continue;
            };
            let Some(resume) = self.path.second_resume(id, now_ms) else {
                self.close_second(id);
                continue;
            };
            if self.next == u64::MAX || self.late_jobs.len() >= self.max {
                self.close_second(id);
                continue;
            }
            let key = self.next;
            self.next += 1;
            let deadline = resume.deadline_ms.min(now_ms.saturating_add(2000));
            let watch = self.late.get_mut(&id).expect("owned watch");
            let trigger = policy::ParkingResume {
                late_fork: true,
                registration_revision: proof.event.registration_revision,
                cause: ksip_runtime::Trigger::Registration,
                expires: start + Duration::from_millis(resume.deadline_ms),
                saved: Some(watch.saved.clone()),
            };
            if self
                .policy
                .submit_registered(
                    key,
                    resume.revision,
                    &resume.request,
                    self.pbx,
                    true,
                    Some(&resume.user),
                    start + Duration::from_millis(deadline),
                    resume.generation,
                    Some(trigger),
                )
                .is_err()
            {
                self.close_second(id);
                continue;
            }
            watch.pending = true;
            self.late_jobs.insert(
                key,
                Pending {
                    parked: id,
                    revision: resume.revision,
                    endpoint,
                    device: proof.event,
                    deadline,
                },
            );
        }
    }

    pub(super) fn finish_second(
        &mut self,
        ctx: &mut Context<'_>,
        job: Pending,
        done: policy::Completion,
        no_state: bool,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let id = job.parked;
        if !done.allow
            || !no_state
            || done.revision != job.revision
            || now_ms >= job.deadline
            || !self.path.second_open(id, now_ms)
        {
            self.close_second(id);
            return Ok(());
        }
        let current = self.second_candidate(ctx, id, now_ms);
        let Some((proof, endpoint)) = current
            .filter(|(proof, endpoint)| proof.event == job.device && *endpoint == job.endpoint)
        else {
            // Never transfer a grant across device, registration or flow
            // revisions. A newer candidate needs a fresh authorization.
            if let Some(watch) = self.late.get_mut(&id) {
                watch.pending = false;
                watch.dirty = true;
            }
            return Ok(());
        };
        let Some(watch) = self.late.remove(&id) else {
            return Ok(());
        };
        let secure = matches!(
            endpoint,
            Endpoint::Reliable {
                transport: ReliableTransport::Wss,
                ..
            }
        );
        let Some(advertised) = (if secure {
            self.wss_advertised
        } else {
            self.ws_advertised
        }) else {
            self.path.close_second(id);
            return Ok(());
        };
        let actions =
            self.path
                .append_second(id, &proof, endpoint, watch.advertised, advertised, now_ms);
        self.path.close_second(id);
        let Some(actions) = actions else {
            return Ok(());
        };
        let [Action::Send { bytes, .. }] = actions.as_slice() else {
            return Err("invalid late branch action");
        };
        let request = Message::parse_datagram(bytes, &ParseLimits::default())
            .map_err(|_| "invalid late branch")?;
        let alias = contact_uri(&request).ok_or("missing late contact")?;
        let transport = if secure { "wss" } else { "ws" };
        self.calls.get_mut(&id).ok_or("missing parked call")?.second = Some(Leg {
            endpoint,
            alias,
            face: format!("sip:{advertised};transport={transport};lr"),
        });
        self.send_path(ctx, id, actions)
    }
}
