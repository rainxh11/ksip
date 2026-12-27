//! One-shot, registration-scoped operator event. No arbitrary SIP origination.
use super::super::command_http::{Listener, Operation};
use super::{
    CallPath, Context, Message, NonZeroU64, SecureRandom, StartLine, SystemRandom, TX_TTL,
    matches_reply, parse,
};
use std::net::SocketAddr;
use zeroize::Zeroizing;

struct Pending {
    flow: NonZeroU64,
    sent: Message,
    deadline: u64,
}

pub(super) struct Trigger {
    http: Listener,
    user: String,
    tenant: String,
    domain: String,
    ws: Option<SocketAddr>,
    wss: Option<SocketAddr>,
    pending: Option<Pending>,
    next: u64,
}

impl Trigger {
    pub(super) fn new(
        config: &ksip_config::Config,
        secrets: &ksip::access::secrets::EnvSecrets,
    ) -> Result<Option<Self>, &'static str> {
        let profile = config
            .access
            .as_ref()
            .ok_or("missing access configuration")?;
        let Some(c) = profile
            .feature_events
            .as_ref()
            .and_then(|f| f.command.as_ref())
        else {
            return Ok(None);
        };
        let token = Zeroizing::new(
            secrets
                .command_token()
                .ok_or("missing command token")?
                .to_owned(),
        );
        Ok(Some(Self {
            http: Listener::bind(c.listen, token, c.sip_user.clone())
                .map_err(|_| "command listener unavailable")?,
            user: c.sip_user.clone(),
            tenant: c.tenant_code.clone(),
            domain: config.domain.clone(),
            ws: profile.ws_advertised,
            wss: profile.wss_advertised,
            pending: None,
            next: 0,
        }))
    }

    pub(super) fn disconnect(&mut self, flow: NonZeroU64) {
        if self.pending.as_ref().is_some_and(|p| p.flow == flow) {
            self.pending = None;
        }
    }

    pub(super) fn matches(&self, flow: NonZeroU64, reply: &Message) -> bool {
        matches!(reply.start_line(), StartLine::Response { .. })
            && self
                .pending
                .as_ref()
                .is_some_and(|p| p.flow == flow && matches_reply(&p.sent, reply))
    }

    pub(super) fn consume(&mut self, flow: NonZeroU64, reply: &Message) -> bool {
        if !self.matches(flow, reply) {
            return false;
        }
        if matches!(
            reply.start_line(),
            StartLine::Response {
                status: 200..=699,
                ..
            }
        ) {
            self.pending = None;
        }
        true
    }

    pub(super) fn service(&mut self, calls: &CallPath, ctx: &mut Context<'_>, now: u64, wall: u64) {
        if self.pending.as_ref().is_some_and(|p| p.deadline <= now) {
            self.pending = None;
        }
        let Some(request) = self.http.poll() else {
            return;
        };
        let success = match request.operation {
            Operation::Notify => self.queue(&request, calls, ctx, now, wall).is_some(),
            Operation::Registration => {
                !request.expired()
                    && calls
                        .command_proof(&self.user, &self.tenant, ctx, now, wall)
                        .is_some()
            }
        };
        request.respond(success);
    }

    fn queue(
        &mut self,
        request: &super::super::command_http::Request,
        calls: &CallPath,
        ctx: &mut Context<'_>,
        now: u64,
        wall: u64,
    ) -> Option<()> {
        if self.pending.is_some() || now < self.next || request.expired() {
            return None;
        }
        let proof = calls.command_proof(&self.user, &self.tenant, ctx, now, wall)?;
        let (transport, host) = if proof.secure {
            ("WSS", self.wss?)
        } else {
            ("WS", self.ws?)
        };
        let mut entropy = [0; 32];
        SystemRandom::new().fill(&mut entropy).ok()?;
        let (branch, call) = entropy.split_at(16);
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let (branch, call) = (hex(branch), hex(call));
        let aor = format!("sip:{}@{}", self.user, self.domain);
        // Unsolicited vendor event, delivered only over the confirmed flow.
        let raw = format!(
            "NOTIFY {} SIP/2.0\r\n\
             Via: SIP/2.0/{transport} {host};branch=z9hG4bK-{branch}\r\n\
             From: <{aor}>;tag={branch}\r\n\
             To: <{aor}>\r\n\
             Call-ID: {call}\r\n\
             CSeq: 1 NOTIFY\r\n\
             Max-Forwards: 70\r\n\
             Event: check-sync\r\n\
             Content-Length: 0\r\n\r\n",
            proof.contact
        );
        let sent = parse(raw.as_bytes())?;
        sent.transaction_fields().ok()?;
        if request.expired() {
            return None;
        }
        ctx.flows.send(proof.flow, raw.into_bytes()).ok()?;
        self.pending = Some(Pending {
            flow: proof.flow,
            sent,
            deadline: now.saturating_add(TX_TTL),
        });
        self.next = now.saturating_add(1000);
        Some(())
    }
}
