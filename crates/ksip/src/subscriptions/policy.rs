//! One bounded worker for the immutable, non-reloadable registrar policy.
use super::Watch;
use crate::generation::Generation;
use ksip_runtime::{Decision, Header, Metadata, Request, Transport};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
};

pub(super) struct Policy {
    input: SyncSender<(u64, Request, String)>,
    pub results: Receiver<(u64, bool)>,
    listener: SocketAddr,
}

impl Policy {
    pub fn start(generation: Arc<Generation>, listener: SocketAddr) -> std::io::Result<Self> {
        let (input, jobs) = sync_channel::<(u64, Request, String)>(32);
        let (output, results) = sync_channel(32);
        std::thread::Builder::new().name("subscription-policy".into()).spawn(move || {
            while let Ok((id, request, target)) = jobs.recv() {
                let allow = generation.legacy_runtime().is_some_and(|runtime| {
                    matches!(runtime.invoke_for_proxy(&generation.init, request),
                        Ok(Ok(Decision::Relay(proposal))) if proposal.listener.is_none() && proposal.uri == target)
                });
                if output.send((id,allow)).is_err(){ break; }
            }
        })?;
        Ok(Self {
            input,
            results,
            listener,
        })
    }

    pub fn submit(&self, id: u64, watch: &Watch) -> bool {
        let Some((user, _)) = watch.target.split_once('@') else {
            return false;
        };
        let proposal = format!("{user}@events.invalid");
        let request = Request {
            metadata: Metadata {
                method: "SUBSCRIBE".into(),
                request_uri: watch.target.clone(),
                protocol: Transport::Udp,
                source_address: watch.phone.to_string(),
                listener: self.listener.to_string(),
                transaction_id: Some(id.to_string()),
                revision: watch.revision,
            },
            headers: vec![
                Header {
                    name: "From".into(),
                    value: format!("<{}>", watch.source).into_bytes(),
                },
                Header {
                    name: "Event".into(),
                    value: match watch.event.package {
                        super::Package::Dialog => b"dialog".to_vec(),
                        super::Package::Presence => b"presence".to_vec(),
                        super::Package::Feature => return false,
                    },
                },
            ],
            body: Vec::new(),
        };
        self.input.try_send((id, request, proposal)).is_ok()
    }
}
