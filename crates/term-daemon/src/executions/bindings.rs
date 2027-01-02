//! In-memory, fail-closed binding contract. Only tests populate the pool.
//! No API for granting a session, creating a real PTY or changing an owner.
use super::*;
use term_core::CommandState;

type Failure = (StatusCode, String);

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    Create {
        startup_key: String,
    },
    Attach {
        startup_key: String,
        instance_name: String,
    },
    Resume {
        binding_id: String,
        instance_id: String,
        session_id: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct Binding {
    pub(super) binding_id: String,
    instance_id: String,
    instance_name: String,
    session_id: String,
    client_id: String,
}

// A slot is private to exactly one authenticated client. For attach, pin
// the original live session object, never just the spelling of its owner.
// Fresh slots have a generated owner and no anchor. No recycling on loss.
struct Slot {
    client: String,
    dedicated: Arc<PtySession>,
    anchor: Option<Arc<PtySession>>,
    receipt: Option<(Request, Binding)>,
}

#[derive(Default)]
pub(super) struct Pool(Vec<Slot>);

fn valid(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn gone() -> Failure {
    (
        StatusCode::GONE,
        "binding or original session unavailable".into(),
    )
}

fn denied() -> Failure {
    (StatusCode::FORBIDDEN, "binding not granted".into())
}

impl Request {
    fn key(&self) -> Option<&str> {
        match self {
            Self::Create { startup_key } | Self::Attach { startup_key, .. } => Some(startup_key),
            Self::Resume { .. } => None,
        }
    }
}

impl Slot {
    fn live(&self, sessions: &SessionManager) -> bool {
        std::iter::once(&self.dedicated)
            .chain(self.anchor.iter())
            .all(|expected| {
                let snap = expected.snapshot();
                expected.generation_live()
                    && snap.state != CommandState::Exited
                    && sessions
                        .get_for_execution(&snap.id)
                        .is_some_and(|current| Arc::ptr_eq(&current, expected))
            })
    }
}

impl ExecutionRegistry {
    fn exclusive(&self, client: &str, id: &str) -> bool {
        self.grant(client).is_some_and(|g| g.sessions.contains(id))
            && !self
                .clients
                .iter()
                .any(|g| g.client_id != client && g.sessions.contains(id))
    }

    pub(super) fn check_binding(
        &self,
        client: &str,
        req: &SubmitReq,
        session: &Arc<PtySession>,
        sessions: &SessionManager,
    ) -> Result<(), Failure> {
        let pool = self.bindings.lock().unwrap();
        let slot = pool
            .0
            .iter()
            .find(|s| s.dedicated.snapshot().id == req.session_id);
        match (slot, &req.binding_id) {
            (None, None) if !session.is_dedicated() => Ok(()),
            (Some(s), Some(id))
                if s.client == client
                    && self.exclusive(client, &req.session_id)
                    && s.receipt.as_ref().is_some_and(|(_, b)| &b.binding_id == id) =>
            {
                if !Arc::ptr_eq(session, &s.dedicated) || !s.live(sessions) {
                    return Err(gone());
                }
                Ok(())
            }
            _ => Err(denied()),
        }
    }

    pub(crate) fn bind(
        &self,
        client: &str,
        req: Request,
        sessions: &SessionManager,
    ) -> Result<Binding, Failure> {
        if self.grant(client).is_none() {
            return Err(denied());
        }
        if self.journal_error().is_some() {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "execution journal unavailable".into(),
            ));
        }
        let requested = match &req {
            Request::Attach { instance_name, .. } => Some(instance_name.as_str()),
            _ => None,
        };
        if requested.is_some_and(|n| !valid(n) || n.eq_ignore_ascii_case("default"))
            || req.key().is_some_and(|k| !valid(k))
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid instance name or startup key".into(),
            ));
        }

        // One mutex spans replay, allocation, publication and recording. No
        // allocation based on an owner lookup or an untrusted session id.
        let mut pool = self.bindings.lock().unwrap();
        for slot in pool.0.iter().filter(|s| s.client == client) {
            let Some((original, b)) = &slot.receipt else {
                continue;
            };
            match &req {
                Request::Resume {
                    binding_id,
                    instance_id,
                    session_id,
                } => {
                    if binding_id != &b.binding_id {
                        continue;
                    }
                    if instance_id != &b.instance_id || session_id != &b.session_id {
                        return Err(gone());
                    }
                }
                _ if original.key() != req.key() => continue,
                _ if original != &req => {
                    return Err((StatusCode::CONFLICT, "startup key already used".into()));
                }
                _ => {}
            }
            if !self.exclusive(client, &b.session_id) {
                return Err(denied());
            }
            if !slot.live(sessions) {
                return Err(gone());
            }
            return Ok(b.clone());
        }
        if matches!(req, Request::Resume { .. }) {
            return Err(gone());
        }

        // A label may cover many UI sessions. Only a single pinned generation
        // may be offered for that name, even across different clients.
        if let Some(name) = requested {
            let mut anchors = pool
                .0
                .iter()
                .filter_map(|s| s.anchor.as_ref())
                .filter(|a| a.snapshot().owner == name);
            if let Some(first) = anchors.next() {
                if anchors.any(|a| !Arc::ptr_eq(first, a)) {
                    return Err(denied());
                }
            }
        }
        let mut unavailable = false;
        for slot in pool.0.iter_mut().filter(|s| s.client == client) {
            let target = slot.dedicated.snapshot();
            if slot.anchor.is_some() != requested.is_some()
                || requested.is_some_and(|n| n != target.owner)
                || !self.exclusive(client, &target.id)
            {
                continue;
            }
            unavailable = true;
            if slot.receipt.is_some() {
                continue;
            }
            if !valid(&target.owner)
                || target.owner.eq_ignore_ascii_case("default")
                || (slot.anchor.is_none() && !target.owner.starts_with("pb-"))
            {
                return Err(denied());
            }
            // Session IDs identify a generation, not authorization. Resume
            // additionally checks the original Arc and the per-client receipt.
            let binding = Binding {
                binding_id: uuid::Uuid::new_v4().to_string(),
                instance_id: slot
                    .anchor
                    .as_ref()
                    .map_or_else(|| target.id.clone(), |a| a.snapshot().id),
                instance_name: target.owner,
                session_id: target.id,
                client_id: client.to_owned(),
            };
            // Prepare all owned values before publication. Other bind/submit
            // calls cannot inspect the receipt until this pool guard drops.
            let receipt = (req, binding.clone());
            if !sessions.publish_dedicated(&slot.dedicated, slot.anchor.as_ref()) {
                return Err(gone());
            }
            slot.receipt = Some(receipt);
            return Ok(binding);
        }
        if unavailable {
            Err((StatusCode::CONFLICT, "no free dedicated session".into()))
        } else {
            Err(denied())
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
