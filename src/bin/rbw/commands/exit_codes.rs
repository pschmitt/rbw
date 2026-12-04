// Process exit codes. `rbw` exits 0 on success and:
//
//   1  any other error
//   2  a write was committed on the server but the follow-up (the sync)
//      failed (see `WriteCommitted`)
//   3  not found: no entry, folder, send, ... matched
//   4  the vault is locked, or unlocking failed or was cancelled
//   5  ambiguous: several entries matched where one was needed
//   6  network or server error (the server was unreachable or refused)
//
// `rbw run`/`rbw inject` pass the child's own status through. Code 2 wins
// over the others: a committed write must never look like a plain failure.
//
// The kinds are typed (`Failure`, `rbw::error::Error`) wherever the error
// is raised in this process. The agent only hands its errors over as text
// (`Response::Error`), so for those `classify_agent_message` looks for the
// few stable phrases the agent produces.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    NotFound,
    Locked,
    Ambiguous,
    Network,
}

impl FailureKind {
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::NotFound => 3,
            Self::Locked => 4,
            Self::Ambiguous => 5,
            Self::Network => 6,
        }
    }
}

/// An error with a kind, and the message to show. Search the chain with
/// `failure_kind`, so context added further out does not hide it.
#[derive(Debug)]
pub struct Failure {
    pub kind: FailureKind,
    message: String,
}

impl Failure {
    pub fn new(kind: FailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn not_found(message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self::new(FailureKind::NotFound, message))
    }

    pub fn ambiguous(message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self::new(FailureKind::Ambiguous, message))
    }

    pub fn locked(message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self::new(FailureKind::Locked, message))
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Failure {}

/// Input that was refused for what it says (an empty or duplicate name, a
/// masked value, ...). Exit status 1 like any error; `rbw serve` answers
/// it with 400 rather than 500.
#[derive(Debug)]
pub struct InvalidInput(String);

impl InvalidInput {
    pub fn error(message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self(message.into()))
    }
}

impl std::fmt::Display for InvalidInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for InvalidInput {}

const LOCKED_PHRASES: &[&str] = &[
    "agent is locked",
    "the vault is locked",
    "failed to unlock database",
    "pinentry cancelled",
    "session has expired",
    "Password is incorrect",
];

const NETWORK_PHRASES: &[&str] =
    &["error making api request", "api request returned error"];

/// The kind of a message the agent sent over its socket.
pub fn classify_agent_message(message: &str) -> Option<FailureKind> {
    if LOCKED_PHRASES.iter().any(|p| message.contains(p)) {
        Some(FailureKind::Locked)
    } else if NETWORK_PHRASES.iter().any(|p| message.contains(p)) {
        Some(FailureKind::Network)
    } else {
        None
    }
}

pub fn failure_kind(err: &anyhow::Error) -> Option<FailureKind> {
    if let Some(kind) = err
        .chain()
        .find_map(|e| e.downcast_ref::<Failure>())
        .map(|f| f.kind)
    {
        return Some(kind);
    }
    if let Some(kind) = err.chain().find_map(|e| {
        match e.downcast_ref::<rbw::error::Error>()? {
            rbw::error::Error::Reqwest { .. }
            | rbw::error::Error::RequestFailed { .. }
            | rbw::error::Error::RequestFailedWithBody { .. }
            | rbw::error::Error::RequestUnauthorized => {
                Some(FailureKind::Network)
            }
            rbw::error::Error::IncorrectPassword { .. }
            | rbw::error::Error::PinentryCancelled
            | rbw::error::Error::SessionExpired => Some(FailureKind::Locked),
            _ => None,
        }
    }) {
        return Some(kind);
    }
    err.chain()
        .find_map(|e| classify_agent_message(&e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::{exit_status, ChildExit, WriteCommitted};

    #[test]
    fn typed_kinds_survive_context() {
        let err = Failure::not_found("no entry found").context("rbw get");
        assert_eq!(failure_kind(&err), Some(FailureKind::NotFound));
        assert_eq!(exit_status(&err), 3);
        assert_eq!(format!("{err:#}"), "rbw get: no entry found");
        assert_eq!(exit_status(&Failure::ambiguous("many")), 5);
        assert_eq!(exit_status(&Failure::locked("locked")), 4);
    }

    #[test]
    fn library_errors_are_classified() {
        let err = anyhow::Error::new(rbw::error::Error::RequestFailed {
            status: 502,
        })
        .context("sync");
        assert_eq!(exit_status(&err), 6);
        let err = anyhow::Error::new(rbw::error::Error::PinentryCancelled);
        assert_eq!(exit_status(&err), 4);
    }

    #[test]
    fn agent_text_is_classified() {
        assert_eq!(exit_status(&anyhow::anyhow!("agent is locked")), 4);
        assert_eq!(
            exit_status(&anyhow::anyhow!(
                "failed to sync: api request returned error: 500"
            )),
            6
        );
        assert_eq!(exit_status(&anyhow::anyhow!("something else")), 1);
    }

    #[test]
    fn committed_write_and_child_status_win() {
        let err = Failure::locked("agent is locked").context(WriteCommitted);
        assert_eq!(exit_status(&err), 2);
        let err = anyhow::Error::new(ChildExit(7)).context("run");
        assert_eq!(exit_status(&err), 7);
    }
}
