//! One explicitly granted, already open synthetic file. No pathname from a
//! request is ever opened. Only cfg(test) constructs a Root.
use super::*;
use std::fs::File;
use std::io::{Read, Seek};
use term_core::{policy, PolicyDecision};

const MAX_BYTES: usize = 1 << 20;
const MAX_LINE: usize = 16 << 10;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    SearchText,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Literal,
    Regex,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    version: u8,
    kind: Kind,
    root_id: String,
    relative_path: String,
    pattern: String,
    match_mode: Mode,
    first: u8,
}

pub(super) struct Root {
    client: String,
    session: String,
    binding: String,
    id: String,
    name: String,
    generation: uuid::Uuid,
    file: Mutex<File>,
}

pub(super) enum Action {
    Shell(String),
    Search(Query, Arc<Root>),
}

impl Action {
    pub(super) fn prepare(
        reg: &ExecutionRegistry,
        client: &str,
        req: &SubmitReq,
        q: &Query,
    ) -> Result<Self, (StatusCode, String)> {
        let denied = || (StatusCode::FORBIDDEN, "search scope unavailable".into());
        if !q.valid() {
            return Err((StatusCode::BAD_REQUEST, "unsupported search".into()));
        }
        let root = reg.search_root.as_ref().ok_or_else(denied)?;
        if root.client != client
            || root.session != req.session_id
            || req.binding_id.as_ref() != Some(&root.binding)
            || root.id != q.root_id
            || root.name != q.relative_path
        {
            return Err(denied());
        }
        Ok(Self::Search(q.clone(), root.clone()))
    }

    pub(super) fn identity(&self) -> String {
        match self {
            Self::Shell(command) => command.clone(),
            Self::Search(q, root) => {
                serde_json::to_string(&(q, root.generation.to_string())).expect("typed query")
            }
        }
    }
}

impl Query {
    fn valid(&self) -> bool {
        let path = &self.relative_path;
        let valid_pattern = !self.pattern.is_empty()
            && self.pattern.len() <= 256
            && !self.pattern.chars().any(char::is_control);
        self.version == 1
            && (1..=32).contains(&self.first)
            && (1..=64).contains(&self.root_id.len())
            && self
                .root_id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            && (1..=180).contains(&path.len())
            && path.ends_with(".txt")
            && path.chars().next().is_some_and(char::is_alphanumeric)
            && path
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.'))
            && !path.contains("..")
            && valid_pattern
            && match self.match_mode {
                Mode::Literal => true,
                // Strict regular-language subset: alternation of plain strings.
                Mode::Regex => {
                    self.pattern.split('|').count() <= 8
                        && self.pattern.split('|').all(|s| {
                            !s.is_empty()
                                && s.chars()
                                    .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '_' | '-'))
                        })
                }
            }
    }

    pub(super) fn policy(&self) -> PolicyDecision {
        let path = policy::evaluate_command(&format!("/{}", self.relative_path));
        let pattern = policy::evaluate_search_pattern(&self.pattern);
        if path.level == RiskLevel::Blocked || pattern.level == RiskLevel::Safe {
            path
        } else {
            pattern
        }
    }

    fn matches(&self, line: &str) -> bool {
        match self.match_mode {
            Mode::Literal => line.contains(self.pattern.as_str()),
            Mode::Regex => self.pattern.split('|').any(|s| line.contains(s)),
        }
    }
}

#[cfg(windows)]
fn single_regular(file: &File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, GetFileType, BY_HANDLE_FILE_INFORMATION, FILE_TYPE_DISK,
    };
    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: File owns the live handle throughout. Only inspect a fully
    // initialized structure after successful Win32 completion.
    unsafe {
        let h = file.as_raw_handle();
        if GetFileType(h) != FILE_TYPE_DISK || GetFileInformationByHandle(h, info.as_mut_ptr()) == 0
        {
            return false;
        }
        let info = info.assume_init();
        regular_attributes(info.dwFileAttributes, info.nNumberOfLinks)
    }
}

#[cfg(windows)]
fn regular_attributes(attrs: u32, links: u32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    links == 1 && attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
}

#[cfg(unix)]
fn single_regular(file: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    file.metadata().is_ok_and(|m| m.is_file() && m.nlink() == 1)
}

#[cfg(not(any(unix, windows)))]
fn single_regular(_: &File) -> bool {
    false
}

impl Root {
    fn scan(
        &self,
        q: &Query,
        check: impl Fn() -> Result<(), ExecutionState>,
    ) -> Result<String, ExecutionState> {
        let fail = ExecutionState::Failed;
        check()?;
        let mut file = self.file.try_lock().map_err(|_| fail)?;
        if !single_regular(&file) {
            return Err(fail);
        }
        file.rewind().map_err(|_| fail)?;
        let mut data = Vec::new();
        let mut chunk = [0; 8192];
        loop {
            check()?;
            let limit = chunk.len().min(MAX_BYTES + 1 - data.len());
            let n = file.read(&mut chunk[..limit]).map_err(|_| fail)?;
            if n == 0 {
                break;
            }
            if data.len() + n > MAX_BYTES || chunk[..n].contains(&0) {
                return Err(fail);
            }
            data.extend_from_slice(&chunk[..n]);
        }
        let mut lines = Vec::new();
        let mut more = false;
        for (i, line) in std::str::from_utf8(&data)
            .map_err(|_| fail)?
            .lines()
            .enumerate()
        {
            check()?;
            if line.len() > MAX_LINE {
                return Err(fail);
            }
            if !more && q.matches(line) {
                if lines.len() == usize::from(q.first) {
                    more = true;
                } else {
                    lines.push(i + 1);
                }
            }
        }
        if !single_regular(&file) {
            return Err(fail);
        }
        check()?;
        Ok(
            serde_json::json!({"kind":"search_text","count":lines.len(),"lines":lines,"more":more})
                .to_string(),
        )
    }
}

impl ExecutionRegistry {
    pub(super) async fn drive_search(
        &self,
        id: &str,
        session: &Arc<PtySession>,
        q: Query,
        root: Arc<Root>,
        deadline: Instant,
    ) {
        // submit_claimed stays false: cancel never sends Ctrl+C to a PTY.
        for state in [ExecutionState::Dispatching, ExecutionState::Running] {
            if !self.transition(id, state, None, Some("search_text_v1".into()), None) {
                return;
            }
        }
        let registry = self.clone();
        let execution = id.to_owned();
        let target = session.clone();
        let client = root.client.clone();
        let worker = tokio::task::spawn_blocking(move || {
            root.scan(&q, || {
                let (terminal, cancel, _) = registry.flags(&execution);
                if terminal || cancel {
                    return Err(ExecutionState::Cancelled);
                }
                if Instant::now() >= deadline {
                    return Err(ExecutionState::DeadlineExceeded);
                }
                if !target.managed_still_valid(&root.client, &execution) {
                    return Err(ExecutionState::Failed);
                }
                Ok(())
            })
        });
        let result = match tokio::time::timeout_at(deadline.into(), worker).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(ExecutionState::Failed),
            Err(_) => Err(ExecutionState::DeadlineExceeded),
        };
        let (state, code, detail) = match result {
            Ok(summary)
                if session.managed_still_valid(&client, id) && Instant::now() < deadline =>
            {
                (ExecutionState::Exited, Some(0), Some(summary))
            }
            Ok(_) => (ExecutionState::Failed, None, None),
            Err(state) => (state, None, None),
        };
        self.transition(id, state, code, None, detail);
    }
}

#[cfg(test)]
mod tests;
