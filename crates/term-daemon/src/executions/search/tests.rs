use super::*;
use crate::executions::bindings::tests::{fresh, provision};
use crate::executions::tests::{client, req, setup, wait_state};
use std::io::Write;

fn query(pattern: &str) -> Query {
    Query {
        version: 1,
        kind: Kind::SearchText,
        root_id: "docs".into(),
        relative_path: "示例 file.txt".into(),
        pattern: pattern.into(),
        match_mode: Mode::Regex,
        first: 2,
    }
}

fn fixture(tmp: &std::path::Path, binding: String) -> Root {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    // Trusted, unique test directory. No user input participates in opening.
    let mut file = options.open(tmp.join("示例 file.txt")).unwrap();
    file.write_all(b"ACP synthetic-private-body\nother\nsh\nACP|sh\n")
        .unwrap();
    Root {
        client: "a".into(),
        session: "x".into(),
        binding,
        id: "docs".into(),
        name: "示例 file.txt".into(),
        generation: uuid::Uuid::new_v4(),
        file: Mutex::new(file),
    }
}

fn request(root: &Root, key: &str, q: Query) -> SubmitReq {
    let mut r = req(key, "");
    r.session_id = root.session.clone();
    r.binding_id = Some(root.binding.clone());
    r.command = None;
    r.operation = Some(q);
    r
}

#[tokio::test]
async fn search_end_to_end_and_no_shell_fallback() {
    let (reg, sessions, tmp, _, legacy) = setup(
        vec![client("a", "one", &["x"]), client("b", "two", &["y"])],
        None,
    );
    let mut reg = reg.with_test_options(Duration::from_millis(300), 64);
    let sink = provision(&reg, "a", "x", None);
    let b = reg.bind("a", fresh("one"), &sessions).unwrap();
    let root = Arc::new(fixture(&tmp, b.binding_id));
    let run = |key| request(&root, key, query("ACP|sh"));
    assert!(reg.submit("a", run("disabled"), &sessions).is_err());
    reg.search_root = Some(root.clone());
    let mut both = run("both");
    both.command = Some("echo never".into());
    assert!(reg.submit("a", both, &sessions).is_err());
    let mut neither = run("neither");
    neither.operation = None;
    assert!(reg.submit("a", neither, &sessions).is_err());
    assert!(reg.submit("b", run("bad"), &sessions).is_err());
    let mut wrong = run("wrong");
    wrong.binding_id = None;
    assert!(reg.submit("a", wrong, &sessions).is_err());
    for (id, path) in [("other", "示例 file.txt"), ("docs", "other.txt")] {
        let mut q = query("ACP");
        q.root_id = id.into();
        q.relative_path = path.into();
        assert!(reg
            .submit("a", request(&root, "deny", q), &sessions)
            .is_err());
    }
    for (key, mode, expected) in [
        (
            "regex",
            Mode::Regex,
            serde_json::json!({"kind":"search_text","count":2,"lines":[1,3],"more":true}),
        ),
        (
            "literal",
            Mode::Literal,
            serde_json::json!({"kind":"search_text","count":1,"lines":[4],"more":false}),
        ),
    ] {
        let mut q = query("ACP|sh");
        q.match_mode = mode;
        let (v, created) = reg
            .submit("a", request(&root, key, q.clone()), &sessions)
            .unwrap();
        assert!(created);
        let done = wait_state(&reg, "a", &v.execution_id, ExecutionState::Exited).await;
        assert_eq!(done.exit_code, Some(0));
        let (ev, gap) = reg.events("a", &v.execution_id, 0).unwrap();
        assert!(!gap);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(ev.last().unwrap().detail.as_ref().unwrap())
                .unwrap(),
            expected
        );
        assert!(reg.events("b", &v.execution_id, 0).is_none());
        assert!(
            !reg.submit("a", request(&root, key, q), &sessions)
                .unwrap()
                .1
        );
        assert_eq!(
            reg.submit("a", request(&root, key, query("other")), &sessions)
                .unwrap_err()
                .0,
            StatusCode::CONFLICT
        );
    }
    for (key, pattern, state) in [
        ("block", "id_rsa", ExecutionState::Blocked),
        ("approve", "git push", ExecutionState::Denied),
    ] {
        let (v, _) = reg
            .submit("a", request(&root, key, query(pattern)), &sessions)
            .unwrap();
        wait_state(&reg, "a", &v.execution_id, state).await;
    }
    let (v, _) = reg.submit("a", run("cancel"), &sessions).unwrap();
    reg.cancel("a", &v.execution_id, &sessions).unwrap();
    wait_state(&reg, "a", &v.execution_id, ExecutionState::Cancelled).await;
    for name in [
        "audit.jsonl",
        "executions.jsonl",
        "executions-journal.jsonl",
    ] {
        let log = std::fs::read_to_string(tmp.join(name)).unwrap();
        for secret in ["synthetic-private-body", "ACP|sh", "示例 file.txt"] {
            assert!(!log.contains(secret));
        }
    }
    assert!(sink.lock().unwrap().is_empty() && legacy.lock().unwrap().is_empty());
    drop(root);
    drop(reg);
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn exact_corpus_and_strict_schema() {
    let mut before = 0;
    let mut after = 0;
    for pattern in ["ACP|sh", "abc|bash", "foo|pwsh", "bar|iex", "normal"] {
        let shell=format!("Select-String -LiteralPath 'C:\\docs\\示例 file.txt' -Pattern '{pattern}' | Select-Object -First 2");
        before += usize::from(
            classify_submission(&shell, term_core::ShellKind::Pwsh).level != RiskLevel::Safe,
        );
        let q = query(pattern);
        assert!(q.valid());
        after += usize::from(q.policy().level != RiskLevel::Safe);
    }
    assert_eq!((before, after), (4, 0));
    for bad in [
        "id_rsa",
        "git push",
        "invoke-expression",
        "remove-item -recurse -force",
        "shutdown now",
    ] {
        let q = query(bad);
        assert!(q.valid() && q.policy().level != RiskLevel::Safe);
    }
    for bad in ["", "a|", "a.*", "(?=x)", "x\ny", "a|b|c|d|e|f|g|h|i"] {
        assert!(!query(bad).valid());
    }
    for path in [
        r"\windows.txt",
        r"\\host\s\f.txt",
        r"\\?\C:\f.txt",
        "C:/f.txt",
        "f:stream.txt",
        "../f.txt",
        "a/b.txt",
        "a\\b.txt",
        "a.txt.",
        "a\0.txt",
    ] {
        let mut q = query("safe");
        q.relative_path = path.into();
        assert!(!q.valid());
    }
    let mut q = query("safe");
    q.version = 2;
    assert!(!q.valid());
    q.version = 1;
    q.first = 0;
    assert!(!q.valid());
    let mut value = serde_json::to_value(&q).unwrap();
    value["script"] = true.into();
    assert!(serde_json::from_value::<Query>(value).is_err());
    assert!(serde_json::from_str::<SubmitReq>(
        r#"{"idempotency_key":"x","session_id":"x","command":"echo","operation":null}"#
    )
    .is_err());
}

#[test]
fn same_handle_and_bounded_scan() {
    let tmp = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir(&tmp).unwrap();
    let root = fixture(&tmp, "fixture".into());
    let q = query("missing");
    assert!(root.scan(&q, || Ok(())).unwrap().contains("\"count\":0"));
    assert_eq!(
        root.scan(&q, || Err(ExecutionState::Cancelled)),
        Err(ExecutionState::Cancelled)
    );
    assert_eq!(
        root.scan(&q, || Err(ExecutionState::DeadlineExceeded)),
        Err(ExecutionState::DeadlineExceeded)
    );
    let path = tmp.join(&root.name);
    let link = tmp.join("alias.txt");
    if std::fs::hard_link(&path, &link).is_ok() {
        assert!(root.scan(&q, || Ok(())).is_err());
        std::fs::remove_file(&link).unwrap();
    } else {
        #[cfg(not(windows))]
        panic!("fixture mutation unexpectedly denied");
    }
    if std::fs::rename(&path, tmp.join("original.txt")).is_ok() {
        std::fs::write(&path, b"missing").unwrap();
        assert!(root.scan(&q, || Ok(())).unwrap().contains("\"count\":0"));
    } else {
        #[cfg(not(windows))]
        panic!("fixture mutation unexpectedly denied");
    }
    for bytes in [
        vec![0xff],
        vec![0],
        vec![b'a'; MAX_LINE + 1],
        vec![b'a'; MAX_BYTES + 1],
    ] {
        {
            let mut file = root.file.lock().unwrap();
            file.set_len(0).unwrap();
            file.rewind().unwrap();
            file.write_all(&bytes).unwrap();
        }
        assert!(root.scan(&q, || Ok(())).is_err());
    }
    drop(root);
    std::fs::remove_dir_all(tmp).unwrap();
}

#[cfg(windows)]
#[test]
fn windows_reparse_and_hardlink_metadata_fail_closed() {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    assert!(regular_attributes(FILE_ATTRIBUTE_NORMAL, 1));
    assert!(!regular_attributes(FILE_ATTRIBUTE_DIRECTORY, 1));
    assert!(!regular_attributes(FILE_ATTRIBUTE_REPARSE_POINT, 1));
    assert!(!regular_attributes(
        FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY,
        1
    ));
    assert!(!regular_attributes(FILE_ATTRIBUTE_NORMAL, 2));
    assert!(!regular_attributes(FILE_ATTRIBUTE_NORMAL, 0));
}
