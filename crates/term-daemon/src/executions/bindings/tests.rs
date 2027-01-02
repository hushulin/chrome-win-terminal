use super::*;
use crate::executions::tests::{client, req, setup, wait_state};
use crate::pty_session::tests::build_mock_session_with_owner;
use term_core::ShellKind;

pub(in crate::executions) fn provision(
    reg: &ExecutionRegistry,
    client: &str,
    id: &str,
    anchor: Option<&Arc<PtySession>>,
) -> Arc<Mutex<Vec<u8>>> {
    let owner = anchor.map_or_else(
        || format!("pb-{}", uuid::Uuid::new_v4().simple()),
        |a| a.snapshot().owner,
    );
    let (mut dedicated, written, _) =
        build_mock_session_with_owner(id, Some(&owner), ShellKind::Pwsh, reg.audit.clone());
    PtySession::dedicate_mock(&mut dedicated, anchor);
    reg.bindings.lock().unwrap().0.push(Slot {
        client: client.into(),
        dedicated,
        anchor: anchor.cloned(),
        receipt: None,
    });
    written
}

pub(in crate::executions) fn fresh(key: &str) -> Request {
    Request::Create {
        startup_key: key.into(),
    }
}

fn attach(name: &str) -> Request {
    Request::Attach {
        instance_name: name.into(),
        startup_key: "start".into(),
    }
}

fn resume(b: &Binding) -> Request {
    Request::Resume {
        binding_id: b.binding_id.clone(),
        session_id: b.session_id.clone(),
        instance_id: b.instance_id.clone(),
    }
}

#[test]
fn concurrent_creation_is_unique_and_retry_is_atomic() {
    let (reg, sessions, tmp, _, _) = setup(vec![client("a", "fixture", &["x", "y"])], None);
    provision(&reg, "a", "x", None);
    provision(&reg, "a", "y", None);
    let barrier = std::sync::Barrier::new(4);
    let answers = std::thread::scope(|scope| {
        let handles = ["first", "second", "first", "second"].map(|key| {
            let start = &barrier;
            let r = &reg;
            let s = &sessions;
            scope.spawn(move || {
                start.wait();
                r.bind("a", fresh(key), s).unwrap()
            })
        });
        handles.map(|h| h.join().unwrap())
    });
    assert_eq!(answers[0], answers[2]);
    assert_eq!(answers[1], answers[3]);
    assert_ne!(answers[0].instance_name, answers[1].instance_name);
    assert_ne!(answers[0].session_id, answers[1].session_id);
    assert_eq!(sessions.list().len(), 1); // Only the ordinary fixture is visible.
    for b in &answers {
        assert!(b.instance_name.starts_with("pb-"));
        assert!(sessions.list_by_owner(Some(&b.instance_name)).is_empty());
        assert!(sessions.get(&b.session_id).is_none());
        assert!(!sessions.remove(&b.session_id));
        let live = sessions.get_for_execution(&b.session_id).unwrap();
        assert_eq!(live.snapshot().owner, b.instance_name);
    }
    assert_eq!(
        reg.bind("a", fresh("third"), &sessions).unwrap_err().0,
        StatusCode::CONFLICT
    );
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn strict_attach_pins_client_generation_and_session() {
    let (reg, sessions, tmp, _, _) = setup(
        vec![client("a", "one", &["x"]), client("b", "two", &["y"])],
        None,
    );
    let anchor = || {
        build_mock_session_with_owner("anchor", Some("Eric"), ShellKind::Pwsh, reg.audit.clone()).0
    };
    let original = anchor();
    sessions.insert_for_test("anchor".into(), original.clone());
    provision(&reg, "a", "x", Some(&original));
    provision(&reg, "b", "y", Some(&original));
    for bad in [
        "",
        " ",
        " Eric",
        "Eric ",
        "default",
        "DEFAULT",
        "../x",
        "x\ny",
        &"x".repeat(65),
    ] {
        assert_eq!(
            reg.bind("a", attach(bad), &sessions).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
    }
    assert!(serde_json::from_str::<Request>(
        r#"{"mode":"create","startup_key":"k","client_id":"b"}"#
    )
    .is_err());
    assert!(reg.bind("a", attach("eric"), &sessions).is_err());
    assert!(reg.bind("a", attach("missing"), &sessions).is_err());
    assert_eq!(sessions.list().len(), 2);
    let a = reg.bind("a", attach("Eric"), &sessions).unwrap();
    let b = reg.bind("b", attach("Eric"), &sessions).unwrap();
    assert_eq!(a.instance_id, b.instance_id);
    assert_eq!(a.session_id, "x");
    assert_eq!(b.session_id, "y");
    assert_eq!(reg.bind("a", resume(&a), &sessions).unwrap(), a);
    assert_eq!(
        reg.bind("a", fresh("start"), &sessions).unwrap_err().0,
        StatusCode::CONFLICT
    );
    assert!(reg.bind("b", resume(&a), &sessions).is_err());
    let mut stale = a.clone();
    stale.instance_id = "wrong".into();
    assert!(reg.bind("a", resume(&stale), &sessions).is_err());
    assert!(sessions.get("anchor").is_some());
    assert_eq!(sessions.list_by_owner(Some("Eric")).len(), 1);
    sessions.get_for_execution("x").unwrap().kill();
    assert!(reg.bind("a", resume(&a), &sessions).is_err());
    assert!(reg.bind("a", attach("Eric"), &sessions).is_err());
    sessions.insert_for_test("anchor".into(), anchor());
    assert_eq!(
        reg.bind("b", resume(&b), &sessions).unwrap_err().0,
        StatusCode::GONE
    );
    let _ = std::fs::remove_dir_all(tmp);
}

#[tokio::test]
async fn bound_submissions_require_the_grant_and_still_gate() {
    let (reg, sessions, tmp, _, _) = setup(
        vec![client("a", "one", &["x"]), client("b", "two", &["x2"])],
        None,
    );
    provision(&reg, "b", "not-granted", None);
    assert_eq!(
        reg.bind("b", fresh("first"), &sessions).unwrap_err().0,
        StatusCode::FORBIDDEN
    );
    let sink = provision(&reg, "a", "x", None);
    let a = reg.bind("a", fresh("first"), &sessions).unwrap();
    let mut request = req("test", "git push");
    request.session_id = "x".into();
    assert_eq!(
        reg.submit("a", request, &sessions).unwrap_err().0,
        StatusCode::FORBIDDEN
    );
    let bound = |key, cmd| {
        let mut r = req(key, cmd);
        r.session_id = a.session_id.clone();
        r.binding_id = Some(a.binding_id.clone());
        r
    };
    assert!(reg
        .submit("b", bound("test", "echo hi"), &sessions)
        .is_err());
    let mut mismatch = bound("wrong", "echo hi");
    mismatch.binding_id = Some("wrong".into());
    assert!(reg.submit("a", mismatch, &sessions).is_err());
    for (key, cmd, state) in [
        ("block", "cat ~/.ssh/id_rsa", ExecutionState::Blocked),
        ("deny", "git push origin main", ExecutionState::Denied),
    ] {
        let (view, _) = reg.submit("a", bound(key, cmd), &sessions).unwrap();
        wait_state(&reg, "a", &view.execution_id, state).await;
        assert!(sink.lock().unwrap().is_empty());
    }
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn collision_and_restart_do_not_recover_by_name() {
    let (reg, sessions, tmp, _, _) = setup(vec![client("a", "one", &["x"])], None);
    provision(&reg, "a", "x", None);
    let owner = reg.bindings.lock().unwrap().0[0].dedicated.snapshot().owner;
    let collision =
        build_mock_session_with_owner("occupied", Some(&owner), ShellKind::Pwsh, reg.audit.clone())
            .0;
    sessions.insert_for_test("occupied".into(), collision);
    assert!(reg.bind("a", fresh("start"), &sessions).is_err());
    assert!(sessions.get_for_execution("x").is_none());
    assert!(sessions.remove("occupied"));
    let binding = reg.bind("a", fresh("start"), &sessions).unwrap();
    let restarted = ExecutionRegistry::with_clients(
        vec![client("a", "one", &["x"])],
        reg.audit.clone(),
        Some(tmp.join("executions-journal.jsonl")),
    );
    assert_eq!(
        restarted
            .bind("a", resume(&binding), &sessions)
            .unwrap_err()
            .0,
        StatusCode::GONE
    );
    let mut unbound = req("legacy", "echo hi");
    unbound.session_id = binding.session_id;
    assert_eq!(
        restarted.submit("a", unbound, &sessions).unwrap_err().0,
        StatusCode::FORBIDDEN
    );
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn overlapping_grants_and_ambiguous_anchors_are_rejected() {
    let (reg, sessions, tmp, _, _) = setup(
        vec![
            client("a", "one", &["x", "shared"]),
            client("b", "two", &["y", "shared"]),
        ],
        None,
    );
    provision(&reg, "a", "shared", None);
    assert_eq!(
        reg.bind("a", fresh("key"), &sessions).unwrap_err().0,
        StatusCode::FORBIDDEN
    );
    for (who, id, root) in [("a", "x", "root1"), ("b", "y", "root2")] {
        let anchor =
            build_mock_session_with_owner(root, Some("Eric"), ShellKind::Pwsh, reg.audit.clone()).0;
        sessions.insert_for_test(root.into(), anchor.clone());
        provision(&reg, who, id, Some(&anchor));
    }
    assert!(reg.bind("a", attach("Eric"), &sessions).is_err());
    assert!(reg.bind("b", attach("Eric"), &sessions).is_err());
    for id in ["shared", "x", "y"] {
        assert!(sessions.get_for_execution(id).is_none());
    }
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn binding_cannot_move_between_two_granted_sessions_of_one_client() {
    let (reg, sessions, tmp, _, _) = setup(vec![client("a", "one", &["x", "y"])], None);
    provision(&reg, "a", "x", None);
    provision(&reg, "a", "y", None);
    let first = reg.bind("a", fresh("first"), &sessions).unwrap();
    let second = reg.bind("a", fresh("second"), &sessions).unwrap();
    let mut crossed = req("cross", "echo hi");
    crossed.session_id = second.session_id;
    crossed.binding_id = Some(first.binding_id);
    assert_eq!(
        reg.submit("a", crossed, &sessions).unwrap_err().0,
        StatusCode::FORBIDDEN
    );
    let _ = std::fs::remove_dir_all(tmp);
}

fn bound_request(binding: &Binding, key: &str, command: &str) -> SubmitReq {
    let mut request = req(key, command);
    request.session_id = binding.session_id.clone();
    request.binding_id = Some(binding.binding_id.clone());
    request
}

#[tokio::test]
async fn bound_execution_targets_only_dedicated_session_and_releases() {
    let (reg, sessions, tmp, _, other) = setup(vec![client("a", "one", &["x"])], None);
    // The shared gap fixture retains only three events. Keep the complete trace here.
    let reg = reg.with_test_options(Duration::from_millis(300), 64);
    let (anchor, original, _) =
        build_mock_session_with_owner("root", Some("Eric"), ShellKind::Pwsh, reg.audit.clone());
    sessions.insert_for_test("root".into(), anchor.clone());
    let sink = provision(&reg, "a", "x", Some(&anchor));
    let binding = reg.bind("a", attach("Eric"), &sessions).unwrap();
    let dedicated = sessions.get_for_execution("x").unwrap();
    let (first, _) = reg
        .submit(
            "a",
            bound_request(&binding, "first", "echo hello"),
            &sessions,
        )
        .unwrap();
    let id = &first.execution_id;
    wait_state(&reg, "a", id, ExecutionState::Running).await;
    assert!(!sink.lock().unwrap().is_empty());
    dedicated.inject_output_for_test("bound-output\n");
    dedicated.finish_run_for_test(0);
    let done = wait_state(&reg, "a", id, ExecutionState::Exited).await;
    assert_eq!(done.exit_code, Some(0));
    let (events, gap) = reg.events("a", id, 0).unwrap();
    assert!(!gap);
    assert!(events.windows(2).all(|w| w[0].seq < w[1].seq));
    assert!(events.iter().any(|e| e.kind == "output"
        && e.detail
            .as_deref()
            .is_some_and(|s| s.contains("bound-output"))));
    assert_eq!(events.last().unwrap().state, ExecutionState::Exited);
    assert!(reg.events("b", id, 0).is_none());
    tokio::time::timeout(Duration::from_secs(3), async {
        while dedicated.managed_by().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let (second, _) = reg
        .submit(
            "a",
            bound_request(&binding, "second", "echo next"),
            &sessions,
        )
        .unwrap();
    wait_state(&reg, "a", &second.execution_id, ExecutionState::Running).await;
    let before = sink.lock().unwrap().clone();
    let _ = reg.cancel("a", id, &sessions);
    assert!(dedicated.interrupt_managed(id).is_err());
    assert!(!dedicated.release_managed(id));
    assert_eq!(
        dedicated.managed_execution_id(),
        Some(second.execution_id.clone())
    );
    assert_eq!(*sink.lock().unwrap(), before);
    dedicated.finish_run_for_test(0);
    wait_state(&reg, "a", &second.execution_id, ExecutionState::Exited).await;
    assert!(original.lock().unwrap().is_empty());
    assert!(other.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(tmp);
}

#[tokio::test]
async fn approval_cannot_revive_stale_binding() {
    for action in ["exit", "delete", "replace", "revoke", "dedicated-exit"] {
        let (mut reg, sessions, tmp, _, _) = setup(vec![client("a", "one", &["x"])], None);
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        reg.audit = reg.audit.clone().with_test_approval(0, true);
        reg.audit.approval_barrier = Some(barrier.clone());
        let make_anchor = || {
            build_mock_session_with_owner("root", Some("Eric"), ShellKind::Pwsh, reg.audit.clone())
                .0
        };
        let anchor = make_anchor();
        sessions.insert_for_test("root".into(), anchor.clone());
        let sink = provision(&reg, "a", "x", Some(&anchor));
        let binding = reg.bind("a", attach("Eric"), &sessions).unwrap();
        let dedicated = sessions.get_for_execution("x").unwrap();
        let (view, _) = reg
            .submit(
                "a",
                bound_request(&binding, "key", "git push origin main"),
                &sessions,
            )
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), barrier.wait())
            .await
            .unwrap();
        assert_eq!(
            reg.get("a", &view.execution_id).unwrap().state,
            ExecutionState::AwaitingApproval
        );
        match action {
            "exit" => anchor.kill(),
            "delete" => assert!(sessions.remove("root")),
            "replace" => sessions.insert_for_test("root".into(), make_anchor()),
            "revoke" => dedicated.revoke_binding(),
            _ => dedicated.kill(),
        }
        barrier.wait().await;
        wait_state(&reg, "a", &view.execution_id, ExecutionState::Failed).await;
        assert!(reg.bind("a", resume(&binding), &sessions).is_err());
        assert!(reg
            .submit(
                "a",
                bound_request(&binding, "key", "git push origin main"),
                &sessions
            )
            .is_err());
        assert!(sink.lock().unwrap().is_empty(), "{action}");
        let _ = std::fs::remove_dir_all(tmp);
    }
}

#[tokio::test]
async fn invalidation_between_reservation_and_write_refuses_dispatch() {
    let (reg, sessions, tmp, _, _) = setup(vec![client("a", "one", &["x"])], None);
    let anchor =
        build_mock_session_with_owner("root", Some("Eric"), ShellKind::Pwsh, reg.audit.clone()).0;
    sessions.insert_for_test("root".into(), anchor.clone());
    let sink = provision(&reg, "a", "x", Some(&anchor));
    reg.bind("a", attach("Eric"), &sessions).unwrap();
    let dedicated = sessions.get_for_execution("x").unwrap();
    dedicated.try_bind_managed("a", "old").unwrap();
    assert!(dedicated.managed_still_valid("a", "old"));
    assert!(sessions.remove("root"));
    let result = dedicated
        .run_command_prechecked(
            "echo late".into(),
            "executions:a".into(),
            "a",
            "old",
            Instant::now() + Duration::from_secs(5),
        )
        .await;
    assert!(matches!(result, Err(PrecheckedError::NotExecuted(_))));
    assert!(dedicated.release_managed("old"));
    assert!(dedicated.try_bind_managed("a", "next").is_err());
    assert!(sink.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(tmp);
}

#[tokio::test]
async fn stalled_claim_does_not_block_invalidation_or_release_unknown_owner() {
    use crate::pty_session::tests::{block_writer, simulate_eof};
    for action in ["revoke", "kill", "remove", "eof"] {
        let (reg, sessions, tmp, _, _) = setup(vec![client("a", "one", &["x"])], None);
        let (anchor, other, killed) =
            build_mock_session_with_owner("root", Some("Eric"), ShellKind::Pwsh, reg.audit.clone());
        sessions.insert_for_test("root".into(), anchor.clone());
        let sink = provision(&reg, "a", "x", Some(&anchor));
        let binding = reg.bind("a", attach("Eric"), &sessions).unwrap();
        let dedicated = sessions.get_for_execution("x").unwrap();
        let (entered, release) = block_writer(&dedicated, sink.clone());
        let mut request = bound_request(&binding, "claimed", "echo original");
        request.timeout_secs = Some(1);
        let (view, _) = reg.submit("a", request, &sessions).unwrap();
        let id = view.execution_id;
        tokio::time::timeout(Duration::from_secs(2), entered)
            .await
            .unwrap()
            .unwrap();
        let target = dedicated.clone();
        let manager = sessions.clone();
        let invalidate = tokio::task::spawn_blocking(move || match action {
            "kill" => target.kill(),
            "remove" => assert!(manager.remove("root")),
            "eof" => simulate_eof(&anchor),
            _ => target.revoke_binding(),
        });
        tokio::time::timeout(Duration::from_secs(2), invalidate)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while dedicated.generation_live() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            killed.load(std::sync::atomic::Ordering::SeqCst),
            action == "remove"
        );
        assert!(reg.bind("a", resume(&binding), &sessions).is_err());
        assert!(reg
            .submit(
                "a",
                bound_request(&binding, "later", "echo later"),
                &sessions
            )
            .is_err());
        tokio::time::timeout(
            Duration::from_secs(3),
            wait_state(&reg, "a", &id, ExecutionState::OutcomeUnknown),
        )
        .await
        .unwrap();
        assert_eq!(
            dedicated.managed_execution_id().as_deref(),
            Some(id.as_str())
        );
        assert!(sink.lock().unwrap().is_empty());
        assert!(!dedicated.release_managed(&id));
        assert!(dedicated.interrupt_managed(&id).is_err());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while sink.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            reg.get("a", &id).unwrap().state,
            ExecutionState::OutcomeUnknown
        );
        assert_eq!(
            dedicated.managed_execution_id().as_deref(),
            Some(id.as_str())
        );
        assert!(other.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(tmp);
    }
}
