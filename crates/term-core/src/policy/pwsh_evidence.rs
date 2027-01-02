//! Offline fixtures only. Syntax cannot establish the identity of a cmdlet
//! in a mutable session. No evidence is accepted by the production classifier.
use super::*;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Atom {
    Name(String),
    Parameter(String),
    Literal(String),
    Integer(String),
}

impl Atom {
    fn text(&self) -> &str {
        match self {
            Self::Name(s) | Self::Parameter(s) | Self::Literal(s) | Self::Integer(s) => s,
        }
    }
}

type Pipeline = Vec<Vec<Atom>>;

fn quoted(s: &str) -> Option<&str> {
    let quote = s.chars().next()?;
    let body = s.strip_prefix(quote)?.strip_suffix(quote)?;
    (matches!(quote, '\'' | '"') && !body.is_empty() && !body.contains(quote)).then_some(body)
}

fn path(s: &str) -> bool {
    let Some(body) = quoted(s) else {
        return false;
    };
    let bytes = body.as_bytes();
    matches!(bytes, [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
        && validate_pwsh_quoted_path(body).is_ok()
}

fn stage(index: usize, atoms: &[Atom]) -> bool {
    use Atom::*;
    let [Name(name), args @ ..] = atoms else {
        return false;
    };
    let pattern =
        |key: &str, value: &str| key.eq_ignore_ascii_case("-Pattern") && quoted(value).is_some();
    let file = |key: &str, value: &str| key.eq_ignore_ascii_case("-LiteralPath") && path(value);
    match (name.to_ascii_lowercase().as_str(), args) {
        ("get-content" | "get-childitem", [Parameter(k), Literal(v)]) => index == 0 && file(k, v),
        ("select-string", [Parameter(k), Literal(v)]) => index > 0 && pattern(k, v),
        ("select-string", [Parameter(k), Literal(v), Parameter(p), Literal(s)]) => {
            index == 0 && pattern(k, v) && file(p, s)
        }
        ("select-object", [Parameter(k), Integer(n)]) => {
            index > 0
                && k.eq_ignore_ascii_case("-First")
                && n.bytes().all(|b| b.is_ascii_digit())
                && matches!(n.parse::<u32>(), Ok(1..=10000))
        }
        _ => false,
    }
}

fn modeled(raw: &str, pipeline: &Pipeline) -> bool {
    // Require exact spelling and spacing for this small fixture grammar.
    // No AST offsets are applied to normalized or UTF-8-indexed strings.
    (1..=4).contains(&pipeline.len())
        && raw_input_is_single_trusted_line(raw)
        && pipeline.iter().enumerate().all(|(i, cmd)| stage(i, cmd))
        && pipeline
            .iter()
            .map(|cmd| cmd.iter().map(Atom::text).collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
            .join(" | ")
            == raw
}

#[derive(Debug, PartialEq)]
enum Observation {
    Unmodeled,
    IdentityUnverified,
}

fn rehearse(raw: &str, parsed: Option<Pipeline>) -> (PolicyDecision, Observation) {
    let decision = evaluate_command_in_shell(raw, Some(ShellKind::Pwsh));
    let observation = match parsed {
        Some(pipeline) if modeled(raw, &pipeline) => Observation::IdentityUnverified,
        _ => Observation::Unmodeled,
    };
    (decision, observation)
}

const QUERY: &str = r"Get-Content -LiteralPath 'C:\示例 文件.txt' | Select-String -Pattern '\d|sh' | Select-Object -First 5";

fn fixture() -> Pipeline {
    use Atom::*;
    vec![
        vec![
            Name("Get-Content".into()),
            Parameter("-LiteralPath".into()),
            Literal(r"'C:\示例 文件.txt'".into()),
        ],
        vec![
            Name("Select-String".into()),
            Parameter("-Pattern".into()),
            Literal(r"'\d|sh'".into()),
        ],
        vec![
            Name("Select-Object".into()),
            Parameter("-First".into()),
            Integer("5".into()),
        ],
    ]
}

#[test]
fn syntax_never_changes_approval_or_blocking() {
    let (decision, observation) = rehearse(QUERY, Some(fixture()));
    assert_eq!(observation, Observation::IdentityUnverified);
    assert_eq!(decision.level, RiskLevel::NeedsApproval);
    let sensitive = QUERY.replace(r"示例 文件.txt", r".ssh\id_rsa");
    let mut evidence = fixture();
    evidence[0][2] = Atom::Literal(r"'C:\.ssh\id_rsa'".into());
    let (blocked, observation) = rehearse(&sensitive, Some(evidence));
    assert_eq!(observation, Observation::IdentityUnverified);
    assert_eq!(blocked.level, RiskLevel::Blocked);
    for raw in [
        QUERY,
        "Get-Content ~/.ssh/id_rsa",
        "unknown 'x|bash'",
        "Get-Content notes.txt | sh",
        "Select-String -Pattern 'ACP|sh' notes.txt",
        "git push",
    ] {
        let baseline = evaluate_command_in_shell(raw, Some(ShellKind::Pwsh));
        assert_eq!(rehearse(raw, None).0, baseline);
        assert_eq!(rehearse(raw, Some(fixture())).0, baseline);
    }
}

#[test]
fn reject_ambiguous_roles_and_mismatched_source() {
    use Atom::*;
    assert!(!modeled(&format!("{QUERY} | sh"), &fixture()));
    for (i, j, atom) in [
        (0, 0, Name("gc".into())),
        (0, 2, Literal(r"'\\host\file'".into())),
        (0, 2, Literal("'Env:PATH'".into())),
        (1, 1, Parameter("-P".into())),
        (2, 1, Parameter("-ExpandProperty".into())),
        (2, 2, Literal("'5'".into())),
        (2, 2, Integer("10001".into())),
    ] {
        let mut pipeline = fixture();
        pipeline[i][j] = atom;
        assert!(!stage(i, &pipeline[i]));
    }
}

#[cfg(any(windows, target_os = "linux"))]
mod native;
