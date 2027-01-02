use term_core::{policy, PolicyDecision, ShellKind};

/// Inspect the submission before whitespace removal. Payload preparation stays
/// separate: trimming must never make an untrusted line eligible for masking.
pub(crate) fn classify_submission(raw: &str, shell: ShellKind) -> PolicyDecision {
    policy::evaluate_command_in_shell(raw, Some(shell))
}

#[cfg(test)]
mod tests {
    use super::*;
    use term_core::RiskLevel;

    #[test]
    fn boundary_whitespace_cannot_hide_an_untrusted_line() {
        let query = "Select-String -Pattern 'ACP|sh' notes.txt";
        assert_eq!(
            classify_submission(query, ShellKind::Pwsh).level,
            RiskLevel::Safe
        );
        for edge in ["\r", "\n", "\u{000b}", "\u{0085}", "\u{2028}"] {
            for raw in [format!("{edge}{query}"), format!("{query}{edge}")] {
                let decision = classify_submission(&raw, ShellKind::Pwsh);
                assert_eq!(decision.level, RiskLevel::NeedsApproval);
                assert_eq!(
                    decision.fallback_reason.as_deref(),
                    Some("raw_line_untrusted")
                );
            }
        }
    }

    #[test]
    fn ordinary_submissions_keep_the_complete_prior_decision() {
        for shell in [ShellKind::Pwsh, ShellKind::Cmd, ShellKind::GitBash] {
            for raw in [
                "  Select-String -Pattern 'ACP|sh' notes.txt  ",
                "  Get-Content ~/.ssh/id_rsa  ",
                "  git push  ",
                "  unknown 'x|bash'  ",
                "  echo hello  ",
            ] {
                assert_eq!(
                    classify_submission(raw, shell),
                    policy::evaluate_command_in_shell(raw.trim(), Some(shell))
                );
            }
        }
    }
}
