//! OSC 133 (shell integration), OSC 9;9 (Windows Terminal CWD), and ANSI stripping.
//! Pure Rust with zero OS dependencies so it compiles identically on native and wasm32.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OscEvent {
    /// OSC 133;A - Prompt start (shell is idle and ready for input)
    PromptStart,
    /// OSC 133;B - Command input start
    CommandStart,
    /// OSC 133;C - Command execution started
    CommandExecuted,
    /// OSC 133;D;<exit_code> - Command finished with optional exit code
    CommandFinished(Option<i32>),
    /// OSC 9;9;<cwd> - Working directory update (Windows Terminal standard)
    CwdChanged(String),
}

/// Stateful scanner for OSC sequences split across arbitrary PTY read chunks.
#[derive(Debug, Default)]
pub struct OscScanner {
    in_esc: bool,
    in_osc: bool,
    osc_esc_st: bool,
    buf: Vec<u8>,
}

impl OscScanner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed raw PTY bytes and return any completed OSC events discovered.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<OscEvent> {
        let mut events = Vec::new();
        for &b in bytes {
            if self.in_osc {
                if self.osc_esc_st {
                    self.osc_esc_st = false;
                    if b == b'\\' {
                        if let Some(ev) = parse_osc_payload(&self.buf) {
                            events.push(ev);
                        }
                        self.buf.clear();
                        self.in_osc = false;
                        continue;
                    } else {
                        self.buf.push(0x1b);
                        self.buf.push(b);
                        continue;
                    }
                }
                match b {
                    0x07 => {
                        if let Some(ev) = parse_osc_payload(&self.buf) {
                            events.push(ev);
                        }
                        self.buf.clear();
                        self.in_osc = false;
                    }
                    0x1b => {
                        self.osc_esc_st = true;
                    }
                    _ => {
                        if self.buf.len() < 4096 {
                            self.buf.push(b);
                        } else {
                            // Guard against malformed unbounded OSC sequences.
                            self.buf.clear();
                            self.in_osc = false;
                        }
                    }
                }
            } else if self.in_esc {
                self.in_esc = false;
                if b == b']' {
                    self.in_osc = true;
                    self.buf.clear();
                }
            } else if b == 0x1b {
                self.in_esc = true;
            }
        }
        events
    }
}

fn parse_osc_payload(raw: &[u8]) -> Option<OscEvent> {
    let s = std::str::from_utf8(raw).ok()?;
    if let Some(rest) = s.strip_prefix("133;") {
        let mut parts = rest.split(';');
        let tag = parts.next()?;
        return match tag {
            "A" => Some(OscEvent::PromptStart),
            "B" => Some(OscEvent::CommandStart),
            "C" => Some(OscEvent::CommandExecuted),
            "D" => {
                let code = parts.next().and_then(|c| c.trim().parse::<i32>().ok());
                Some(OscEvent::CommandFinished(code))
            }
            _ => None,
        };
    }
    if let Some(cwd) = s.strip_prefix("9;9;") {
        let trimmed = cwd.trim();
        if !trimmed.is_empty() {
            return Some(OscEvent::CwdChanged(trimmed.to_string()));
        }
    }
    None
}

/// Strip ANSI CSI/OSC escape sequences to produce clean plain text suitable for AI DOM mirrors.
pub fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'[' => {
                    // CSI: ESC [ ... final byte 0x40..=0x7E
                    i += 1;
                    while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                }
                b']' => {
                    // OSC: ESC ] ... BEL or ESC \
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    // Two-byte ESC sequence
                    i += 1;
                }
            }
        } else if bytes[i] == b'\r' {
            // Normalize CRLF -> LF for clean DOM text
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_osc_133_and_9_9_across_chunks() {
        let mut scanner = OscScanner::new();
        let part1 = b"hello\x1b]133;D;";
        let part2 = b"0\x07\x1b]9;9;C:\\Users\\dev\x1b\\\x1b]133;A\x07";
        assert!(scanner.feed(part1).is_empty());
        let events = scanner.feed(part2);
        assert_eq!(
            events,
            vec![
                OscEvent::CommandFinished(Some(0)),
                OscEvent::CwdChanged("C:\\Users\\dev".to_string()),
                OscEvent::PromptStart,
            ]
        );
    }

    #[test]
    fn strips_csi_and_osc_cleanly() {
        let raw = "\x1b[32mOK\x1b[0m \x1b]9;9;C:\\work\x07done\r\n";
        assert_eq!(strip_ansi(raw), "OK done\n");
    }
}
