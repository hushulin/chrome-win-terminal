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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum AnsiCleanState {
    #[default]
    Normal,
    Esc,
    Csi,
    Osc,
    OscEsc,
    Charset,
}

/// Stateful ANSI stripper and UTF-8 stream decoder for PTY output split across arbitrary
/// read chunk boundaries. Avoids U+FFFD corruption on split multi-byte UTF-8 characters and
/// prevents partial CSI/OSC/ESC sequences from leaking into plain-text mirrors.
#[derive(Debug, Default)]
pub struct AnsiTextCleaner {
    state: AnsiCleanState,
    osc_len: usize,
    utf8_pending: [u8; 4],
    utf8_len: usize,
}

impl AnsiTextCleaner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a raw PTY byte chunk and return newly completed clean UTF-8 text.
    pub fn feed(&mut self, bytes: &[u8]) -> String {
        let mut raw = Vec::with_capacity(self.utf8_len + bytes.len());
        if self.utf8_len > 0 {
            raw.extend_from_slice(&self.utf8_pending[..self.utf8_len]);
            self.utf8_len = 0;
        }

        for &b in bytes {
            match self.state {
                AnsiCleanState::Normal => match b {
                    0x1b => self.state = AnsiCleanState::Esc,
                    b'\r' => {}
                    _ => raw.push(b),
                },
                AnsiCleanState::Esc => match b {
                    b'[' => self.state = AnsiCleanState::Csi,
                    b']' => {
                        self.state = AnsiCleanState::Osc;
                        self.osc_len = 0;
                    }
                    b'(' | b')' | b'*' | b'+' => self.state = AnsiCleanState::Charset,
                    _ => self.state = AnsiCleanState::Normal,
                },
                AnsiCleanState::Csi => {
                    if (0x40..=0x7e).contains(&b) {
                        self.state = AnsiCleanState::Normal;
                    }
                }
                AnsiCleanState::Osc => match b {
                    0x07 => self.state = AnsiCleanState::Normal,
                    0x1b => self.state = AnsiCleanState::OscEsc,
                    _ => {
                        self.osc_len += 1;
                        if self.osc_len >= 4096 {
                            self.state = AnsiCleanState::Normal;
                        }
                    }
                },
                AnsiCleanState::OscEsc => {
                    if b == b'\\' {
                        self.state = AnsiCleanState::Normal;
                    } else if b == 0x1b {
                        self.state = AnsiCleanState::OscEsc;
                    } else {
                        self.osc_len += 1;
                        self.state = if self.osc_len >= 4096 {
                            AnsiCleanState::Normal
                        } else {
                            AnsiCleanState::Osc
                        };
                    }
                }
                AnsiCleanState::Charset => {
                    self.state = AnsiCleanState::Normal;
                }
            }
        }

        self.decode_utf8_bytes(&raw)
    }

    /// Flush any incomplete trailing UTF-8 bytes at EOF.
    pub fn flush(&mut self) -> String {
        if self.utf8_len == 0 {
            return String::new();
        }
        let out = String::from_utf8_lossy(&self.utf8_pending[..self.utf8_len]).into_owned();
        self.utf8_len = 0;
        out
    }

    fn decode_utf8_bytes(&mut self, mut slice: &[u8]) -> String {
        let mut out = String::with_capacity(slice.len());
        while !slice.is_empty() {
            match std::str::from_utf8(slice) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        // Safe: guaranteed valid UTF-8 by std::str::from_utf8.
                        if let Ok(valid) = std::str::from_utf8(&slice[..valid_up_to]) {
                            out.push_str(valid);
                        }
                    }
                    slice = &slice[valid_up_to..];
                    if let Some(invalid_len) = err.error_len() {
                        out.push('\u{FFFD}');
                        slice = &slice[invalid_len..];
                    } else {
                        let rem = slice.len().min(self.utf8_pending.len());
                        self.utf8_pending[..rem].copy_from_slice(&slice[..rem]);
                        self.utf8_len = rem;
                        break;
                    }
                }
            }
        }
        out
    }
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

    #[test]
    fn stateful_cleaner_handles_split_utf8_and_ansi_across_chunks() {
        let stream = "\x1b[32m中文目录\x1b[0m\x1b]9;9;C:\\测试\\路径\x1b\\\x1b(B 🚀完成\r\n";
        let bytes = stream.as_bytes();

        // Feed 1 byte at a time to stress every UTF-8 and CSI/OSC/ESC boundary.
        let mut cleaner = AnsiTextCleaner::new();
        let mut out = String::new();
        for chunk in bytes.chunks(1) {
            out.push_str(&cleaner.feed(chunk));
        }
        out.push_str(&cleaner.flush());

        assert_eq!(out, "中文目录 🚀完成\n");
        assert!(!out.contains('\u{FFFD}'));
        assert!(!out.contains('\x1b'));
    }

    #[test]
    fn stateful_cleaner_handles_split_3_byte_chunks() {
        let stream = "\x1b[1;33m日志输出: 扫描完成\x1b[0m\x1b]133;D;0\x07\r\n";
        let mut cleaner = AnsiTextCleaner::new();
        let mut out = String::new();
        for chunk in stream.as_bytes().chunks(3) {
            out.push_str(&cleaner.feed(chunk));
        }
        out.push_str(&cleaner.flush());

        assert_eq!(out, "日志输出: 扫描完成\n");
        assert!(!out.contains('\u{FFFD}'));
    }

    #[test]
    fn parses_and_cleans_cmd_prompt_st_osc_sequences() {
        let cmd_prompt_out =
            b"\x1b]133;D\x1b\\\x1b]9;9;C:\\work\\proj\x1b\\\x1b]133;A\x1b\\C:\\work\\proj>";
        let mut scanner = OscScanner::new();
        let events = scanner.feed(cmd_prompt_out);
        assert_eq!(
            events,
            vec![
                OscEvent::CommandFinished(None),
                OscEvent::CwdChanged("C:\\work\\proj".to_string()),
                OscEvent::PromptStart,
            ]
        );

        let mut cleaner = AnsiTextCleaner::new();
        let clean = cleaner.feed(cmd_prompt_out);
        assert_eq!(clean, "C:\\work\\proj>");
    }
}
