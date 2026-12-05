//! `pty_filter.rs`: Stateful, chunk-boundary-safe ANSI/VT escape sanitizer for guest PTY output.
//!
//! Protects the host terminal (`SwiftTerm`) against guest escape-sequence attacks:
//! - Strips **OSC 52** clipboard reads/writes and all unapproved OSC codes (allows benign
//!   window title `0/1/2`, working-dir `7`, and hyperlink `8` with control chars scrubbed).
//! - Strips **DCS** (`ESC P ... ST`), **SOS** (`ESC X ... ST`), **PM** (`ESC ^ ... ST`),
//!   and **APC** (`ESC _ ... ST`) strings completely.
//! - Strips terminal-echoing **CSI queries** (`n` DSR cursor-position reports, `c` device
//!   attributes, `t` XTWINOPS window reports, `q` XTVERSION, `$p` DECRQM) that could trick
//!   the host terminal into synthesizing bytes back onto guest stdin.
//! - Preserves truecolor SGR (`m`), cursor motion, alt-screen (`?1049h/l`), bracketed paste
//!   (`?2004h/l`), UTF-8, and standard control characters (`\r`, `\n`, `\t`, `\x08`, `\x07`).

const MAX_BUFFERED_SEQUENCE: usize = 8 * 1024;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    Esc,
    Csi,
    Osc,
    OscEsc,
    /// Swallows DCS (`P`), SOS (`X`), PM (`^`), or APC (`_`) until `BEL` or `ESC \`.
    IgnoredString,
    IgnoredStringEsc,
}

#[derive(Debug, Default)]
pub struct PtyEscapeFilter {
    state: State,
    buf: Vec<u8>,
    filtered_count: u64,
}

impl PtyEscapeFilter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `(sanitized_bytes, newly_filtered_sequence_count)`.
    pub fn filter_chunk(&mut self, input: &[u8]) -> (Vec<u8>, u64) {
        let before = self.filtered_count;
        let mut out = Vec::with_capacity(input.len());

        for &b in input {
            match self.state {
                State::Ground => match b {
                    0x1B => {
                        self.state = State::Esc;
                        self.buf.clear();
                        self.buf.push(0x1B);
                    }
                    // C1 8-bit control equivalents (0x90 DCS, 0x98 SOS, 0x9B CSI, 0x9D OSC, 0x9E PM, 0x9F APC)
                    // Never valid standalone bytes in UTF-8 (in UTF-8 0x80..=0xBF are continuation bytes;
                    // wait—UTF-8 multibyte sequences DO contain 0x90..0x9F as continuation bytes!).
                    // Therefore we MUST NOT intercept 0x90..0x9F in Ground state, or we would corrupt UTF-8
                    // box-drawing characters (e.g. `─` = E2 94 80)! Modern terminals run in UTF-8 mode where
                    // 7-bit ESC introducers are standard.
                    _ => out.push(b),
                },

                State::Esc => match b {
                    b'[' => {
                        self.buf.push(b);
                        self.state = State::Csi;
                    }
                    b']' => {
                        self.buf.push(b);
                        self.state = State::Osc;
                    }
                    b'P' | b'X' | b'^' | b'_' => {
                        // DCS, SOS, PM, APC -> drop entire string until ST
                        self.buf.clear();
                        self.state = State::IgnoredString;
                    }
                    b'Z' => {
                        // Legacy DECID (`ESC Z` -> terminal responds with DA1) -> strip!
                        self.buf.clear();
                        self.filtered_count += 1;
                        self.state = State::Ground;
                    }
                    // Two-byte intermediate ESC sequences (e.g. `ESC ( B` charset selection)
                    0x20..=0x2F => {
                        self.buf.push(b);
                        if self.buf.len() > 8 {
                            self.buf.clear();
                            self.state = State::Ground;
                        }
                    }
                    // Final byte of standard ESC sequence (`ESC 7`, `ESC 8`, `ESC M`, `ESC c`, etc.)
                    0x30..=0x7E => {
                        // Block `ESC c` (RIS full terminal reset which can trigger state side effects)? Keep normal `ESC 7/8/M/=/ >`.
                        out.extend_from_slice(&self.buf);
                        out.push(b);
                        self.buf.clear();
                        self.state = State::Ground;
                    }
                    0x1B => {
                        // Restart ESC
                        self.buf.clear();
                        self.buf.push(0x1B);
                    }
                    _ => {
                        self.buf.clear();
                        self.state = State::Ground;
                    }
                },

                State::Csi => {
                    self.buf.push(b);
                    if self.buf.len() > MAX_BUFFERED_SEQUENCE {
                        self.buf.clear();
                        self.filtered_count += 1;
                        self.state = State::Ground;
                        continue;
                    }

                    // CSI parameter (0x30..=0x3F) and intermediate (0x20..=0x2F) bytes continue accumulating
                    if (0x20..=0x3F).contains(&b) {
                        continue;
                    }

                    // Final byte (0x40..=0x7E) completes the CSI sequence
                    if (0x40..=0x7E).contains(&b) {
                        if is_dangerous_csi(&self.buf, b) {
                            self.filtered_count += 1;
                        } else {
                            out.extend_from_slice(&self.buf);
                        }
                        self.buf.clear();
                        self.state = State::Ground;
                    } else if b == 0x1B {
                        self.buf.clear();
                        self.buf.push(0x1B);
                        self.state = State::Esc;
                    } else {
                        // Control char embedded inside CSI (e.g. `\r`, `\n`, `\x08`): pass control char if harmless, abort CSI
                        if matches!(b, b'\r' | b'\n' | b'\x08' | b'\t') {
                            out.push(b);
                        }
                        self.buf.clear();
                        self.state = State::Ground;
                    }
                }

                State::Osc => match b {
                    0x07 => {
                        // BEL terminator
                        self.emit_sanitized_osc(&mut out, b"\x07");
                        self.buf.clear();
                        self.state = State::Ground;
                    }
                    0x1B => {
                        self.state = State::OscEsc;
                    }
                    _ => {
                        if self.buf.len() < MAX_BUFFERED_SEQUENCE {
                            self.buf.push(b);
                        } else {
                            self.buf.clear();
                            self.filtered_count += 1;
                            self.state = State::IgnoredString;
                        }
                    }
                },

                State::OscEsc => {
                    if b == b'\\' {
                        // `ESC \` (ST) terminator
                        self.emit_sanitized_osc(&mut out, b"\x1b\\");
                        self.buf.clear();
                        self.state = State::Ground;
                    } else {
                        // Malformed OSC interrupted by a new ESC sequence -> drop OSC, handle new ESC
                        self.filtered_count += 1;
                        self.buf.clear();
                        self.buf.push(0x1B);
                        self.state = State::Esc;
                        // Re-dispatch `b` under `State::Esc` if needed
                        if b == b'[' {
                            self.buf.push(b);
                            self.state = State::Csi;
                        } else if b == b']' {
                            self.buf.push(b);
                            self.state = State::Osc;
                        }
                    }
                }

                State::IgnoredString => {
                    if b == 0x07 {
                        self.filtered_count += 1;
                        self.state = State::Ground;
                    } else if b == 0x1B {
                        self.state = State::IgnoredStringEsc;
                    }
                }

                State::IgnoredStringEsc => {
                    if b == b'\\' {
                        self.filtered_count += 1;
                        self.state = State::Ground;
                    } else if b != 0x1B {
                        self.state = State::IgnoredString;
                    }
                }
            }
        }

        (out, self.filtered_count - before)
    }

    fn emit_sanitized_osc(&mut self, out: &mut Vec<u8>, terminator: &[u8]) {
        // `self.buf` starts with `\x1b]`
        if self.buf.len() < 3 {
            self.filtered_count += 1;
            return;
        }
        let body = &self.buf[2..];
        let Some(semi_pos) = body.iter().position(|&c| c == b';') else {
            self.filtered_count += 1;
            return;
        };
        let code_slice = &body[..semi_pos];
        let payload = &body[semi_pos + 1..];

        // Allowlist strictly benign OSC numbers:
        // 0, 1, 2 = window/icon title; 7 = working directory URI; 8 = hyperlink.
        // Everything else (including 52 clipboard read/write, 10/11 color queries, 1337 iTerm2) is dropped!
        let allowed = matches!(code_slice, b"0" | b"1" | b"2" | b"7" | b"8");
        if !allowed {
            self.filtered_count += 1;
            return;
        }

        out.extend_from_slice(b"\x1b]");
        out.extend_from_slice(code_slice);
        out.push(b';');
        for &ch in payload {
            // Scrub any C0 control characters or DEL inside title/hyperlink text
            if ch >= 0x20 && ch != 0x7F {
                out.push(ch);
            }
        }
        out.extend_from_slice(terminator);
    }
}

/// Identifies CSI sequences that cause a host terminal to write response bytes back to the PTY
/// or manipulate host window state.
fn is_dangerous_csi(full_csi: &[u8], final_byte: u8) -> bool {
    // `full_csi` is `\x1b[` ... `final_byte`
    let params = &full_csi[2..full_csi.len().saturating_sub(1)];
    match final_byte {
        // DSR (`CSI 5 n`, `CSI 6 n`, `CSI ? 6 n`) -> cursor position / status report
        b'n' => true,
        // DA1 / DA2 / DA3 (`CSI c`, `CSI > c`, `CSI = c`) -> device attributes response
        b'c' => true,
        // XTWINOPS (`CSI ... t`) -> window resize/minimize/title-stack/screen-size report
        b't' => true,
        // XTVERSION (`CSI > q`) -> terminal version string response (note: `CSI Ps SP q` DECSCUSR cursor shape is safe!)
        b'q' => !params.ends_with(b" "),
        // DECRQM (`CSI ... $ p`) -> mode report response
        b'p' => params.ends_with(b"$"),
        //DECREQTPARM (`CSI x`) -> terminal parameters report
        b'x' => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_osc52_clipboard_read_and_write_across_chunk_splits() {
        let mut filter = PtyEscapeFilter::new();

        // Split OSC 52 clipboard read `\x1b]52;c;?\x07` and ST-terminated `\x1b]52;c;SGVsbG8=\x1b\\` across chunks
        let chunks: &[&[u8]] = &[
            b"Hello \x1b",
            b"]52;c;",
            b"?\x07World",
            b"\x1b]52;c;SGVsbG8=\x1b",
            b"\\!",
        ];

        let mut output = Vec::new();
        let mut dropped = 0;
        for c in chunks {
            let (bytes, n) = filter.filter_chunk(c);
            output.extend_from_slice(&bytes);
            dropped += n;
        }

        assert_eq!(output, b"Hello World!");
        assert_eq!(dropped, 2);
    }

    #[test]
    fn strips_dcs_apc_and_cursor_position_queries_while_preserving_tui_sgr_and_utf8() {
        let mut filter = PtyEscapeFilter::new();

        let stream = concat!(
            "\x1b[38;2;120;200;255m╭── Claude Code ──╮\x1b[0m\r\n", // Truecolor + UTF-8 box drawing (contains 0x94!)
            "\x1bP$q\"p\x1b\\",                                     // DCS DECRQSS attack
            "\x1b_Gi=31,s=1,v=1;AAAA\x1b\\",                        // APC graphics/command string
            "\x1b[6n",                                              // DSR cursor position query
            "\x1b[>0c",                                             // DA2 query
            "\x1b[2 q",                                             // Safe DECSCUSR steady block cursor!
            "\x1b]2;Agent Vault · /work\x07",                       // Safe OSC 2 window title!
            "Done."
        );

        let (clean, dropped) = filter.filter_chunk(stream.as_bytes());
        let clean_str = std::str::from_utf8(&clean).unwrap();

        assert_eq!(
            clean_str,
            "\x1b[38;2;120;200;255m╭── Claude Code ──╮\x1b[0m\r\n\x1b[2 q\x1b]2;Agent Vault · /work\x07Done."
        );
        assert_eq!(dropped, 4);
    }
}
