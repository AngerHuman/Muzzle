use std::io::{self, BufRead, ErrorKind};

/// Matches the default of the official Go and Rust MCP SDKs
/// (`DefaultMaxLineLength` / `DEFAULT_MAX_LINE_LENGTH`).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

pub enum Line<'a> {
    /// A complete line, including the trailing `\n`.
    Line(&'a [u8]),
    /// The line exceeded the limit and was discarded.
    Oversized,
    Eof,
}

enum Step {
    Line,
    More,
    Oversized,
    Discarding,
    EndDiscard,
}

/// Reads one newline-terminated message without ever buffering more than
/// `max_bytes` of it.
///
/// An oversized line is dropped and the reader is resynchronised to the next
/// `\n`, so the session stays usable — the same policy as the official Rust MCP
/// SDK. `read_until` cannot be bounded: by the time its length could be
/// inspected, the memory has already been committed.
pub fn read_line<'a, R: BufRead>(
    reader: &mut R,
    buffer: &'a mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<Line<'a>> {
    buffer.clear();
    let mut discarding = false;

    loop {
        // The borrow taken by `fill_buf` has to end before `consume` can run,
        // so the decision is made here and applied below.
        let (consumed, step) = {
            let available = match reader.fill_buf() {
                Ok(available) => available,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };

            if available.is_empty() {
                return Ok(if discarding {
                    Line::Oversized
                } else if buffer.is_empty() {
                    Line::Eof
                } else {
                    Line::Line(buffer.as_slice())
                });
            }

            let newline = available.iter().position(|&byte| byte == b'\n');
            let data_len = newline.unwrap_or(available.len());
            let take = data_len + usize::from(newline.is_some());

            if discarding {
                (
                    take,
                    if newline.is_some() {
                        Step::EndDiscard
                    } else {
                        Step::More
                    },
                )
            } else if buffer.len().saturating_add(data_len) > max_bytes {
                buffer.clear();
                (
                    take,
                    if newline.is_some() {
                        Step::Oversized
                    } else {
                        Step::Discarding
                    },
                )
            } else {
                buffer.extend_from_slice(&available[..take]);
                (
                    take,
                    if newline.is_some() {
                        Step::Line
                    } else {
                        Step::More
                    },
                )
            }
        };

        reader.consume(consumed);

        match step {
            Step::Line => return Ok(Line::Line(buffer.as_slice())),
            Step::More => {}
            Step::Oversized => return Ok(Line::Oversized),
            Step::Discarding => discarding = true,
            Step::EndDiscard => return Ok(Line::Oversized),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Line, read_line};
    use std::io::Cursor;

    fn next(reader: &mut Cursor<&[u8]>, buffer: &mut Vec<u8>, max: usize) -> String {
        match read_line(reader, buffer, max).expect("read") {
            Line::Line(line) => String::from_utf8_lossy(line).into_owned(),
            Line::Oversized => "<oversized>".to_owned(),
            Line::Eof => "<eof>".to_owned(),
        }
    }

    #[test]
    fn reads_several_lines_from_one_chunk() {
        let mut reader = Cursor::new(&b"one\ntwo\n"[..]);
        let mut buffer = Vec::new();

        assert_eq!(next(&mut reader, &mut buffer, 16), "one\n");
        assert_eq!(next(&mut reader, &mut buffer, 16), "two\n");
        assert_eq!(next(&mut reader, &mut buffer, 16), "<eof>");
    }

    #[test]
    fn accepts_a_line_exactly_at_the_limit() {
        let mut reader = Cursor::new(&b"abcd\n"[..]);
        let mut buffer = Vec::new();

        assert_eq!(next(&mut reader, &mut buffer, 4), "abcd\n");
        assert_eq!(next(&mut reader, &mut buffer, 4), "<eof>");
    }

    #[test]
    fn drops_an_oversized_line_and_resynchronises() {
        let mut reader = Cursor::new(&b"aa\n0123456789\nbb\n"[..]);
        let mut buffer = Vec::new();

        assert_eq!(next(&mut reader, &mut buffer, 4), "aa\n");
        assert_eq!(next(&mut reader, &mut buffer, 4), "<oversized>");
        assert_eq!(next(&mut reader, &mut buffer, 4), "bb\n");
        assert_eq!(next(&mut reader, &mut buffer, 4), "<eof>");
    }

    #[test]
    fn drops_an_oversized_final_line_without_newline() {
        let mut reader = Cursor::new(&b"0123456789"[..]);
        let mut buffer = Vec::new();

        assert_eq!(next(&mut reader, &mut buffer, 4), "<oversized>");
        assert_eq!(next(&mut reader, &mut buffer, 4), "<eof>");
    }

    #[test]
    fn returns_a_trailing_line_without_newline_at_eof() {
        let mut reader = Cursor::new(&b"abc"[..]);
        let mut buffer = Vec::new();

        assert_eq!(next(&mut reader, &mut buffer, 16), "abc");
        assert_eq!(next(&mut reader, &mut buffer, 16), "<eof>");
    }

    #[test]
    fn empty_input_is_eof() {
        let mut reader = Cursor::new(&b""[..]);
        let mut buffer = Vec::new();

        assert_eq!(next(&mut reader, &mut buffer, 16), "<eof>");
    }
}
