/// Cuts `text` to at most `max` bytes without splitting a UTF-8 character.
pub fn truncate(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }

    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }

    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::truncate;

    #[test]
    fn keeps_short_text() {
        assert_eq!(truncate("hello", 10), "hello");
    }

    #[test]
    fn cuts_ascii() {
        assert_eq!(truncate("hello", 3), "hel");
    }

    #[test]
    fn does_not_split_utf8() {
        // "àáâãäå" is two bytes per character.
        assert_eq!(truncate("àáâãäå", 5), "àá");
        assert_eq!(truncate("àáâãäå", 6), "àáâ");
    }
}
