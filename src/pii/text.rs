// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Personal data recognised by their format, and limits of the words.

use unicode_properties::{GeneralCategory, GeneralCategoryGroup, UnicodeGeneralCategory};

use super::Span;

/// Shown to the model instead of the email addresses. It finds more names around this one than
/// around a space, a word or longer addresses.
const STAND_IN: &str = "a@b.co";

fn is_alphanumeric(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric();
    }
    matches!(
        c.general_category_group(),
        GeneralCategoryGroup::Letter | GeneralCategoryGroup::Number
    )
}

/// Spaces and separators, including the control characters that Unicode uses as such.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// Finds the email addresses from their format, in the order of their `@`.
///
/// It starts from each `@` since a regular expression for the whole address would take a
/// quadratic time on a long text without spaces.
pub fn emails(text: &str) -> Vec<(usize, usize)> {
    text.match_indices('@')
        .filter_map(|(at, _)| {
            let start = text[..at]
                .char_indices()
                .rev()
                .take_while(|&(_, c)| is_alphanumeric(c) || "._%+-".contains(c))
                .last()?
                .0;
            Some((start, at + 1 + domain(&text[at + 1..])?))
        })
        .collect()
}

/// Length of the domain name at the start of a text, up to the last part that can end it.
fn domain(text: &str) -> Option<usize> {
    let end = text.find(|c| !(is_alphanumeric(c) || c == '.' || c == '-')).unwrap_or(text.len());
    let run = &text[..end];
    run.chars().next().filter(|&c| is_alphanumeric(c))?;
    run.rmatch_indices('.').find_map(|(dot, _)| {
        let is_letter =
            |c: char| is_alphanumeric(c) && c.general_category() != GeneralCategory::DecimalNumber;
        let last = &run[dot + 1..];
        let length = last.find(|c| !is_letter(c)).unwrap_or(last.len());
        (last[..length].chars().take(2).count() == 2).then_some(dot + 1 + length)
    })
}

/// Finds the payment card numbers: 14 to 16 digits that may be separated, with a check digit.
pub fn cards(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let in_word = |c: char| is_alphanumeric(c) || c == '_';
    let mut found = Vec::new();
    let mut position = 0;
    while position < bytes.len() {
        let start = position;
        position += 1;
        if !(b'2'..=b'6').contains(&bytes[start]) || text[..start].ends_with(in_word) {
            continue;
        }
        // Positions after each digit
        let mut ends = Vec::with_capacity(16);
        let mut digits = Vec::with_capacity(16);
        let mut next = start;
        while ends.len() < 16 {
            // The first four are not separated.
            if ends.len() >= 4 && next < bytes.len() && matches!(bytes[next], b' ' | b'-') {
                next += 1;
            }
            match bytes.get(next) {
                Some(digit) if digit.is_ascii_digit() => digits.push(u32::from(digit - b'0')),
                _ => break,
            }
            next += 1;
            ends.push(next);
        }
        let length = (14..=ends.len()).rev().find(|&n| !text[ends[n - 1]..].starts_with(in_word));
        if let Some(length) = length {
            position = ends[length - 1];
            if has_check_digit(&digits[..length]) {
                found.push((start, position));
            }
        }
    }
    found
}

fn has_check_digit(digits: &[u32]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &digit)| if i % 2 == 0 { digit } else { 2 * digit / 10 + 2 * digit % 10 })
        .sum();
    sum.is_multiple_of(10)
}

/// Text whose email addresses are replaced by `STAND_IN`: the model misses most names next to an
/// address that contains them.
pub struct Hidden {
    pub text: String,
    /// Positions of the replacements, and of what they replace in the original text
    replaced: Vec<(usize, (usize, usize))>,
}

impl Hidden {
    pub fn new(text: &str) -> Self {
        let mut addresses: Vec<(usize, usize)> = Vec::new();
        for (mut start, end) in emails(text) {
            // The domain of an address may be the beginning of the next one: a@b.com@c.org
            if let Some(&(previous, _)) = addresses.last().filter(|last| start <= last.1) {
                start = previous;
                addresses.pop();
            }
            addresses.push((start, end));
        }
        let mut hidden = String::with_capacity(text.len());
        let mut replaced = Vec::with_capacity(addresses.len());
        let mut position = 0;
        for (start, end) in addresses {
            hidden.push_str(&text[position..start]);
            replaced.push((hidden.len(), (start, end)));
            hidden.push_str(STAND_IN);
            position = end;
        }
        hidden.push_str(&text[position..]);
        Self { text: hidden, replaced }
    }

    pub fn unchanged(text: &str) -> Self {
        Self { text: text.to_owned(), replaced: Vec::new() }
    }

    pub fn has_replacements(&self) -> bool {
        !self.replaced.is_empty()
    }

    /// Positions in the original text, without the addresses at both ends.
    ///
    /// `start` is not before `end` if there is nothing else.
    pub fn original(&self, start: usize, end: usize) -> (usize, usize) {
        let start = match self.replacement(start) {
            None => start,
            Some((_, end, None)) => end,
            Some((_, end, Some(after))) => end + after,
        };
        // Of the last byte
        let end = match self.replacement(end - 1) {
            None => end,
            Some((start, _, None)) => start,
            Some((_, end, Some(after))) => end + after + 1,
        };
        (start, end)
    }

    /// The last address replaced before a position, and the distance after it, if any.
    fn replacement(&self, position: usize) -> Option<(usize, usize, Option<usize>)> {
        let index = self.replaced.partition_point(|&(start, _)| start <= position);
        let (replacement, (start, end)) = *self.replaced.get(index.checked_sub(1)?)?;
        Some((start, end, (position - replacement).checked_sub(STAND_IN.len())))
    }
}

/// Removes from the spans the parts already recognised by their format, then adds those.
pub fn complete(text: &str, spans: Vec<Span>, formats: Vec<Span>) -> Vec<Span> {
    if formats.is_empty() {
        return spans;
    }
    let mut kept = Vec::with_capacity(spans.len() + formats.len());
    for mut span in spans {
        let first = formats.partition_point(|found| found.end <= span.start);
        for found in &formats[first..] {
            if found.start >= span.end {
                break;
            }
            kept.push(Span { end: found.start, ..span });
            span.start = found.end;
        }
        kept.push(span);
    }
    // The tokens include the space before the word.
    kept.retain(|span| span.start < span.end && !text[span.start..span.end].chars().all(is_space));
    kept.extend(formats);
    kept
}

/// Merges the spans of a same type that overlap, or are only separated by spaces on a line.
///
/// The result is sorted, without overlaps nor surrounding spaces, and doesn't cut words.
pub fn merge(text: &str, spans: Vec<Span>) -> Vec<Span> {
    let mut merged = join(text, spans);
    let mut previous_end = 0;
    for i in 0..merged.len() {
        let next_start = merged.get(i + 1).map_or(text.len(), |next| next.start);
        let Span { mut start, mut end, .. } = merged[i];
        while start > previous_end && is_inside_word(text, start) {
            start -= text[..start].chars().next_back().map_or(0, char::len_utf8);
        }
        while end < next_start && is_inside_word(text, end) {
            end += text[end..].chars().next().map_or(0, char::len_utf8);
        }
        (merged[i].start, merged[i].end) = (start, end);
        previous_end = end;
    }
    // Two parts of the same word may touch now.
    join(text, merged)
}

fn join(text: &str, mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_unstable();
    let mut joined: Vec<Span> = Vec::with_capacity(spans.len());
    for Span { start, end, label } in spans {
        // In an overlap, both windows may classify a token differently.
        let start = start.max(joined.last().map_or(0, |last| last.end));
        if start >= end {
            continue;
        }
        let part = text[start..end].trim_start_matches(is_space);
        let start = end - part.len();
        let end = start + part.trim_end_matches(is_space).len();
        if start >= end {
            continue;
        }
        if let Some(last) = joined.last_mut().filter(|last| last.label == label) {
            let gap = &text[last.end..start];
            if gap.chars().all(|c| is_space(c) && !is_line_break(c)) {
                last.end = end;
                continue;
            }
        }
        joined.push(Span { start, end, label });
    }
    joined
}

fn is_line_break(c: char) -> bool {
    matches!(c, '\n' | '\x0b' | '\x0c' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// Tells if the characters before and after this position belong to the same word.
fn is_inside_word(text: &str, position: usize) -> bool {
    let (Some(before), Some(after)) =
        (text[..position].chars().next_back(), text[position..].chars().next())
    else {
        return false;
    };
    // A combining mark is never separated from its base, whatever the script.
    after.general_category_group() == GeneralCategoryGroup::Mark
        || (is_in_word(before) && is_in_word(after))
}

fn is_in_word(c: char) -> bool {
    let is_mark = |c: char| {
        matches!(
            c.general_category(),
            GeneralCategory::NonspacingMark | GeneralCategory::SpacingMark
        )
    };
    (is_alphanumeric(c) || is_mark(c)) && !is_without_spaces(c)
}

fn is_without_spaces(c: char) -> bool {
    let code = u32::from(c);
    let index = WITHOUT_SPACES.partition_point(|&(first, _)| first <= code);
    index > 0 && code <= WITHOUT_SPACES[index - 1].1
}

/// Letters and marks of the scripts written without spaces between the words (Chinese, Japanese,
/// Thai, Lao, Khmer, Burmese, Tibetan): a span is not extended over them, since it could take the
/// whole sentence. Also the variation selectors, that follow an emoji.
#[rustfmt::skip]
const WITHOUT_SPACES: &[(u32, u32)] = &[
    (0xe01, 0x109d),
    (0x1780, 0x17f9),
    (0x3005, 0x3007),
    (0x302a, 0x302d),
    (0x3041, 0x3096),
    (0x309d, 0x312f),
    (0x3192, 0x31ff),
    (0x3400, 0x9fff),
    (0xa9e0, 0xa9fe),
    (0xaa60, 0xaa7f),
    (0xf900, 0xfad9),
    (0xfe00, 0xfe0f),
    (0xff66, 0xff9f),
    (0x1aff0, 0x1b001),
    (0x1b11f, 0x1b167),
    (0x1d372, 0x1d376),
    (0x20000, 0xe01ef),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str, positions: Vec<(usize, usize)>) -> Vec<&str> {
        positions.into_iter().map(|(start, end)| &text[start..end]).collect()
    }

    fn span(start: usize, end: usize, label: u16) -> Span {
        Span { start, end, label }
    }

    #[test]
    fn email_addresses() {
        for (text, expected) in [
            ("Mail j.doe+x@sub.example.org.", vec!["j.doe+x@sub.example.org"]),
            ("<zoé@acme.fr>,b@x.fr", vec!["zoé@acme.fr", "b@x.fr"]),
            ("a@b.com@c.org", vec!["a@b.com", "b.com@c.org"]),
            ("a@b a@b.c @x.fr a@.fr a@-b.fr", vec![]),
            ("a@b.c.x1.fr2", vec!["a@b.c.x1.fr"]),
        ] {
            assert_eq!(found(text, emails(text)), expected, "{text}");
        }
    }

    #[test]
    fn card_numbers() {
        for (text, expected) in [
            ("Card 4242 4242-42424242.", vec!["4242 4242-42424242"]),
            ("378282246310005, 4242424242424241", vec!["378282246310005"]),
            ("x4242424242424242 42424242424242421", vec![]),
            ("4242 4242 4242 4242 4242 4242 4242 4242", vec!["4242 4242 4242 4242"; 2]),
        ] {
            assert_eq!(found(text, cards(text)), expected, "{text}");
        }
    }

    #[test]
    fn hidden_addresses() {
        let text = "é Marie <marie.martin@acme.be> Paris";
        let hidden = Hidden::new(text);
        assert_eq!(hidden.text, "é Marie <a@b.co> Paris");
        let original = |part: &str| {
            let start = hidden.text.find(part).unwrap();
            let (start, end) = hidden.original(start, start + part.len());
            text.get(start..end)
        };
        assert_eq!(original("Marie"), Some("Marie"));
        assert_eq!(original("Paris"), Some("Paris"));
        // Without the address, that is found by its format
        assert_eq!(original("<a@"), Some("<"));
        assert_eq!(original("co> Paris"), Some("> Paris"));
        assert!(original("b.c").is_none_or(str::is_empty));
        assert_eq!(Hidden::new("a@b.com@c.org x").text, "a@b.co x");
    }

    #[test]
    fn spans_are_merged_without_cutting_words() {
        let text = "Jean-Paul Sartre\nMarie 李小龙住";
        // Two tokens of a name, then the same type on another line, then a part of a word
        let spans = vec![span(5, 9, 1), span(9, 16, 1), span(17, 20, 1), span(23, 26, 1)];
        assert_eq!(merge(text, spans), [span(5, 16, 1), span(17, 26, 1)],);
        // Another type, and an overlap
        assert_eq!(
            merge("abc def", vec![span(0, 5, 1), span(3, 7, 2)]),
            [span(0, 5, 1), span(5, 7, 2)]
        );
        // A combining mark stays with its base.
        assert_eq!(merge("e\u{301}t", vec![span(0, 1, 1)]), [span(0, 4, 1)]);
    }

    #[test]
    fn formats_replace_their_pieces() {
        let text = "x a@b.fr y";
        let spans = vec![span(0, 4, 2), span(5, 10, 3)];
        let completed = merge(text, complete(text, spans, vec![span(2, 8, 1)]));
        assert_eq!(completed, [span(0, 1, 2), span(2, 8, 1), span(9, 10, 3)]);
    }

    #[test]
    fn long_texts_take_a_linear_time() {
        let start = std::time::Instant::now();
        for text in ["a", "@", "4", "a@", "a.", "4 ", "@a.", "a@b.fr "] {
            let text = text.repeat(200_000);
            emails(&text);
            cards(&text);
            merge(&text, vec![span(0, 1, 1), span(text.len() - 1, text.len(), 1)]);
        }
        assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    }
}
