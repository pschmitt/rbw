// A minimal single-line text field with a character cursor, used by the search
// bar and the edit form. Kept deliberately small: enough editing affordances to
// feel native (arrows, home/end, word/line kill) without pulling in a widget
// crate.

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::cell::Cell;
use unicode_width::{UnicodeWidthChar as _, UnicodeWidthStr as _};
use zeroize::Zeroize as _;

#[derive(Clone, Default)]
pub struct Input {
    value: String,
    // Cursor position measured in characters (not bytes), in `0..=char_len`.
    cursor: usize,
    // First visible terminal cell of the text when it is wider than the
    // field; kept between frames by `view` so the text only scrolls when the
    // cursor reaches an edge.
    scroll: Cell<usize>,
}

// What stands in for a line break in a single-line view of the text.
const NEWLINE_GLYPH: char = '\u{21b5}';

impl Input {
    pub fn new(value: impl Into<String>) -> Self {
        let value = value.into();
        let cursor = value.chars().count();
        Self {
            value,
            cursor,
            scroll: Cell::new(0),
        }
    }

    // Replaces the text, leaving the cursor at its end.
    pub fn set_value(&mut self, value: impl Into<String>) {
        self.wipe();
        self.value = value.into();
        self.cursor = self.char_len();
        self.scroll.set(0);
    }

    // Overwrites the text in memory before dropping it (for secrets).
    pub fn wipe(&mut self) {
        self.value.zeroize();
        self.cursor = 0;
        self.scroll.set(0);
    }

    // Inserts a line break at the cursor (multi-line fields such as notes).
    pub fn insert_newline(&mut self) {
        self.insert('\n');
    }

    // Inserts pasted text at the cursor. Line breaks are kept as such;
    // other control characters are dropped.
    pub fn insert_str(&mut self, text: &str) {
        for c in text.chars() {
            match c {
                '\r' => {}
                '\n' => self.insert('\n'),
                c if c.is_control() => {}
                c => self.insert(c),
            }
        }
    }

    // The text for single-line display: line breaks shown as a glyph.
    pub fn display_value(&self) -> String {
        self.value
            .chars()
            .map(|c| if c == '\n' { NEWLINE_GLYPH } else { c })
            .collect()
    }

    // The part of the text that fits in `width` terminal cells, scrolled so
    // the cursor stays visible, and the cursor's column inside that part.
    // The scroll offset persists between calls, so the text does not shift
    // while the cursor moves within the visible part.
    pub fn view(&self, width: usize) -> (String, usize) {
        let width = width.max(1);
        let shown = self.display_value();
        let cursor = self.cursor_display_col();
        let total = shown.width();
        let mut offset = self.scroll.get();
        if cursor < offset {
            offset = cursor;
        }
        if cursor >= offset + width {
            offset = cursor + 1 - width;
        }
        if total < width {
            offset = 0;
        }
        self.scroll.set(offset);

        let mut out = String::new();
        let mut used = 0;
        let mut col = 0;
        for c in shown.chars() {
            let w = c.width().unwrap_or(0);
            let start = col;
            col += w;
            if start < offset {
                // Partially hidden wide character: pad instead of cutting.
                if col > offset {
                    out.push(' ');
                    used += col - offset;
                }
                continue;
            }
            if used + w > width {
                break;
            }
            out.push(c);
            used += w;
        }
        (out, cursor - offset)
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    pub fn clear(&mut self) {
        self.value.clear();
        self.cursor = 0;
        self.scroll.set(0);
    }

    // Display width (in terminal cells) of the text preceding the cursor, used
    // to place the hardware cursor.
    pub fn cursor_display_col(&self) -> usize {
        self.value
            .chars()
            .take(self.cursor)
            .map(|c| if c == '\n' { NEWLINE_GLYPH } else { c })
            .collect::<String>()
            .width()
    }

    fn char_len(&self) -> usize {
        self.value.chars().count()
    }

    // Byte offset of a character index (or the end of the string).
    fn byte_at(&self, char_idx: usize) -> usize {
        self.value
            .char_indices()
            .nth(char_idx)
            .map_or(self.value.len(), |(i, _)| i)
    }

    fn insert(&mut self, c: char) {
        let idx = self.byte_at(self.cursor);
        self.value.insert(idx, c);
        self.cursor += 1;
    }

    fn backspace(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
            let idx = self.byte_at(self.cursor);
            self.value.remove(idx);
        }
    }

    fn delete(&mut self) {
        if self.cursor < self.char_len() {
            let idx = self.byte_at(self.cursor);
            self.value.remove(idx);
        }
    }

    // Delete from the cursor back to the start of the previous word.
    fn kill_word(&mut self) {
        let mut end = self.cursor;
        let chars: Vec<char> = self.value.chars().collect();
        while end > 0 && chars[end - 1].is_whitespace() {
            end -= 1;
        }
        while end > 0 && !chars[end - 1].is_whitespace() {
            end -= 1;
        }
        let start_byte = self.byte_at(end);
        let end_byte = self.byte_at(self.cursor);
        self.value.replace_range(start_byte..end_byte, "");
        self.cursor = end;
    }

    fn kill_to_start(&mut self) {
        let end_byte = self.byte_at(self.cursor);
        self.value.replace_range(0..end_byte, "");
        self.cursor = 0;
    }

    // Apply an editing keypress. Returns true if the key was consumed (i.e. it
    // changed the text or moved the cursor), so callers can tell edits apart
    // from navigation keys they still want to handle themselves.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char(c) if ctrl => match c {
                'u' => self.kill_to_start(),
                'w' => self.kill_word(),
                'a' => self.cursor = 0,
                'e' => self.cursor = self.char_len(),
                _ => return false,
            },
            KeyCode::Char(c) => self.insert(c),
            KeyCode::Backspace => self.backspace(),
            KeyCode::Delete => self.delete(),
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => {
                if self.cursor < self.char_len() {
                    self.cursor += 1;
                }
            }
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.char_len(),
            _ => return false,
        }
        true
    }
}

#[cfg(test)]
mod test {
    use super::Input;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn press(input: &mut Input, code: KeyCode) {
        input.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn ctrl(input: &mut Input, c: char) {
        input.handle_key(KeyEvent::new(
            KeyCode::Char(c),
            KeyModifiers::CONTROL,
        ));
    }

    #[test]
    fn insert_move_and_delete() {
        let mut input = Input::default();
        for c in "abc".chars() {
            press(&mut input, KeyCode::Char(c));
        }
        assert_eq!(input.value(), "abc");

        press(&mut input, KeyCode::Left);
        press(&mut input, KeyCode::Char('X'));
        assert_eq!(input.value(), "abXc");

        press(&mut input, KeyCode::Backspace);
        assert_eq!(input.value(), "abc");
    }

    #[test]
    fn kill_word_stops_at_previous_word() {
        let mut input = Input::new("hello world");
        press(&mut input, KeyCode::End);
        ctrl(&mut input, 'w');
        assert_eq!(input.value(), "hello ");
    }

    #[test]
    fn view_scrolls_to_keep_the_cursor_visible() {
        let mut input = Input::new("0123456789");
        // Cursor at the end of text wider than the field: the tail shows.
        let (text, col) = input.view(5);
        assert_eq!(text, "6789");
        assert_eq!(col, 4);

        // Moving left inside the visible part does not shift the text.
        press(&mut input, KeyCode::Left);
        press(&mut input, KeyCode::Left);
        let (text, col) = input.view(5);
        assert_eq!(text, "6789");
        assert_eq!(col, 2);

        // Moving past the left edge scrolls just far enough.
        for _ in 0..4 {
            press(&mut input, KeyCode::Left);
        }
        let (text, col) = input.view(5);
        assert_eq!(text, "45678");
        assert_eq!(col, 0);

        // Text that fits is never scrolled.
        press(&mut input, KeyCode::Home);
        let (text, col) = input.view(20);
        assert_eq!(text, "0123456789");
        assert_eq!(col, 0);
    }

    #[test]
    fn view_never_exceeds_the_width_with_wide_characters() {
        let mut input =
            Input::new("\u{4f60}\u{597d}\u{4e16}\u{754c}\u{4f60}\u{597d}");
        for width in 1..8 {
            let (text, col) = input.view(width);
            assert!(
                unicode_width::UnicodeWidthStr::width(text.as_str()) <= width
            );
            assert!(col <= width);
            press(&mut input, KeyCode::Left);
        }
    }

    #[test]
    fn newlines_display_as_a_glyph_and_paste_keeps_them() {
        let mut input = Input::default();
        input.insert_str("a\r\nb\x07c");
        assert_eq!(input.value(), "a\nbc");
        assert_eq!(input.display_value(), "a\u{21b5}bc");
        assert_eq!(input.cursor_display_col(), 4);
        input.insert_newline();
        assert_eq!(input.value(), "a\nbc\n");
    }

    #[test]
    fn wipe_empties_the_text() {
        let mut input = Input::new("secret");
        input.wipe();
        assert!(input.is_empty());
        assert_eq!(input.cursor_display_col(), 0);
    }

    #[test]
    fn cursor_column_counts_display_cells_not_chars() {
        // Two wide (CJK) characters occupy four terminal cells.
        let input = Input::new("你好");
        assert_eq!(input.cursor_display_col(), 4);
    }
}
