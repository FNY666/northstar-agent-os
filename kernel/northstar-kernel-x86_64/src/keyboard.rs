pub const KEY_QUEUE_CAPACITY: usize = 64;
pub const MAX_LINE_BYTES: usize = 640;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScanCodeDecoder {
    shift: bool,
    caps_lock: bool,
    extended: bool,
}

impl ScanCodeDecoder {
    pub const fn new() -> Self {
        Self {
            shift: false,
            caps_lock: false,
            extended: false,
        }
    }

    /// Decode one translated set-1 PS/2 scan code into a shell input byte.
    /// Break codes, extended keys, and unsupported keys are ignored.
    pub fn feed(&mut self, scan_code: u8) -> Option<u8> {
        if scan_code == 0xe0 || scan_code == 0xe1 {
            self.extended = true;
            return None;
        }
        let extended = self.extended;
        self.extended = false;
        if extended {
            return None;
        }

        let released = scan_code & 0x80 != 0;
        let code = scan_code & 0x7f;
        match code {
            0x2a | 0x36 => {
                self.shift = !released;
                return None;
            }
            0x3a if !released => {
                self.caps_lock = !self.caps_lock;
                return None;
            }
            _ => {}
        }
        if released {
            return None;
        }

        if let Some(letter) = letter_for_scan_code(code) {
            let uppercase = self.shift ^ self.caps_lock;
            return Some(if uppercase {
                letter.to_ascii_uppercase()
            } else {
                letter
            });
        }
        let plain = match code {
            0x02 => b'1',
            0x03 => b'2',
            0x04 => b'3',
            0x05 => b'4',
            0x06 => b'5',
            0x07 => b'6',
            0x08 => b'7',
            0x09 => b'8',
            0x0a => b'9',
            0x0b => b'0',
            0x0c => b'-',
            0x0d => b'=',
            0x0e => 0x08,
            0x1a => b'[',
            0x1b => b']',
            0x1c => b'\n',
            0x27 => b';',
            0x28 => b'\'',
            0x29 => b'`',
            0x2b => b'\\',
            0x33 => b',',
            0x34 => b'.',
            0x35 => b'/',
            0x39 => b' ',
            _ => return None,
        };
        if !self.shift {
            return Some(plain);
        }
        Some(match plain {
            b'1' => b'!',
            b'2' => b'@',
            b'3' => b'#',
            b'4' => b'$',
            b'5' => b'%',
            b'6' => b'^',
            b'7' => b'&',
            b'8' => b'*',
            b'9' => b'(',
            b'0' => b')',
            b'-' => b'_',
            b'=' => b'+',
            b'[' => b'{',
            b']' => b'}',
            b';' => b':',
            b'\'' => b'"',
            b'`' => b'~',
            b'\\' => b'|',
            b',' => b'<',
            b'.' => b'>',
            b'/' => b'?',
            other => other,
        })
    }
}

const fn letter_for_scan_code(code: u8) -> Option<u8> {
    Some(match code {
        0x10 => b'q',
        0x11 => b'w',
        0x12 => b'e',
        0x13 => b'r',
        0x14 => b't',
        0x15 => b'y',
        0x16 => b'u',
        0x17 => b'i',
        0x18 => b'o',
        0x19 => b'p',
        0x1e => b'a',
        0x1f => b's',
        0x20 => b'd',
        0x21 => b'f',
        0x22 => b'g',
        0x23 => b'h',
        0x24 => b'j',
        0x25 => b'k',
        0x26 => b'l',
        0x2c => b'z',
        0x2d => b'x',
        0x2e => b'c',
        0x2f => b'v',
        0x30 => b'b',
        0x31 => b'n',
        0x32 => b'm',
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyQueue {
    bytes: [u8; KEY_QUEUE_CAPACITY],
    read: usize,
    write: usize,
    length: usize,
    overflowed: bool,
}

impl KeyQueue {
    pub const fn new() -> Self {
        Self {
            bytes: [0; KEY_QUEUE_CAPACITY],
            read: 0,
            write: 0,
            length: 0,
            overflowed: false,
        }
    }

    /// Enqueue one decoded byte. On saturation, drop the new byte and preserve
    /// the existing FIFO; the consumer observes overflow separately.
    pub fn push(&mut self, byte: u8) -> bool {
        if self.length == KEY_QUEUE_CAPACITY {
            self.overflowed = true;
            return false;
        }
        self.bytes[self.write] = byte;
        self.write = (self.write + 1) % KEY_QUEUE_CAPACITY;
        self.length += 1;
        true
    }

    pub fn pop(&mut self) -> Option<u8> {
        if self.length == 0 {
            return None;
        }
        let byte = self.bytes[self.read];
        self.read = (self.read + 1) % KEY_QUEUE_CAPACITY;
        self.length -= 1;
        Some(byte)
    }

    pub fn take_overflowed(&mut self) -> bool {
        let was_overflowed = self.overflowed;
        self.overflowed = false;
        was_overflowed
    }

    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EditAction {
    Ignore,
    Echo(u8),
    Erase,
    Bell,
    Complete(usize),
    TooLong,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LineEditor {
    bytes: [u8; MAX_LINE_BYTES],
    length: usize,
    discarding: bool,
}

impl LineEditor {
    pub const fn new() -> Self {
        Self {
            bytes: [0; MAX_LINE_BYTES],
            length: 0,
            discarding: false,
        }
    }

    pub fn feed(&mut self, byte: u8, capacity: usize) -> EditAction {
        if byte == b'\n' || byte == b'\r' {
            return if self.discarding {
                EditAction::TooLong
            } else {
                EditAction::Complete(self.length)
            };
        }
        if byte == 0x08 || byte == 0x7f {
            if self.discarding {
                return EditAction::Bell;
            }
            if self.length != 0 {
                self.length -= 1;
                return EditAction::Erase;
            }
            return EditAction::Ignore;
        }
        if !(0x20..=0x7e).contains(&byte) {
            return EditAction::Ignore;
        }
        if self.discarding || self.length >= capacity.min(MAX_LINE_BYTES) {
            self.discarding = true;
            return EditAction::Bell;
        }
        self.bytes[self.length] = byte;
        self.length += 1;
        EditAction::Echo(byte)
    }

    pub fn mark_overflow(&mut self) {
        self.discarding = true;
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }

    pub fn clear(&mut self) {
        self.length = 0;
        self.discarding = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_codes_translate_lowercase_shifted_and_caps_lock() {
        let mut decoder = ScanCodeDecoder::new();
        assert_eq!(decoder.feed(0x23), Some(b'h'));
        assert_eq!(decoder.feed(0xa3), None);
        assert_eq!(decoder.feed(0x2a), None);
        assert_eq!(decoder.feed(0x23), Some(b'H'));
        assert_eq!(decoder.feed(0xaa), None);
        assert_eq!(decoder.feed(0x3a), None);
        assert_eq!(decoder.feed(0x23), Some(b'H'));
        assert_eq!(decoder.feed(0x2a), None);
        assert_eq!(decoder.feed(0x23), Some(b'h'));
        assert_eq!(decoder.feed(0xaa), None);
    }

    #[test]
    fn scan_codes_translate_punctuation_backspace_enter_and_ignore_extended_keys() {
        let mut decoder = ScanCodeDecoder::new();
        assert_eq!(decoder.feed(0x02), Some(b'1'));
        assert_eq!(decoder.feed(0x2a), None);
        assert_eq!(decoder.feed(0x02), Some(b'!'));
        assert_eq!(decoder.feed(0xaa), None);
        assert_eq!(decoder.feed(0x0e), Some(0x08));
        assert_eq!(decoder.feed(0x1c), Some(b'\n'));
        assert_eq!(decoder.feed(0xe0), None);
        assert_eq!(decoder.feed(0x48), None);
        assert_eq!(decoder.feed(0x48), None);
        assert_eq!(decoder.feed(0xe1), None);
        assert_eq!(decoder.feed(0x1d), None);
    }

    #[test]
    fn queue_saturation_drops_new_bytes_without_corrupting_fifo() {
        let mut queue = KeyQueue::new();
        for byte in 0..KEY_QUEUE_CAPACITY {
            assert!(queue.push(byte as u8));
        }
        assert!(!queue.push(0xee));
        assert!(queue.take_overflowed());
        assert!(!queue.take_overflowed());
        for byte in 0..KEY_QUEUE_CAPACITY {
            assert_eq!(queue.pop(), Some(byte as u8));
        }
        assert_eq!(queue.pop(), None);
        assert!(queue.is_empty());
    }

    #[test]
    fn line_editor_edits_and_completes_only_the_edited_contents() {
        let mut editor = LineEditor::new();
        assert_eq!(editor.feed(b'h', 128), EditAction::Echo(b'h'));
        assert_eq!(editor.feed(b'e', 128), EditAction::Echo(b'e'));
        assert_eq!(editor.feed(0x08, 128), EditAction::Erase);
        assert_eq!(editor.feed(b'i', 128), EditAction::Echo(b'i'));
        assert_eq!(editor.bytes(), b"hi");
        assert_eq!(editor.feed(b'\n', 128), EditAction::Complete(2));
        editor.clear();
        assert_eq!(editor.bytes(), b"");
    }

    #[test]
    fn long_or_overflowed_line_is_discarded_until_enter_then_recovers() {
        let mut editor = LineEditor::new();
        for _ in 0..MAX_LINE_BYTES {
            assert_eq!(editor.feed(b'x', MAX_LINE_BYTES), EditAction::Echo(b'x'));
        }
        assert_eq!(editor.feed(b'x', MAX_LINE_BYTES), EditAction::Bell);
        assert_eq!(editor.feed(b'\n', MAX_LINE_BYTES), EditAction::TooLong);
        editor.clear();
        editor.mark_overflow();
        assert_eq!(editor.feed(b'l', 128), EditAction::Bell);
        assert_eq!(editor.feed(b'\n', 128), EditAction::TooLong);
        editor.clear();
        assert_eq!(editor.feed(b'h', 128), EditAction::Echo(b'h'));
        assert_eq!(editor.feed(b'\n', 128), EditAction::Complete(1));
    }
}
