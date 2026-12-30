//! Bounded USB HID boot-keyboard descriptor and report handling.
//!
//! This deliberately accepts only a boot-keyboard interface and the fixed
//! eight-byte boot report. It does not parse arbitrary HID report descriptors.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescriptorError {
    Truncated,
    InvalidConfiguration,
    NoBootKeyboard,
    InvalidInterruptEndpoint,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyboardEndpoint {
    pub configuration_value: u8,
    pub interface_number: u8,
    pub endpoint_address: u8,
    pub max_packet_size: u16,
    pub interval: u8,
}

/// Find one alternate-setting-zero HID boot-keyboard interface and its first
/// interrupt-IN endpoint in a complete configuration descriptor.
pub fn find_boot_keyboard(configuration: &[u8]) -> Result<KeyboardEndpoint, DescriptorError> {
    if configuration.len() < 9 {
        return Err(DescriptorError::Truncated);
    }
    if configuration[0] < 9 || configuration[1] != 2 {
        return Err(DescriptorError::InvalidConfiguration);
    }
    let declared_length = u16::from_le_bytes([configuration[2], configuration[3]]) as usize;
    if declared_length < 9 || declared_length > configuration.len() {
        return Err(DescriptorError::Truncated);
    }
    let configuration_value = configuration[5];
    let bytes = &configuration[..declared_length];
    let mut offset = 0usize;
    let mut current_interface = None;
    let mut candidate = None;

    while offset < bytes.len() {
        if bytes.len() - offset < 2 {
            return Err(DescriptorError::Truncated);
        }
        let length = bytes[offset] as usize;
        let kind = bytes[offset + 1];
        if length < 2 || length > bytes.len() - offset {
            return Err(DescriptorError::Truncated);
        }
        let descriptor = &bytes[offset..offset + length];
        match kind {
            4 => {
                if length < 9 {
                    return Err(DescriptorError::Truncated);
                }
                current_interface = if descriptor[3] == 0
                    && descriptor[5] == 3
                    && descriptor[6] == 1
                    && descriptor[7] == 1
                {
                    Some(descriptor[2])
                } else {
                    None
                };
            }
            5 if current_interface.is_some() => {
                if length < 7 {
                    return Err(DescriptorError::Truncated);
                }
                let address = descriptor[2];
                let attributes = descriptor[3];
                let max_packet_size = u16::from_le_bytes([descriptor[4], descriptor[5]]) & 0x07ff;
                if address & 0x80 != 0 && attributes & 0x03 == 3 {
                    if max_packet_size < 8 || max_packet_size > 64 || descriptor[6] == 0 {
                        return Err(DescriptorError::InvalidInterruptEndpoint);
                    }
                    candidate = Some(KeyboardEndpoint {
                        configuration_value,
                        interface_number: current_interface.unwrap_or(0),
                        endpoint_address: address,
                        max_packet_size,
                        interval: descriptor[6],
                    });
                    break;
                }
            }
            _ => {}
        }
        offset += length;
    }
    candidate.ok_or(DescriptorError::NoBootKeyboard)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootKeyboardDecoder {
    previous_modifiers: u8,
    previous_keys: [u8; 6],
}

impl BootKeyboardDecoder {
    pub const fn new() -> Self {
        Self {
            previous_modifiers: 0,
            previous_keys: [0; 6],
        }
    }

    /// Decode newly pressed usages from one USB HID 1.11 boot-keyboard report.
    /// Rollover reports are ignored without changing the prior key state.
    pub fn feed(&mut self, report: &[u8], output: &mut [u8]) -> usize {
        if report.len() < 8 {
            return 0;
        }
        let keys = &report[2..8];
        if keys.iter().any(|usage| *usage == 1) {
            return 0;
        }
        let modifiers = report[0];
        let shifted = modifiers & 0x22 != 0;
        let mut written = 0;
        for usage in keys.iter().copied().filter(|usage| *usage != 0) {
            if self.previous_keys.contains(&usage) || written == output.len() {
                continue;
            }
            if let Some(byte) = keycode_to_ascii(usage, shifted) {
                output[written] = byte;
                written += 1;
            }
        }
        self.previous_modifiers = modifiers;
        self.previous_keys.copy_from_slice(keys);
        written
    }
}

fn keycode_to_ascii(usage: u8, shifted: bool) -> Option<u8> {
    let letter = match usage {
        0x04..=0x1d => Some(b'a' + (usage - 0x04)),
        _ => None,
    };
    if let Some(letter) = letter {
        return Some(if shifted {
            letter.to_ascii_uppercase()
        } else {
            letter
        });
    }
    Some(match usage {
        0x1e => {
            if shifted {
                b'!'
            } else {
                b'1'
            }
        }
        0x1f => {
            if shifted {
                b'@'
            } else {
                b'2'
            }
        }
        0x20 => {
            if shifted {
                b'#'
            } else {
                b'3'
            }
        }
        0x21 => {
            if shifted {
                b'$'
            } else {
                b'4'
            }
        }
        0x22 => {
            if shifted {
                b'%'
            } else {
                b'5'
            }
        }
        0x23 => {
            if shifted {
                b'^'
            } else {
                b'6'
            }
        }
        0x24 => {
            if shifted {
                b'&'
            } else {
                b'7'
            }
        }
        0x25 => {
            if shifted {
                b'*'
            } else {
                b'8'
            }
        }
        0x26 => {
            if shifted {
                b'('
            } else {
                b'9'
            }
        }
        0x27 => {
            if shifted {
                b')'
            } else {
                b'0'
            }
        }
        0x28 => b'\n',
        0x2a => 0x08,
        0x2b => b'\t',
        0x2c => b' ',
        0x2d => {
            if shifted {
                b'_'
            } else {
                b'-'
            }
        }
        0x2e => {
            if shifted {
                b'+'
            } else {
                b'='
            }
        }
        0x2f => {
            if shifted {
                b'{'
            } else {
                b'['
            }
        }
        0x30 => {
            if shifted {
                b'}'
            } else {
                b']'
            }
        }
        0x31 => {
            if shifted {
                b'|'
            } else {
                b'\\'
            }
        }
        0x32 => {
            if shifted {
                b'~'
            } else {
                b'#'
            }
        }
        0x33 => {
            if shifted {
                b':'
            } else {
                b';'
            }
        }
        0x34 => {
            if shifted {
                b'"'
            } else {
                b'\''
            }
        }
        0x35 => {
            if shifted {
                b'~'
            } else {
                b'`'
            }
        }
        0x36 => {
            if shifted {
                b'<'
            } else {
                b','
            }
        }
        0x37 => {
            if shifted {
                b'>'
            } else {
                b'.'
            }
        }
        0x38 => {
            if shifted {
                b'?'
            } else {
                b'/'
            }
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(modifiers: u8, usages: &[u8]) -> [u8; 8] {
        let mut result = [0u8; 8];
        result[0] = modifiers;
        for (slot, usage) in result[2..].iter_mut().zip(usages.iter().copied()) {
            *slot = usage;
        }
        result
    }

    #[test]
    fn boot_report_maps_shifted_and_plain_letters_and_only_emits_new_presses() {
        let mut decoder = BootKeyboardDecoder::new();
        let mut output = [0u8; 6];
        assert_eq!(decoder.feed(&report(0x02, &[0x04]), &mut output), 1);
        assert_eq!(output[0], b'A');
        assert_eq!(decoder.feed(&report(0x02, &[0x04]), &mut output), 0);
        assert_eq!(decoder.feed(&report(0, &[]), &mut output), 0);
        assert_eq!(decoder.feed(&report(0, &[0x05]), &mut output), 1);
        assert_eq!(output[0], b'b');
    }

    #[test]
    fn boot_report_maps_enter_backspace_and_shifted_digits() {
        let mut decoder = BootKeyboardDecoder::new();
        let mut output = [0u8; 6];
        assert_eq!(
            decoder.feed(&report(0, &[0x2a, 0x28, 0x2c]), &mut output),
            3
        );
        assert_eq!(&output[..3], &[0x08, b'\n', b' ']);
        decoder.feed(&report(0, &[]), &mut output);
        assert_eq!(decoder.feed(&report(0x22, &[0x1e]), &mut output), 1);
        assert_eq!(output[0], b'!');
    }

    #[test]
    fn rollover_is_ignored_without_releasing_the_previous_key() {
        let mut decoder = BootKeyboardDecoder::new();
        let mut output = [0u8; 6];
        assert_eq!(decoder.feed(&report(0, &[0x04]), &mut output), 1);
        assert_eq!(decoder.feed(&report(0, &[0x01]), &mut output), 0);
        assert_eq!(decoder.feed(&report(0, &[0x04]), &mut output), 0);
    }

    #[test]
    fn parses_boot_keyboard_interface_and_interrupt_in_endpoint() {
        let config = [
            9, 2, 34, 0, 1, 1, 0, 0x80, 50, 9, 4, 2, 0, 1, 3, 1, 1, 0, 9, 0x21, 0x11, 0x01, 0, 1,
            0x22, 63, 0, 7, 5, 0x81, 3, 8, 0, 10,
        ];
        assert_eq!(
            find_boot_keyboard(&config),
            Ok(KeyboardEndpoint {
                configuration_value: 1,
                interface_number: 2,
                endpoint_address: 0x81,
                max_packet_size: 8,
                interval: 10,
            })
        );
    }

    #[test]
    fn rejects_mouse_and_truncated_descriptors() {
        let mouse = [
            9, 2, 25, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 1, 3, 1, 2, 0, 7, 5, 0x81, 3, 4, 0, 10,
        ];
        assert_eq!(
            find_boot_keyboard(&mouse),
            Err(DescriptorError::NoBootKeyboard)
        );
        assert_eq!(
            find_boot_keyboard(&[9, 2, 20, 0, 1]),
            Err(DescriptorError::Truncated)
        );
    }
}
