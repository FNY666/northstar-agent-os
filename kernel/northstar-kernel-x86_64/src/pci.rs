//! Bounded PCI configuration-space access through x86 mechanism 1.
//!
//! Enumeration is allocation-free and visits each bus/device once, probing
//! functions 1..7 only when function 0 advertises a multifunction device.

use core::sync::atomic::{compiler_fence, Ordering};

pub const CONFIG_ADDRESS_PORT: u16 = 0x0cf8;
pub const CONFIG_DATA_PORT: u16 = 0x0cfc;
pub const E1000_VENDOR_ID: u16 = 0x8086;
pub const E1000_82540EM_DEVICE_ID: u16 = 0x100e;
pub const ETHERNET_CLASS_CODE: u32 = 0x020000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PciAddress {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PciDevice {
    pub address: PciAddress,
    pub vendor_id: u16,
    pub device_id: u16,
    /// Three-byte PCI class code, e.g. 0x020000 for Ethernet controller.
    pub class_code: u32,
    pub header_type: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigError {
    DeviceOutOfRange,
    FunctionOutOfRange,
    RegisterOutOfRange,
    RegisterUnaligned,
    MalformedCapabilityList,
    MessageSignaledInterruptStillEnabled,
    MsiCapabilityNotFound,
    InvalidMsiMessage,
    MsiDisableFailed,
    MsiReadbackMismatch,
    MsiIntxDisableFailed,
    MsiEnableFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MsiMessage {
    pub address: u64,
    pub vector: u8,
}

impl MsiMessage {
    /// Build a fixed-delivery, physical-destination xAPIC MSI for one vector.
    pub const fn xapic_fixed(destination_apic_id: u8, vector: u8) -> Option<Self> {
        if vector < 0x10 || vector == 0xff {
            return None;
        }
        Some(Self {
            address: 0xfee0_0000 | ((destination_apic_id as u64) << 12),
            vector,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MsiCapability {
    pub offset: u8,
    pub is_64_bit: bool,
    pub per_vector_masking: bool,
    pub multiple_message_capable: u8,
}

/// Encode the CF8 mechanism-1 address register value for a dword config access.
pub const fn config_address(address: PciAddress, register: u8) -> Result<u32, ConfigError> {
    if address.device >= 32 {
        return Err(ConfigError::DeviceOutOfRange);
    }
    if address.function >= 8 {
        return Err(ConfigError::FunctionOutOfRange);
    }
    if register > 0xfc {
        return Err(ConfigError::RegisterOutOfRange);
    }
    if register & 3 != 0 {
        return Err(ConfigError::RegisterUnaligned);
    }
    Ok(0x8000_0000
        | ((address.bus as u32) << 16)
        | ((address.device as u32) << 11)
        | ((address.function as u32) << 8)
        | register as u32)
}

/// Read one aligned 32-bit PCI configuration register using mechanism 1.
/// The caller must be in ring 0; no user task can execute these port I/O ops.
pub unsafe fn read_config(address: PciAddress, register: u8) -> Result<u32, ConfigError> {
    let encoded = config_address(address, register)?;
    let value: u32;
    compiler_fence(Ordering::SeqCst);
    unsafe {
        core::arch::asm!(
            "out dx, eax",
            in("dx") CONFIG_ADDRESS_PORT,
            in("eax") encoded,
            options(nomem, nostack, preserves_flags)
        );
        core::arch::asm!(
            "in eax, dx",
            in("dx") CONFIG_DATA_PORT,
            out("eax") value,
            options(nomem, nostack, preserves_flags)
        );
    }
    compiler_fence(Ordering::SeqCst);
    Ok(value)
}

/// Write one aligned 32-bit PCI configuration register using mechanism 1.
pub unsafe fn write_config(
    address: PciAddress,
    register: u8,
    value: u32,
) -> Result<(), ConfigError> {
    let encoded = config_address(address, register)?;
    compiler_fence(Ordering::SeqCst);
    unsafe {
        core::arch::asm!(
            "out dx, eax",
            in("dx") CONFIG_ADDRESS_PORT,
            in("eax") encoded,
            options(nomem, nostack, preserves_flags)
        );
        core::arch::asm!(
            "out dx, eax",
            in("dx") CONFIG_DATA_PORT,
            in("eax") value,
            options(nomem, nostack, preserves_flags)
        );
    }
    compiler_fence(Ordering::SeqCst);
    Ok(())
}

/// Configure one fixed-delivery xAPIC MSI vector using PCI mechanism 1.
///
/// MSI stays disabled while its address/data are programmed. The PCI Command
/// register's upper Status half is never written back, avoiding accidental
/// write-one-to-clear status changes. MSI is enabled only after all relevant
/// fields and INTx Disable have been verified. On an enable/readback failure,
/// the helper makes a best-effort write to leave MSI disabled.
pub unsafe fn configure_single_msi(
    address: PciAddress,
    message: MsiMessage,
) -> Result<MsiCapability, ConfigError> {
    configure_single_msi_with(
        address,
        message,
        |address, register| unsafe { read_config(address, register) },
        |address, register, value| unsafe { write_config(address, register, value) },
    )
}

fn msi_register(capability: MsiCapability, relative: u8) -> Result<u8, ConfigError> {
    capability
        .offset
        .checked_add(relative)
        .filter(|register| *register <= 0xfc)
        .ok_or(ConfigError::MalformedCapabilityList)
}

fn find_msi_capability_with<R>(
    address: PciAddress,
    mut read: R,
) -> Result<Option<MsiCapability>, ConfigError>
where
    R: FnMut(PciAddress, u8) -> Result<u32, ConfigError>,
{
    const STATUS_CAPABILITIES_LIST: u32 = 1 << 20;
    if read(address, 0x04)? & STATUS_CAPABILITIES_LIST == 0 {
        return Ok(None);
    }

    let mut pointer = read(address, 0x34)? as u8;
    if pointer == 0 {
        return Err(ConfigError::MalformedCapabilityList);
    }
    let mut visited = [0u64; 4];
    let mut found = None;
    for _ in 0..48 {
        if !(0x40..=0xfc).contains(&pointer) || pointer & 3 != 0 {
            return Err(ConfigError::MalformedCapabilityList);
        }
        let slot = pointer as usize / 4;
        let visited_mask = 1u64 << (slot % 64);
        let visited_word = &mut visited[slot / 64];
        if *visited_word & visited_mask != 0 {
            return Err(ConfigError::MalformedCapabilityList);
        }
        *visited_word |= visited_mask;

        let header = read(address, pointer)?;
        if header as u8 == 0x05 {
            if found.is_some() {
                return Err(ConfigError::MalformedCapabilityList);
            }
            let control = (header >> 16) as u16;
            let is_64_bit = control & (1 << 7) != 0;
            let per_vector_masking = control & (1 << 8) != 0;
            let last_register = if per_vector_masking {
                if is_64_bit {
                    0x10
                } else {
                    0x0c
                }
            } else if is_64_bit {
                0x0c
            } else {
                0x08
            };
            if pointer
                .checked_add(last_register)
                .is_none_or(|end| end > 0xfc)
            {
                return Err(ConfigError::MalformedCapabilityList);
            }
            found = Some(MsiCapability {
                offset: pointer,
                is_64_bit,
                per_vector_masking,
                multiple_message_capable: ((control >> 1) & 0x7) as u8,
            });
        }

        pointer = (header >> 8) as u8;
        if pointer == 0 {
            return Ok(found);
        }
    }
    Err(ConfigError::MalformedCapabilityList)
}

fn configure_single_msi_with<R, W>(
    address: PciAddress,
    message: MsiMessage,
    mut read: R,
    mut write: W,
) -> Result<MsiCapability, ConfigError>
where
    R: FnMut(PciAddress, u8) -> Result<u32, ConfigError>,
    W: FnMut(PciAddress, u8, u32) -> Result<(), ConfigError>,
{
    const MSI_ENABLE: u16 = 1;
    const MSI_MULTIPLE_MESSAGE_ENABLE: u16 = 0x7 << 4;
    const PCI_COMMAND_INTX_DISABLE: u16 = 1 << 10;

    if message.vector < 0x10
        || message.vector == 0xff
        || message.address >> 32 != 0
        || message.address & 0x0fff != 0
        || message.address & 0xfff0_0000 != 0xfee0_0000
    {
        return Err(ConfigError::InvalidMsiMessage);
    }
    let capability =
        find_msi_capability_with(address, &mut read)?.ok_or(ConfigError::MsiCapabilityNotFound)?;
    let header_register = capability.offset;
    let address_low_register = msi_register(capability, 0x04)?;
    let address_high_register = if capability.is_64_bit {
        Some(msi_register(capability, 0x08)?)
    } else {
        None
    };
    let data_register = msi_register(capability, if capability.is_64_bit { 0x0c } else { 0x08 })?;
    let mask_register = if capability.per_vector_masking {
        Some(msi_register(
            capability,
            if capability.is_64_bit { 0x10 } else { 0x0c },
        )?)
    } else {
        None
    };

    let initial_header = read(address, header_register)?;
    if initial_header as u8 != 0x05 {
        return Err(ConfigError::MalformedCapabilityList);
    }
    let capability_header = initial_header as u16;
    let initial_control = (initial_header >> 16) as u16;
    let disabled_control = initial_control & !(MSI_ENABLE | MSI_MULTIPLE_MESSAGE_ENABLE);
    write(
        address,
        header_register,
        capability_header as u32 | ((disabled_control as u32) << 16),
    )?;
    let disabled_readback = read(address, header_register)?;
    let disabled_readback_control = (disabled_readback >> 16) as u16;
    if disabled_readback_control & (MSI_ENABLE | MSI_MULTIPLE_MESSAGE_ENABLE) != 0 {
        return Err(ConfigError::MsiDisableFailed);
    }

    write(address, address_low_register, message.address as u32)?;
    if let Some(register) = address_high_register {
        write(address, register, (message.address >> 32) as u32)?;
    }
    let old_data = read(address, data_register)?;
    let programmed_data = (old_data & 0xffff_0000) | message.vector as u32;
    write(address, data_register, programmed_data)?;
    if let Some(register) = mask_register {
        let mask = read(address, register)?;
        if mask & 1 != 0 {
            write(address, register, mask & !1)?;
        }
    }

    // Write only Command[15:0]. Status[31:16] contains write-one-to-clear bits.
    let command = read(address, 0x04)? as u16;
    write(address, 0x04, (command | PCI_COMMAND_INTX_DISABLE) as u32)?;

    if read(address, address_low_register)? != message.address as u32
        || address_high_register.is_some_and(|register| {
            read(address, register).map_or(true, |value| value != (message.address >> 32) as u32)
        })
        || read(address, data_register)? as u16 != message.vector as u16
        || read(address, 0x04)? as u16 & PCI_COMMAND_INTX_DISABLE == 0
        || mask_register
            .is_some_and(|register| read(address, register).map_or(true, |value| value & 1 != 0))
    {
        return Err(ConfigError::MsiReadbackMismatch);
    }

    let enabled_control = disabled_control | MSI_ENABLE;
    if let Err(error) = write(
        address,
        header_register,
        capability_header as u32 | ((enabled_control as u32) << 16),
    ) {
        let _ = write(
            address,
            header_register,
            capability_header as u32 | ((disabled_control as u32) << 16),
        );
        return Err(error);
    }
    let enabled_readback = match read(address, header_register) {
        Ok(value) => value,
        Err(error) => {
            let _ = write(
                address,
                header_register,
                capability_header as u32 | ((disabled_control as u32) << 16),
            );
            return Err(error);
        }
    };
    let enabled_readback_control = (enabled_readback >> 16) as u16;
    if enabled_readback_control & MSI_ENABLE == 0
        || enabled_readback_control & MSI_MULTIPLE_MESSAGE_ENABLE != 0
    {
        let _ = write(
            address,
            header_register,
            capability_header as u32 | ((disabled_control as u32) << 16),
        );
        return Err(ConfigError::MsiEnableFailed);
    }
    Ok(capability)
}

/// Disable MSI/MSI-X so a legacy INTx driver can use the PCI interrupt line.
/// Returns true when at least one enabled message-signaled mode was cleared.
pub unsafe fn disable_message_signaled_interrupts(
    address: PciAddress,
) -> Result<bool, ConfigError> {
    disable_message_signaled_interrupts_with(
        address,
        |address, register| unsafe { read_config(address, register) },
        |address, register, value| unsafe { write_config(address, register, value) },
    )
}

fn disable_message_signaled_interrupts_with<R, W>(
    address: PciAddress,
    mut read: R,
    mut write: W,
) -> Result<bool, ConfigError>
where
    R: FnMut(PciAddress, u8) -> Result<u32, ConfigError>,
    W: FnMut(PciAddress, u8, u32) -> Result<(), ConfigError>,
{
    const STATUS_CAPABILITIES_LIST: u32 = 1 << 20;
    const MSI_ENABLE: u32 = 1 << 16;
    const MSIX_ENABLE: u32 = 1 << 31;

    if read(address, 0x04)? & STATUS_CAPABILITIES_LIST == 0 {
        return Ok(false);
    }
    let mut pointer = read(address, 0x34)? as u8;
    if pointer == 0 {
        return Err(ConfigError::MalformedCapabilityList);
    }

    let mut visited = [0u64; 4];
    let mut disabled = false;
    for _ in 0..48 {
        if !(0x40..=0xfc).contains(&pointer) || pointer & 3 != 0 {
            return Err(ConfigError::MalformedCapabilityList);
        }
        let slot = pointer as usize / 4;
        let visited_mask = 1u64 << (slot % 64);
        let visited_word = &mut visited[slot / 64];
        if *visited_word & visited_mask != 0 {
            return Err(ConfigError::MalformedCapabilityList);
        }
        *visited_word |= visited_mask;

        let capability = read(address, pointer)?;
        let enable_mask = match capability as u8 {
            0x05 => MSI_ENABLE,
            0x11 => MSIX_ENABLE,
            _ => 0,
        };
        if capability & enable_mask != 0 {
            write(address, pointer, capability & !enable_mask)?;
            if read(address, pointer)? & enable_mask != 0 {
                return Err(ConfigError::MessageSignaledInterruptStillEnabled);
            }
            disabled = true;
        }

        pointer = (capability >> 8) as u8;
        if pointer == 0 {
            return Ok(disabled);
        }
    }
    Err(ConfigError::MalformedCapabilityList)
}

/// Enumerate all 256 buses with bounded device/function counts.
///
/// `read` must return `u32::MAX` for an inaccessible/absent config dword. `visit`
/// is invoked exactly once for every discovered PCI function. The returned count
/// includes bridge and non-network functions, not just matching devices.
pub fn enumerate<R, V>(mut read: R, mut visit: V) -> usize
where
    R: FnMut(PciAddress, u8) -> u32,
    V: FnMut(PciDevice),
{
    let mut found = 0usize;
    for bus in 0u16..=u8::MAX as u16 {
        for device in 0u8..32 {
            let address0 = PciAddress {
                bus: bus as u8,
                device,
                function: 0,
            };
            let id0 = read(address0, 0x00);
            if id0 as u16 == u16::MAX {
                continue;
            }
            let class0 = read(address0, 0x08);
            let header0 = read(address0, 0x0c);
            report_function(address0, id0, class0, header0, &mut visit, &mut found);
            if ((header0 >> 16) as u8) & 0x80 == 0 {
                continue;
            }
            for function in 1u8..8 {
                let address = PciAddress {
                    bus: bus as u8,
                    device,
                    function,
                };
                let id = read(address, 0x00);
                if id as u16 == u16::MAX {
                    continue;
                }
                let class = read(address, 0x08);
                let header = read(address, 0x0c);
                report_function(address, id, class, header, &mut visit, &mut found);
            }
        }
    }
    found
}

fn report_function<V>(
    address: PciAddress,
    id: u32,
    class: u32,
    header: u32,
    visit: &mut V,
    found: &mut usize,
) where
    V: FnMut(PciDevice),
{
    visit(PciDevice {
        address,
        vendor_id: id as u16,
        device_id: (id >> 16) as u16,
        class_code: class >> 8,
        header_type: (header >> 16) as u8,
    });
    *found += 1;
}

#[cfg(test)]
mod capability_tests {
    use super::*;
    use std::cell::RefCell;

    const ADDRESS: PciAddress = PciAddress {
        bus: 0,
        device: 3,
        function: 0,
    };

    #[test]
    fn disables_msi_and_msix_without_changing_other_control_bits() {
        let config = RefCell::new([0u32; 64]);
        config.borrow_mut()[0x04 / 4] = 1 << 20;
        config.borrow_mut()[0x34 / 4] = 0x40;
        config.borrow_mut()[0x40 / 4] = (0x0181 << 16) | (0x48 << 8) | 0x05;
        config.borrow_mut()[0x48 / 4] = (0x8003 << 16) | 0x11;

        let disabled = disable_message_signaled_interrupts_with(
            ADDRESS,
            |_, register| Ok(config.borrow()[register as usize / 4]),
            |_, register, value| {
                config.borrow_mut()[register as usize / 4] = value;
                Ok(())
            },
        )
        .unwrap();

        assert!(disabled);
        let registers = config.borrow();
        assert_eq!(registers[0x40 / 4] & 0xffff_0000, 0x0180 << 16);
        assert_eq!(registers[0x48 / 4] & 0xffff_0000, 0x0003 << 16);
        assert_eq!(registers[0x40 / 4] & 0xffff, (0x48 << 8) | 0x05);
        assert_eq!(registers[0x48 / 4] & 0xffff, 0x11);
    }

    #[test]
    fn no_capability_list_leaves_interrupt_mode_unchanged() {
        let config = [0u32; 64];
        assert_eq!(
            disable_message_signaled_interrupts_with(
                ADDRESS,
                |_, register| Ok(config[register as usize / 4]),
                |_, _, _| Ok(()),
            ),
            Ok(false)
        );
    }

    #[test]
    fn malformed_capability_cycle_is_rejected_within_the_walk_bound() {
        let config = RefCell::new([0u32; 64]);
        config.borrow_mut()[0x04 / 4] = 1 << 20;
        config.borrow_mut()[0x34 / 4] = 0x40;
        config.borrow_mut()[0x40 / 4] = (0x40 << 8) | 0x01;

        assert_eq!(
            disable_message_signaled_interrupts_with(
                ADDRESS,
                |_, register| Ok(config.borrow()[register as usize / 4]),
                |_, register, value| {
                    config.borrow_mut()[register as usize / 4] = value;
                    Ok(())
                },
            ),
            Err(ConfigError::MalformedCapabilityList)
        );
    }

    #[test]
    fn configures_64_bit_pvm_msi_only_after_message_and_intx_readback() {
        let config = RefCell::new([0u32; 64]);
        let mut writes = Vec::new();
        let initial_control = 1 | (2 << 1) | (1 << 4) | (1 << 7) | (1 << 8);
        config.borrow_mut()[0x04 / 4] = 0xa5b5_0001;
        config.borrow_mut()[0x34 / 4] = 0x40;
        config.borrow_mut()[0x40 / 4] = ((initial_control as u32) << 16) | 0x05;
        config.borrow_mut()[0x4c / 4] = 0xbeef_0000;
        config.borrow_mut()[0x50 / 4] = 0x1234_0001;
        let message = MsiMessage::xapic_fixed(0x2a, 0x60).unwrap();

        let capability = configure_single_msi_with(
            ADDRESS,
            message,
            |_, register| Ok(config.borrow()[register as usize / 4]),
            |_, register, value| {
                writes.push((register, value));
                if register == 0x04 {
                    let old = config.borrow()[register as usize / 4];
                    config.borrow_mut()[register as usize / 4] =
                        (old & 0xffff_0000) | (value & 0xffff);
                } else {
                    config.borrow_mut()[register as usize / 4] = value;
                }
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(
            capability,
            MsiCapability {
                offset: 0x40,
                is_64_bit: true,
                per_vector_masking: true,
                multiple_message_capable: 2,
            }
        );
        assert_eq!(config.borrow()[0x44 / 4], 0xfee2_a000);
        assert_eq!(config.borrow()[0x48 / 4], 0);
        assert_eq!(config.borrow()[0x4c / 4], 0xbeef_0060);
        assert_eq!(config.borrow()[0x50 / 4], 0x1234_0000);
        assert_eq!(config.borrow()[0x04 / 4], 0xa5b5_0401);
        let final_control = (config.borrow()[0x40 / 4] >> 16) as u16;
        assert_ne!(final_control & 1, 0);
        assert_eq!(final_control & (0x7 << 4), 0);
        assert_eq!(final_control & (0x7 << 1), 2 << 1);
        assert_ne!(final_control & (1 << 7), 0);
        assert_ne!(final_control & (1 << 8), 0);
        let command_write = writes
            .iter()
            .position(|(register, _)| *register == 0x04)
            .unwrap();
        let final_header_write = writes
            .iter()
            .rposition(|(register, _)| *register == 0x40)
            .unwrap();
        assert!(
            writes
                .iter()
                .position(|(register, _)| *register == 0x4c)
                .unwrap()
                < command_write
        );
        assert!(command_write < final_header_write);
        assert_ne!((writes[0].1 >> 16) & 1, 1);
    }

    #[test]
    fn configures_32_bit_pvm_msi_and_preserves_unrelated_mask_and_data_bits() {
        let config = RefCell::new([0u32; 64]);
        config.borrow_mut()[0x04 / 4] = 1 << 20;
        config.borrow_mut()[0x34 / 4] = 0x40;
        config.borrow_mut()[0x40 / 4] = (1 << 8) << 16 | 0x05;
        config.borrow_mut()[0x48 / 4] = 0xcafe_0000;
        config.borrow_mut()[0x4c / 4] = 0xabcd_0001;
        let message = MsiMessage::xapic_fixed(7, 0x61).unwrap();

        let capability = configure_single_msi_with(
            ADDRESS,
            message,
            |_, register| Ok(config.borrow()[register as usize / 4]),
            |_, register, value| {
                config.borrow_mut()[register as usize / 4] = value;
                Ok(())
            },
        )
        .unwrap();

        assert!(!capability.is_64_bit);
        assert!(capability.per_vector_masking);
        assert_eq!(config.borrow()[0x44 / 4], 0xfee0_7000);
        assert_eq!(config.borrow()[0x48 / 4], 0xcafe_0061);
        assert_eq!(config.borrow()[0x4c / 4], 0xabcd_0000);
    }

    #[test]
    fn failed_message_readback_keeps_msi_disabled_and_does_not_enable_it() {
        let config = RefCell::new([0u32; 64]);
        let mut writes = Vec::new();
        config.borrow_mut()[0x04 / 4] = 1 << 20;
        config.borrow_mut()[0x34 / 4] = 0x40;
        config.borrow_mut()[0x40 / 4] = (1 << 16) | 0x05;
        let message = MsiMessage::xapic_fixed(1, 0x62).unwrap();

        let result = configure_single_msi_with(
            ADDRESS,
            message,
            |_, register| Ok(config.borrow()[register as usize / 4]),
            |_, register, value| {
                writes.push((register, value));
                if register != 0x44 {
                    config.borrow_mut()[register as usize / 4] = value;
                }
                Ok(())
            },
        );

        assert_eq!(result, Err(ConfigError::MsiReadbackMismatch));
        assert_eq!((config.borrow()[0x40 / 4] >> 16) & 1, 0);
        assert_ne!(config.borrow()[0x04 / 4] as u16 & (1 << 10), 0);
        assert!(!writes
            .iter()
            .any(|(register, value)| { *register == 0x40 && (value >> 16) & 1 != 0 }));
    }

    #[test]
    fn msi_enable_readback_failure_is_rolled_back() {
        let config = RefCell::new([0u32; 64]);
        config.borrow_mut()[0x04 / 4] = 1 << 20;
        config.borrow_mut()[0x34 / 4] = 0x40;
        config.borrow_mut()[0x40 / 4] = 0x05;
        let message = MsiMessage::xapic_fixed(2, 0x63).unwrap();

        let result = configure_single_msi_with(
            ADDRESS,
            message,
            |_, register| Ok(config.borrow()[register as usize / 4]),
            |_, register, value| {
                if register == 0x40 {
                    config.borrow_mut()[register as usize / 4] = value & !(1 << 16);
                } else {
                    config.borrow_mut()[register as usize / 4] = value;
                }
                Ok(())
            },
        );

        assert_eq!(result, Err(ConfigError::MsiEnableFailed));
        assert_eq!((config.borrow()[0x40 / 4] >> 16) & 1, 0);
        assert_ne!(config.borrow()[0x04 / 4] as u16 & (1 << 10), 0);
    }

    #[test]
    fn absent_capability_and_invalid_xapic_vector_do_not_write_config() {
        assert_eq!(MsiMessage::xapic_fixed(0, 0x0f), None);
        assert_eq!(MsiMessage::xapic_fixed(0, 0xff), None);
        let config = [0u32; 64];
        let writes = RefCell::new(0usize);
        let result = configure_single_msi_with(
            ADDRESS,
            MsiMessage {
                address: 0xfee0_0000,
                vector: 0x60,
            },
            |_, register| Ok(config[register as usize / 4]),
            |_, _, _| {
                *writes.borrow_mut() += 1;
                Ok(())
            },
        );
        assert_eq!(result, Err(ConfigError::MsiCapabilityNotFound));
        assert_eq!(*writes.borrow(), 0);
        assert_eq!(
            configure_single_msi_with(
                ADDRESS,
                MsiMessage {
                    address: 0xfee0_0000 | 1,
                    vector: 0x60,
                },
                |_, _| Ok(0),
                |_, _, _| panic!("invalid message must not write config"),
            ),
            Err(ConfigError::InvalidMsiMessage)
        );
    }
}
