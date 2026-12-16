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
