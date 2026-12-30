use core::arch::asm;
use core::mem::size_of;
use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::pci::{self, MsiMessage, PciAddress, PciDevice};

const EDU_VENDOR_ID: u16 = 0x1234;
const EDU_DEVICE_ID: u16 = 0x11e8;
const EDU_VECTOR: u8 = 0x60;
const EDU_BAR0: u8 = 0x10;
const EDU_MMIO_BYTES: u32 = 4096;
const EDU_ID_OFFSET: usize = 0x00 / size_of::<u32>();
const EDU_INTERRUPT_STATUS_OFFSET: usize = 0x24 / size_of::<u32>();
const EDU_INTERRUPT_RAISE_OFFSET: usize = 0x60 / size_of::<u32>();
const EDU_INTERRUPT_ACK_OFFSET: usize = 0x64 / size_of::<u32>();
const PCI_COMMAND_MEMORY_SPACE: u16 = 1 << 1;
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
const IRQ_TRIGGER_COUNT: u32 = 3;
const IRQ_POLL_LIMIT: usize = 20_000_000;

static EDU_MMIO_BASE: AtomicU64 = AtomicU64::new(0);
static IRQ_COUNT: AtomicU32 = AtomicU32::new(0);
static ACK_COUNT: AtomicU32 = AtomicU32::new(0);
static EOI_COUNT: AtomicU32 = AtomicU32::new(0);
static IRQ_ERROR_COUNT: AtomicU32 = AtomicU32::new(0);

unsafe extern "C" {
    fn isr_pci_msi_test();
}

pub(super) fn handle_interrupt() {
    let base = EDU_MMIO_BASE.load(Ordering::Acquire) as *mut u32;
    if base.is_null() {
        IRQ_ERROR_COUNT.fetch_add(1, Ordering::SeqCst);
    } else {
        let status = unsafe { read_volatile(base.add(EDU_INTERRUPT_STATUS_OFFSET)) };
        if status != 1 {
            IRQ_ERROR_COUNT.fetch_add(1, Ordering::SeqCst);
        }
        if status != 0 {
            unsafe { write_volatile(base.add(EDU_INTERRUPT_ACK_OFFSET), status) };
            let after_ack = unsafe { read_volatile(base.add(EDU_INTERRUPT_STATUS_OFFSET)) };
            if after_ack == 0 {
                ACK_COUNT.fetch_add(1, Ordering::SeqCst);
            } else {
                IRQ_ERROR_COUNT.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
    super::lapic_write(super::LAPIC_EOI_OFFSET, 0);
    EOI_COUNT.fetch_add(1, Ordering::SeqCst);
    IRQ_COUNT.fetch_add(1, Ordering::SeqCst);
}

fn fail(reason: &[u8]) -> ! {
    super::serial_write(b"NORTHSTAR_PCI_MSI_FAIL reason=");
    super::serial_write(reason);
    super::serial_write(b"\r\n");
    super::exit_qemu(0x11)
}

fn read_config(address: PciAddress, register: u8) -> u32 {
    unsafe { pci::read_config(address, register) }.unwrap_or_else(|_| fail(b"pci_config_read"))
}

fn find_edu() -> (Option<PciAddress>, u32) {
    let mut found = None;
    let mut matching_devices = 0u32;
    let pci_functions = unsafe {
        pci::enumerate(
            |address, register| pci::read_config(address, register).unwrap_or(u32::MAX),
            |device: PciDevice| {
                if device.vendor_id == EDU_VENDOR_ID && device.device_id == EDU_DEVICE_ID {
                    matching_devices += 1;
                    found = Some(device.address);
                }
            },
        )
    };
    if matching_devices > 1 {
        fail(b"duplicate_edu_device");
    }
    (found, pci_functions as u32)
}

fn enable_memory_space_and_bus_master(address: PciAddress) {
    let required = PCI_COMMAND_MEMORY_SPACE | PCI_COMMAND_BUS_MASTER;
    let command = read_config(address, 0x04) as u16;
    if unsafe { pci::write_config(address, 0x04, (command | required) as u32) }.is_err() {
        fail(b"device_command_write");
    }
    if read_config(address, 0x04) as u16 & required != required {
        fail(b"device_command_readback");
    }
}

fn edu_bar0_base(address: PciAddress) -> u64 {
    let low = read_config(address, EDU_BAR0);
    if low & 1 != 0 {
        fail(b"edu_bar0_is_io");
    }
    let address_low = (low & 0xffff_fff0) as u64;
    let base = match (low >> 1) & 0x3 {
        0 => address_low,
        2 => address_low | ((read_config(address, EDU_BAR0 + 4) as u64) << 32),
        _ => fail(b"edu_bar0_memory_type"),
    };
    if base == 0 || base & 0xfff != 0 || base >> 32 != 0 {
        fail(b"edu_bar0_address");
    }
    if !super::map_pci_mmio(base, EDU_MMIO_BYTES) {
        fail(b"edu_bar0_mmio_map");
    }
    base
}

fn install_msi_idt_gate() {
    let vector = EDU_VECTOR as usize;
    let handler = isr_pci_msi_test as *const () as usize as u64;
    unsafe {
        let idt = addr_of_mut!(super::IDT).cast::<super::IdtEntry>();
        idt.add(vector).write(super::IdtEntry {
            offset_low: handler as u16,
            selector: super::KERNEL_CODE_SELECTOR,
            ist: 0,
            attributes: 0x8e,
            offset_middle: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        });
        let idtr = super::IdtRegister {
            limit: (size_of::<super::IdtEntry>() * 256 - 1) as u16,
            base: idt as u64,
        };
        asm!("lidt [{}]", in(reg) &idtr, options(readonly, nostack, preserves_flags));
        let gate = idt.add(vector).read();
        let installed_handler = (gate.offset_low as u64)
            | ((gate.offset_middle as u64) << 16)
            | ((gate.offset_high as u64) << 32);
        if gate.selector != super::KERNEL_CODE_SELECTOR
            || gate.ist != 0
            || gate.attributes != 0x8e
            || installed_handler != handler
        {
            fail(b"idt_gate_readback");
        }
    }
}

fn trigger_and_verify_interrupts(base: u64) {
    let mmio = base as *mut u32;
    if unsafe { read_volatile(mmio.add(EDU_INTERRUPT_STATUS_OFFSET)) } != 0 {
        fail(b"edu_interrupt_status_not_clear_before_test");
    }
    IRQ_COUNT.store(0, Ordering::SeqCst);
    ACK_COUNT.store(0, Ordering::SeqCst);
    EOI_COUNT.store(0, Ordering::SeqCst);
    IRQ_ERROR_COUNT.store(0, Ordering::SeqCst);
    EDU_MMIO_BASE.store(base, Ordering::Release);

    unsafe { asm!("sti", options(nomem, nostack)) };
    for expected in 1..=IRQ_TRIGGER_COUNT {
        unsafe { write_volatile(mmio.add(EDU_INTERRUPT_RAISE_OFFSET), 1) };
        let mut polls = 0usize;
        while IRQ_COUNT.load(Ordering::Acquire) < expected && polls < IRQ_POLL_LIMIT {
            unsafe { asm!("pause", options(nomem, nostack, preserves_flags)) };
            polls += 1;
        }
        let interrupts = IRQ_COUNT.load(Ordering::Acquire);
        let acknowledgements = ACK_COUNT.load(Ordering::Acquire);
        let eois = EOI_COUNT.load(Ordering::Acquire);
        let errors = IRQ_ERROR_COUNT.load(Ordering::Acquire);
        let status = unsafe { read_volatile(mmio.add(EDU_INTERRUPT_STATUS_OFFSET)) };
        if interrupts != expected
            || acknowledgements != expected
            || eois != expected
            || errors != 0
            || status != 0
        {
            unsafe { asm!("cli", options(nomem, nostack)) };
            super::serial_write(b"NORTHSTAR_PCI_MSI_IRQ_FAIL expected=");
            super::serial_write_u32(expected);
            super::serial_write(b" irq=");
            super::serial_write_u32(interrupts);
            super::serial_write(b" ack=");
            super::serial_write_u32(acknowledgements);
            super::serial_write(b" eoi=");
            super::serial_write_u32(eois);
            super::serial_write(b" error=");
            super::serial_write_u32(errors);
            super::serial_write(b" status=");
            super::serial_write_hex(status as u64);
            super::serial_write(b"\r\n");
            super::exit_qemu(0x11);
        }
    }
    unsafe { asm!("cli", options(nomem, nostack)) };
}

pub(super) fn run() -> ! {
    unsafe { asm!("cli", options(nomem, nostack)) };
    let (edu, pci_functions) = find_edu();
    let scenario = env!("NORTHSTAR_PCI_MSI_TEST_SCENARIO");
    match (scenario, edu) {
        ("absent", None) => {
            super::serial_write(b"NORTHSTAR_PCI_MSI_ABSENT_OK pci_functions=");
            super::serial_write_u32(pci_functions);
            super::serial_write(b" msi_programmed=0\r\n");
            super::exit_qemu(0x10)
        }
        ("absent", Some(_)) => fail(b"unexpected_edu_device"),
        ("present", None) => fail(b"device_absent"),
        ("present", Some(address)) => {
            super::install_tss_and_idt();
            super::initialize_pic_pit(false, false, None, false);
            if let Err(reason) = super::initialize_local_apic(false) {
                super::serial_write(b"NORTHSTAR_PCI_MSI_FAIL reason=local_apic_");
                super::serial_write(reason.as_bytes());
                super::serial_write(b"\r\n");
                super::exit_qemu(0x11);
            }
            install_msi_idt_gate();
            enable_memory_space_and_bus_master(address);
            let base = edu_bar0_base(address);
            let mmio = base as *const u32;
            let identifier = unsafe { read_volatile(mmio.add(EDU_ID_OFFSET)) };
            if identifier & 0xffff != 0x00ed {
                fail(b"edu_id_mismatch");
            }

            let apic_id = (super::lapic_read(0x020) >> 24) as u8;
            let message = MsiMessage::xapic_fixed(apic_id, EDU_VECTOR)
                .unwrap_or_else(|| fail(b"invalid_msi_vector"));
            let capability = unsafe { pci::configure_single_msi(address, message) }
                .unwrap_or_else(|_| fail(b"msi_configuration"));
            let command = read_config(address, 0x04) as u16;
            let msi_control = (read_config(address, capability.offset) >> 16) as u16;
            if command & (1 << 10) == 0 || msi_control & 1 == 0 || msi_control & (0x7 << 4) != 0 {
                fail(b"msi_post_enable_readback");
            }
            super::serial_write(b"NORTHSTAR_PCI_MSI_CONFIGURED vendor=1234 device=11e8 vector=");
            super::serial_write_u32(EDU_VECTOR as u32);
            super::serial_write(b" apic_id=");
            super::serial_write_u32(apic_id as u32);
            super::serial_write(b" capability=");
            super::serial_write_u32(capability.offset as u32);
            super::serial_write(b" 64bit=");
            super::serial_write_u32(capability.is_64_bit as u32);
            super::serial_write(b" pvm=");
            super::serial_write_u32(capability.per_vector_masking as u32);
            super::serial_write(b" intx_disabled=1\r\n");

            trigger_and_verify_interrupts(base);
            super::serial_write(b"NORTHSTAR_PCI_MSI_OK triggers=");
            super::serial_write_u32(IRQ_TRIGGER_COUNT);
            super::serial_write(b" handler=3 device_ack=3 lapic_eoi=3 intx_disabled=1 bios=1\r\n");
            super::exit_qemu(0x10)
        }
        _ => fail(b"unknown_scenario"),
    }
}
