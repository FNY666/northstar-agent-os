#include <stdint.h>

#define VGA_MEMORY ((volatile uint16_t *)0xB8000u)
#define VGA_WIDTH 80u
#define VGA_HEIGHT 25u
#define COM1 0x3F8u

static uint16_t cursor;

static inline void outb(uint16_t port, uint8_t value) {
    __asm__ volatile ("outb %0, %1" : : "a"(value), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t value;
    __asm__ volatile ("inb %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

static void serial_init(void) {
    outb(COM1 + 1, 0x00); // Disable interrupts.
    outb(COM1 + 3, 0x80); // Enable divisor latch.
    outb(COM1 + 0, 0x03); // 38400 baud divisor low byte.
    outb(COM1 + 1, 0x00); // Divisor high byte.
    outb(COM1 + 3, 0x03); // 8 data bits, no parity, one stop bit.
    outb(COM1 + 2, 0xC7); // Enable FIFO and clear it.
    outb(COM1 + 4, 0x0B); // IRQs enabled, RTS/DSR set.
}

static void serial_putc(char value) {
    while ((inb(COM1 + 5) & 0x20u) == 0u) {
    }
    outb(COM1, (uint8_t)value);
}

static void serial_puts(const char *value) {
    for (; *value != '\0'; ++value) {
        serial_putc(*value);
    }
}

static void vga_clear(void) {
    for (uint32_t i = 0; i < VGA_WIDTH * VGA_HEIGHT; ++i) {
        VGA_MEMORY[i] = (uint16_t)(0x0700u | ' ');
    }
    cursor = 0;
}

static void vga_puts(const char *value) {
    for (; *value != '\0' && cursor < VGA_WIDTH * VGA_HEIGHT; ++value) {
        if (*value == '\n') {
            cursor = (uint16_t)(((cursor / VGA_WIDTH) + 1u) * VGA_WIDTH);
            continue;
        }
        VGA_MEMORY[cursor++] = (uint16_t)(0x0Fu << 8) | (uint8_t)*value;
    }
}

static int multiboot2_header_is_valid(uint32_t magic) {
    return magic == 0x36D76289u;
}

void kernel_main(uint32_t magic, uint32_t boot_info_address) {
    (void)boot_info_address;
    serial_init();
    vga_clear();

    if (!multiboot2_header_is_valid(magic)) {
        vga_puts("Northstar OS: invalid Multiboot2 handoff\n");
        serial_puts("northstar-os: invalid multiboot2 handoff\n");
        return;
    }

    vga_puts("Northstar OS\n\nboot: multiboot2 handoff accepted\nserial: COM1 online\nstatus: kernel entry reached\n");
    serial_puts("northstar-os: kernel entry reached\n");
}
