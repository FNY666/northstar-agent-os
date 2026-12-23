#include "user_tcp_syscalls.h"

static volatile unsigned char probe_bss;

static size_t text_length(const char *text) {
    size_t length = 0;
    while (text[length] != '\0') {
        ++length;
    }
    return length;
}

static void write_text(const char *text) {
    (void)ns_tty_write(text, text_length(text));
}

static void write_u32(unsigned value) {
    char digits[10];
    size_t count = 0;
    do {
        digits[count++] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value != 0u);
    while (count != 0u) {
        char digit = digits[--count];
        (void)ns_tty_write(&digit, 1u);
    }
}

static void fail(unsigned operation, long result) {
    write_text("NORTHSTAR_TCP_CAPABILITY_PROBE_FAIL operation=");
    write_u32(operation);
    write_text(" result=");
    if (result < 0) {
        write_text("-");
        result = -result;
    }
    write_u32((unsigned)result);
    write_text("\r\n");
    ns_process_exit(1);
}

static void expect_denied(unsigned operation, long result) {
    if (result != -2) {
        fail(operation, result);
    }
}

__attribute__((section(".text.entry"), noreturn))
void user_entry(void) {
    probe_bss = 1u;
    if (probe_bss != 1u) {
        ns_process_exit(2);
    }
#ifdef NORTHSTAR_HTTPD_CAPABILITY_PROBE
    expect_denied(30u, ns_tcp_syscall2(30, 0, 0));
    expect_denied(25u, ns_tcp_syscall0(25));
    expect_denied(38u, ns_tcp_syscall0(38));
    write_text("NORTHSTAR_HTTPD_CAPABILITY_DENIED_OK connect=1 dhcp=1 udp_open=1\r\n");
#else
    expect_denied(30u, ns_tcp_syscall2(30, 0, 0));
    expect_denied(31u, ns_tcp_syscall3(31, 0, 0, 0));
    expect_denied(32u, ns_tcp_syscall3(32, 0, 0, 0));
    expect_denied(33u, ns_tcp_syscall1(33, 0));
    expect_denied(34u, ns_tcp_syscall2(34, 0, 0));
    expect_denied(35u, ns_tcp_syscall2(35, 0, 0));
    expect_denied(36u, ns_tcp_syscall1(36, 0));
    expect_denied(37u, ns_tcp_syscall1(37, 0));
    expect_denied(25u, ns_tcp_syscall0(25));
    expect_denied(38u, ns_tcp_syscall0(38));
    write_text("NORTHSTAR_TCP_CAPABILITY_DENIED_OK tcp=8 dhcp=1 udp_open=1 denied=10\r\n");
#endif
    ns_process_exit(0);
}
