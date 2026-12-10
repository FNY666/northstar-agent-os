ROOT := $(abspath $(CURDIR)/..)
BUILD := $(CURDIR)/build

CC := x86_64-linux-gnu-gcc
LD := x86_64-linux-gnu-ld
OBJCOPY := x86_64-linux-gnu-objcopy
HOST_CC ?= gcc
PYTHON ?= python3

CFLAGS := -m64 -ffreestanding -fno-stack-protector -fno-pie -fcf-protection=none -fno-asynchronous-unwind-tables -fno-unwind-tables -mno-red-zone -Wall -Wextra -Werror -O2 -std=c11 -Iinclude
HOST_CFLAGS := -Wall -Wextra -Werror -std=c11 -Iinclude
LDFLAGS := -m elf_x86_64 -T $(CURDIR)/linker.ld -nostdlib

.PHONY: all clean kernel kernel-check allocator-test

all: kernel-check

kernel: $(BUILD)/northstar-kernel.elf $(BUILD)/northstar-kernel.bin

$(BUILD):
	mkdir -p $@

$(BUILD)/boot.o: boot.S | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/kernel.o: kernel.c | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/frame_allocator.o: memory/frame_allocator.c include/frame_allocator.h include/memory_map.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/northstar-kernel.elf: $(BUILD)/boot.o $(BUILD)/kernel.o $(BUILD)/frame_allocator.o linker.ld
	$(LD) $(LDFLAGS) -o $@ $(BUILD)/boot.o $(BUILD)/kernel.o $(BUILD)/frame_allocator.o

$(BUILD)/northstar-kernel.bin: $(BUILD)/northstar-kernel.elf
	$(OBJCOPY) -O binary $< $@

kernel-check: kernel
	$(PYTHON) check_kernel.py $(BUILD)/northstar-kernel.elf

allocator-test: tests/test_frame_allocator.c memory/frame_allocator.c include/frame_allocator.h include/memory_map.h
	$(HOST_CC) $(HOST_CFLAGS) tests/test_frame_allocator.c memory/frame_allocator.c -o $(BUILD)/test_frame_allocator
	$(BUILD)/test_frame_allocator

clean:
	rm -rf $(BUILD)
