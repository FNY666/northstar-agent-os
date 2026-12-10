#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "frame_allocator.h"

struct fault_log {
    enum frame_allocator_fault fault;
    uint64_t address;
    unsigned count;
};

static void record_fault(enum frame_allocator_fault fault, uint64_t address,
                         void *context) {
    struct fault_log *log = (struct fault_log *)context;
    log->fault = fault;
    log->address = address;
    ++log->count;
}

static void test_deterministic_allocation(void) {
    const struct memory_range ranges[] = {
        {0, 0x1000, MEMORY_RANGE_RESERVED, 1},
        {0x1000, 0x5000, MEMORY_RANGE_AVAILABLE, 2},
        {0x6000, 0x2000, MEMORY_RANGE_RESERVED, 3},
        {0x8000, 0x4000, MEMORY_RANGE_AVAILABLE, 4},
    };
    const struct memory_map map = {ranges, sizeof(ranges) / sizeof(ranges[0])};
    uint8_t bitmap[8] = {0};
    struct fault_log log = {0};
    struct frame_allocator allocator;
    uint64_t page;

    assert(frame_allocator_init(&allocator, &map, bitmap, sizeof(bitmap),
                                record_fault, &log));
    assert(frame_allocator_frame_count(&allocator) == 12);
    assert(frame_allocator_free_count(&allocator) == 9);
    assert(frame_alloc(&allocator, &page) && page == 0x1000);
    assert(frame_alloc(&allocator, &page) && page == 0x2000);
    assert(frame_alloc(&allocator, &page) && page == 0x3000);
    assert(frame_allocator_free_count(&allocator) == 6);
    assert(log.count == 0);
}

static void test_reserve_and_release_are_state_checked(void) {
    const struct memory_range ranges[] = {
        {0, 0x10000, MEMORY_RANGE_AVAILABLE, 1},
    };
    const struct memory_map map = {ranges, 1};
    uint8_t bitmap[8] = {0};
    struct fault_log log = {0};
    struct frame_allocator allocator;
    uint64_t page;

    assert(frame_allocator_init(&allocator, &map, bitmap, sizeof(bitmap),
                                record_fault, &log));
    assert(frame_allocator_reserve_range(&allocator, 0x2501, 0x100));
    assert(frame_allocator_state(&allocator, 0x2000) == FRAME_RESERVED);
    assert(frame_allocator_state(&allocator, 0x3000) == FRAME_FREE);
    assert(frame_alloc(&allocator, &page) && page == 0x0000);
    assert(frame_free(&allocator, page));
    assert(!frame_free(&allocator, page));
    assert(log.fault == FRAME_FAULT_DOUBLE_FREE);
    assert(log.count == 1);
}

static void test_exhaustion_and_invalid_reserve_fail_closed(void) {
    const struct memory_range ranges[] = {
        {0x1000, 0x2000, MEMORY_RANGE_AVAILABLE, 1},
    };
    const struct memory_map map = {ranges, 1};
    uint8_t bitmap[2] = {0};
    struct fault_log log = {0};
    struct frame_allocator allocator;
    uint64_t page;

    assert(frame_allocator_init(&allocator, &map, bitmap, sizeof(bitmap),
                                record_fault, &log));
    assert(frame_alloc(&allocator, &page) && page == 0x1000);
    assert(frame_alloc(&allocator, &page) && page == 0x2000);
    assert(!frame_alloc(&allocator, &page));
    assert(!frame_allocator_reserve_range(&allocator, 0x1000, 0x1000));
    assert(log.fault == FRAME_FAULT_RESERVE_ALLOCATED);
    assert(log.count == 1);
}

static void test_overflow_is_rejected(void) {
    const struct memory_range ranges[] = {
        {UINT64_MAX - 0x100, 0x200, MEMORY_RANGE_AVAILABLE, 1},
    };
    const struct memory_map map = {ranges, 1};
    uint8_t bitmap[8] = {0};
    struct fault_log log = {0};
    struct frame_allocator allocator;

    assert(!frame_allocator_init(&allocator, &map, bitmap, sizeof(bitmap),
                                 record_fault, &log));
    assert(log.fault == FRAME_FAULT_MEMORY_MAP_OVERFLOW);
    assert(log.count == 1);
}

int main(void) {
    test_deterministic_allocation();
    test_reserve_and_release_are_state_checked();
    test_exhaustion_and_invalid_reserve_fail_closed();
    test_overflow_is_rejected();
    puts("frame allocator tests: OK");
    return 0;
}
