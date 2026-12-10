#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "vmm.h"

#define TEST_FRAMES 512u

static uint64_t table_pages[TEST_FRAMES][VMM_PAGE_TABLE_ENTRIES];

struct fault_log {
    enum vmm_fault fault;
    uint64_t virtual_address;
    unsigned count;
};

static uint64_t *access_table(uint64_t physical_address, void *context) {
    (void)context;
    if (physical_address % NORTHSTAR_PAGE_SIZE != 0 ||
        physical_address / NORTHSTAR_PAGE_SIZE >= TEST_FRAMES) {
        return NULL;
    }
    return table_pages[physical_address / NORTHSTAR_PAGE_SIZE];
}

static void record_fault(enum vmm_fault fault, uint64_t virtual_address,
                         void *context) {
    struct fault_log *log = (struct fault_log *)context;
    log->fault = fault;
    log->virtual_address = virtual_address;
    ++log->count;
}

static void init_allocator(struct frame_allocator *allocator,
                           uint8_t *bitmap, size_t bitmap_bytes,
                           struct fault_log *log) {
    const struct memory_range ranges[] = {
        {0, 0x1000, MEMORY_RANGE_RESERVED, 1},
        {0x1000, 0x300000, MEMORY_RANGE_AVAILABLE, 2},
    };
    const struct memory_map map = {ranges, 2};

    assert(frame_allocator_init(allocator, &map, bitmap, bitmap_bytes, NULL,
                                NULL));
    assert(frame_allocator_reserve_range(allocator, 0x200000, 0x2000));
    log->fault = VMM_FAULT_NONE;
    log->virtual_address = 0;
    log->count = 0;
}

static void test_dynamic_mapping_and_pruning(void) {
    uint8_t bitmap[256] = {0};
    struct frame_allocator allocator;
    struct fault_log log;
    struct vmm vmm = {0};
    uint64_t physical;
    uint64_t free_after_init;

    init_allocator(&allocator, bitmap, sizeof(bitmap), &log);
    free_after_init = frame_allocator_free_count(&allocator);
    assert(vmm_init(&vmm, &allocator, access_table, record_fault, &log));
    assert(frame_allocator_free_count(&allocator) == free_after_init - 1);

    assert(vmm_map_page(&vmm, 0x400000, 0x200000, VMM_PAGE_READ));
    assert(vmm_translate(&vmm, 0x400123, &physical));
    assert(physical == 0x200123);
    assert(vmm_map_page(&vmm, 0x401000, 0x201000, VMM_PAGE_WRITE));
    assert(vmm_translate(&vmm, 0x401fff, &physical));
    assert(physical == 0x201fff);
    assert(!vmm_map_page(&vmm, 0x400000, 0x202000, VMM_PAGE_READ));
    assert(log.fault == VMM_FAULT_MAPPING_EXISTS);

    assert(vmm_unmap_page(&vmm, 0x400000));
    assert(!vmm_translate(&vmm, 0x400000, &physical));
    assert(vmm_translate(&vmm, 0x401000, &physical));
    assert(vmm_unmap_page(&vmm, 0x401000));
    assert(frame_allocator_free_count(&allocator) == free_after_init - 1);
    assert(vmm_destroy(&vmm));
    assert(frame_allocator_free_count(&allocator) == free_after_init);
    assert(frame_allocator_state(&allocator, 0x200000) == FRAME_RESERVED);
    assert(log.count == 1);
}

static void test_permissions_and_canonicality_fail_closed(void) {
    uint8_t bitmap[256] = {0};
    struct frame_allocator allocator;
    struct fault_log log;
    struct vmm vmm = {0};

    init_allocator(&allocator, bitmap, sizeof(bitmap), &log);
    assert(vmm_init(&vmm, &allocator, access_table, record_fault, &log));
    assert(!vmm_map_page(&vmm, 0x800000, 0x210000,
                         VMM_PAGE_WRITE | VMM_PAGE_EXECUTE));
    assert(log.fault == VMM_FAULT_WRITE_EXECUTE);
    assert(!vmm_map_page(&vmm, UINT64_C(0x0001000000000000), 0x210000,
                         VMM_PAGE_READ));
    assert(log.fault == VMM_FAULT_NON_CANONICAL_ADDRESS);
    assert(vmm_destroy(&vmm));
}

static void test_destroy_reclaims_all_intermediate_tables(void) {
    uint8_t bitmap[256] = {0};
    struct frame_allocator allocator;
    struct fault_log log;
    struct vmm vmm = {0};
    uint64_t free_after_init;

    init_allocator(&allocator, bitmap, sizeof(bitmap), &log);
    free_after_init = frame_allocator_free_count(&allocator);
    assert(vmm_init(&vmm, &allocator, access_table, record_fault, &log));
    assert(vmm_map_page(&vmm, 0x80000000, 0x220000, VMM_PAGE_READ));
    assert(vmm_map_page(&vmm, 0xffff800000001000,
                        0x221000, VMM_PAGE_USER));
    assert(frame_allocator_free_count(&allocator) < free_after_init - 1);
    assert(vmm_destroy(&vmm));
    assert(vmm_root_physical(&vmm) == 0);
    assert(frame_allocator_free_count(&allocator) == free_after_init);
}

int main(void) {
    test_dynamic_mapping_and_pruning();
    test_permissions_and_canonicality_fail_closed();
    test_destroy_reclaims_all_intermediate_tables();
    puts("vmm tests: OK");
    return 0;
}
