#ifndef NORTHSTAR_VMM_H
#define NORTHSTAR_VMM_H

#include <stdbool.h>
#include <stdint.h>

#include "frame_allocator.h"

#define VMM_PAGE_TABLE_ENTRIES 512u
#define VMM_PAGE_TABLE_LEVELS 4u
#define VMM_PHYSICAL_ADDRESS_MASK UINT64_C(0x000FFFFFFFFFF000)
#define VMM_CANONICAL_LOW_LIMIT UINT64_C(0x0000800000000000)
#define VMM_CANONICAL_HIGH_BASE UINT64_C(0xFFFF800000000000)
#define VMM_ENTRY_PRESENT UINT64_C(1)
#define VMM_ENTRY_WRITABLE UINT64_C(1) << 1
#define VMM_ENTRY_USER UINT64_C(1) << 2
#define VMM_ENTRY_ACCESSED UINT64_C(1) << 5
#define VMM_ENTRY_DIRTY UINT64_C(1) << 6
#define VMM_ENTRY_HUGE UINT64_C(1) << 7
#define VMM_ENTRY_NX UINT64_C(1) << 63

enum vmm_page_permissions {
    VMM_PAGE_READ = 0,
    VMM_PAGE_WRITE = 1u << 0,
    VMM_PAGE_EXECUTE = 1u << 1,
    VMM_PAGE_USER = 1u << 2,
};

enum vmm_fault {
    VMM_FAULT_NONE = 0,
    VMM_FAULT_BAD_ARGUMENT,
    VMM_FAULT_NON_CANONICAL_ADDRESS,
    VMM_FAULT_UNALIGNED_ADDRESS,
    VMM_FAULT_PHYSICAL_ADDRESS_RANGE,
    VMM_FAULT_INVALID_PERMISSIONS,
    VMM_FAULT_WRITE_EXECUTE,
    VMM_FAULT_TABLE_ACCESS,
    VMM_FAULT_TABLE_ENTRY,
    VMM_FAULT_PERMISSION_CONFLICT,
    VMM_FAULT_MAPPING_EXISTS,
    VMM_FAULT_OUT_OF_TABLE_PAGES,
    VMM_FAULT_FRAME_LIFECYCLE,
};

typedef uint64_t *(*vmm_table_access_fn)(uint64_t physical_address,
                                          void *context);
typedef void (*vmm_fault_fn)(enum vmm_fault fault, uint64_t virtual_address,
                             void *context);

struct vmm {
    struct frame_allocator *frames;
    uint64_t root_physical;
    bool initialized;
    vmm_table_access_fn access_table;
    vmm_fault_fn fault;
    void *context;
};

bool vmm_init(struct vmm *vmm, struct frame_allocator *frames,
              vmm_table_access_fn access_table, vmm_fault_fn fault,
              void *context);

bool vmm_map_page(struct vmm *vmm, uint64_t virtual_address,
                 uint64_t physical_address,
                 enum vmm_page_permissions permissions);

bool vmm_unmap_page(struct vmm *vmm, uint64_t virtual_address);

bool vmm_translate(const struct vmm *vmm, uint64_t virtual_address,
                  uint64_t *physical_address);

bool vmm_destroy(struct vmm *vmm);
uint64_t vmm_root_physical(const struct vmm *vmm);

#endif
