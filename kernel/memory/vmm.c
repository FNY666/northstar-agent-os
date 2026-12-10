#include "vmm.h"

static const unsigned LEVEL_SHIFT[] = {12u, 21u, 30u, 39u};
static const uint64_t INDEX_MASK = UINT64_C(0x1ff);

static bool report_fault(struct vmm *vmm, enum vmm_fault fault,
                         uint64_t virtual_address) {
    if (vmm != NULL && vmm->fault != NULL) {
        vmm->fault(fault, virtual_address, vmm->context);
    }
    return false;
}

static bool is_canonical(uint64_t address) {
    return address < VMM_CANONICAL_LOW_LIMIT ||
           address >= VMM_CANONICAL_HIGH_BASE;
}

static bool valid_page_address(uint64_t address) {
    return (address & (NORTHSTAR_PAGE_SIZE - 1u)) == 0;
}

static uint16_t page_index(uint64_t virtual_address, unsigned level) {
    return (uint16_t)((virtual_address >> LEVEL_SHIFT[level]) & INDEX_MASK);
}

static uint64_t *access_table(struct vmm *vmm, uint64_t physical_address,
                              uint64_t virtual_address) {
    uint64_t *table;

    if (vmm == NULL || vmm->access_table == NULL ||
        (physical_address & (NORTHSTAR_PAGE_SIZE - 1u)) != 0 ||
        (physical_address & ~VMM_PHYSICAL_ADDRESS_MASK) != 0) {
        report_fault(vmm, VMM_FAULT_TABLE_ACCESS, virtual_address);
        return NULL;
    }
    table = vmm->access_table(physical_address, vmm->context);
    if (table == NULL) {
        report_fault(vmm, VMM_FAULT_TABLE_ACCESS, virtual_address);
    }
    return table;
}

static void zero_table(uint64_t *table) {
    for (unsigned i = 0; i < VMM_PAGE_TABLE_ENTRIES; ++i) {
        table[i] = 0;
    }
}

static uint64_t permissions_to_flags(enum vmm_page_permissions permissions) {
    uint64_t flags = VMM_ENTRY_PRESENT;
    if ((permissions & VMM_PAGE_WRITE) != 0) {
        flags |= VMM_ENTRY_WRITABLE;
    }
    if ((permissions & VMM_PAGE_USER) != 0) {
        flags |= VMM_ENTRY_USER;
    }
    if ((permissions & VMM_PAGE_EXECUTE) == 0) {
        flags |= VMM_ENTRY_NX;
    }
    return flags;
}

static bool validate_permissions(struct vmm *vmm,
                                 enum vmm_page_permissions permissions,
                                 uint64_t virtual_address) {
    if ((permissions & ~(VMM_PAGE_WRITE | VMM_PAGE_EXECUTE | VMM_PAGE_USER)) !=
        0) {
        return report_fault(vmm, VMM_FAULT_INVALID_PERMISSIONS,
                            virtual_address);
    }
    if ((permissions & (VMM_PAGE_WRITE | VMM_PAGE_EXECUTE)) ==
        (VMM_PAGE_WRITE | VMM_PAGE_EXECUTE)) {
        return report_fault(vmm, VMM_FAULT_WRITE_EXECUTE, virtual_address);
    }
    return true;
}

static bool entry_is_present(uint64_t entry) {
    return (entry & VMM_ENTRY_PRESENT) != 0;
}

static bool entry_is_child(uint64_t entry) {
    return entry_is_present(entry) && (entry & VMM_ENTRY_HUGE) == 0;
}

static uint64_t entry_physical(uint64_t entry) {
    return entry & VMM_PHYSICAL_ADDRESS_MASK;
}

static bool table_is_empty(const uint64_t *table) {
    for (unsigned i = 0; i < VMM_PAGE_TABLE_ENTRIES; ++i) {
        if (entry_is_present(table[i])) {
            return false;
        }
    }
    return true;
}

static void rollback_tables(struct vmm *vmm, uint64_t **parents,
                            const uint16_t *indices, const uint64_t *frames,
                            unsigned count, uint64_t virtual_address) {
    for (unsigned i = count; i > 0; --i) {
        unsigned position = i - 1;
        parents[position][indices[position]] = 0;
        if (!frame_free(vmm->frames, frames[position])) {
            report_fault(vmm, VMM_FAULT_FRAME_LIFECYCLE, virtual_address);
        }
    }
}

bool vmm_init(struct vmm *vmm, struct frame_allocator *frames,
              vmm_table_access_fn access, vmm_fault_fn fault, void *context) {
    uint64_t root;
    uint64_t *root_table;

    if (vmm == NULL || frames == NULL || access == NULL) {
        return report_fault(vmm, VMM_FAULT_BAD_ARGUMENT, 0);
    }
    if (vmm->initialized) {
        return report_fault(vmm, VMM_FAULT_BAD_ARGUMENT, 0);
    }
    vmm->frames = frames;
    vmm->access_table = access;
    vmm->fault = fault;
    vmm->context = context;
    vmm->root_physical = 0;
    vmm->initialized = false;
    if (!frame_alloc(frames, &root)) {
        return report_fault(vmm, VMM_FAULT_OUT_OF_TABLE_PAGES, 0);
    }
    root_table = access_table(vmm, root, 0);
    if (root_table == NULL) {
        (void)frame_free(frames, root);
        return false;
    }
    zero_table(root_table);
    vmm->root_physical = root;
    vmm->initialized = true;
    return true;
}

bool vmm_map_page(struct vmm *vmm, uint64_t virtual_address,
                 uint64_t physical_address,
                 enum vmm_page_permissions permissions) {
    uint64_t *table;
    uint64_t *parent_tables[3];
    uint16_t parent_indices[3];
    uint64_t created_frames[3];
    unsigned created_count = 0;
    uint64_t required_flags;

    if (vmm == NULL || !vmm->initialized || vmm->frames == NULL) {
        return report_fault(vmm, VMM_FAULT_BAD_ARGUMENT, virtual_address);
    }
    if (!is_canonical(virtual_address)) {
        return report_fault(vmm, VMM_FAULT_NON_CANONICAL_ADDRESS,
                            virtual_address);
    }
    if (!valid_page_address(virtual_address) ||
        !valid_page_address(physical_address)) {
        return report_fault(vmm, VMM_FAULT_UNALIGNED_ADDRESS,
                            virtual_address);
    }
    if ((physical_address & ~VMM_PHYSICAL_ADDRESS_MASK) != 0) {
        return report_fault(vmm, VMM_FAULT_PHYSICAL_ADDRESS_RANGE,
                            virtual_address);
    }
    if (!validate_permissions(vmm, permissions, virtual_address)) {
        return false;
    }

    required_flags = VMM_ENTRY_PRESENT;
    if ((permissions & VMM_PAGE_WRITE) != 0) {
        required_flags |= VMM_ENTRY_WRITABLE;
    }
    if ((permissions & VMM_PAGE_USER) != 0) {
        required_flags |= VMM_ENTRY_USER;
    }
    table = access_table(vmm, vmm->root_physical, virtual_address);
    if (table == NULL) {
        return false;
    }

    for (unsigned level = 3; level > 0; --level) {
        uint16_t index = page_index(virtual_address, level);
        uint64_t entry = table[index];
        if (!entry_is_present(entry)) {
            uint64_t child_frame;
            uint64_t *child_table;
            if (created_count == 3 || !frame_alloc(vmm->frames, &child_frame)) {
                rollback_tables(vmm, parent_tables, parent_indices,
                                created_frames, created_count, virtual_address);
                return report_fault(vmm, VMM_FAULT_OUT_OF_TABLE_PAGES,
                                    virtual_address);
            }
            child_table = access_table(vmm, child_frame, virtual_address);
            if (child_table == NULL) {
                (void)frame_free(vmm->frames, child_frame);
                rollback_tables(vmm, parent_tables, parent_indices,
                                created_frames, created_count, virtual_address);
                return false;
            }
            zero_table(child_table);
            parent_tables[created_count] = table;
            parent_indices[created_count] = index;
            created_frames[created_count] = child_frame;
            table[index] = child_frame | required_flags;
            ++created_count;
            table = child_table;
            continue;
        }
        if (!entry_is_child(entry)) {
            rollback_tables(vmm, parent_tables, parent_indices,
                            created_frames, created_count, virtual_address);
            return report_fault(vmm, VMM_FAULT_TABLE_ENTRY, virtual_address);
        }
        /* Parent W/U bits are gates. The leaf PTE still controls the mapping. */
        if ((entry & required_flags) != required_flags) {
            entry |= required_flags;
            table[index] = entry;
        }
        table = access_table(vmm, entry_physical(entry), virtual_address);
        if (table == NULL) {
            rollback_tables(vmm, parent_tables, parent_indices,
                            created_frames, created_count, virtual_address);
            return false;
        }
    }

    {
        uint16_t index = page_index(virtual_address, 0);
        if (entry_is_present(table[index])) {
            rollback_tables(vmm, parent_tables, parent_indices,
                            created_frames, created_count, virtual_address);
            return report_fault(vmm, VMM_FAULT_MAPPING_EXISTS,
                                virtual_address);
        }
        table[index] = physical_address | permissions_to_flags(permissions);
    }
    return true;
}

bool vmm_translate(const struct vmm *vmm, uint64_t virtual_address,
                  uint64_t *physical_address) {
    uint64_t *table;

    if (vmm == NULL || !vmm->initialized || physical_address == NULL ||
        !is_canonical(virtual_address)) {
        return false;
    }
    table = vmm->access_table(vmm->root_physical, vmm->context);
    if (table == NULL) {
        return false;
    }
    for (unsigned level = 3; level > 0; --level) {
        uint64_t entry = table[page_index(virtual_address, level)];
        if (!entry_is_child(entry)) {
            return false;
        }
        table = vmm->access_table(entry_physical(entry), vmm->context);
        if (table == NULL) {
            return false;
        }
    }
    {
        uint64_t entry = table[page_index(virtual_address, 0)];
        if (!entry_is_present(entry) || (entry & VMM_ENTRY_HUGE) != 0) {
            return false;
        }
        *physical_address = entry_physical(entry) |
                            (virtual_address & (NORTHSTAR_PAGE_SIZE - 1u));
    }
    return true;
}

bool vmm_unmap_page(struct vmm *vmm, uint64_t virtual_address) {
    uint64_t *tables[4];
    uint64_t *parent_tables[3];
    uint16_t parent_indices[3];
    uint64_t child_frames[3];

    if (vmm == NULL || !vmm->initialized || !is_canonical(virtual_address) ||
        !valid_page_address(virtual_address)) {
        return report_fault(vmm, VMM_FAULT_BAD_ARGUMENT, virtual_address);
    }
    tables[3] = access_table(vmm, vmm->root_physical, virtual_address);
    if (tables[3] == NULL) {
        return false;
    }
    for (unsigned level = 3; level > 0; --level) {
        uint16_t index = page_index(virtual_address, level);
        uint64_t entry = tables[level][index];
        if (!entry_is_child(entry)) {
            return false;
        }
        parent_tables[level - 1] = tables[level];
        parent_indices[level - 1] = index;
        child_frames[level - 1] = entry_physical(entry);
        tables[level - 1] = access_table(vmm, entry_physical(entry),
                                         virtual_address);
        if (tables[level - 1] == NULL) {
            return false;
        }
    }
    {
        uint16_t index = page_index(virtual_address, 0);
        if (!entry_is_present(tables[0][index])) {
            return false;
        }
        tables[0][index] = 0;
    }
    for (unsigned child_level = 0; child_level < 3; ++child_level) {
        if (!table_is_empty(tables[child_level])) {
            break;
        }
        parent_tables[child_level][parent_indices[child_level]] = 0;
        if (!frame_free(vmm->frames, child_frames[child_level])) {
            return report_fault(vmm, VMM_FAULT_FRAME_LIFECYCLE,
                                virtual_address);
        }
    }
    return true;
}

static bool destroy_table(struct vmm *vmm, uint64_t physical_address,
                          unsigned level, uint64_t virtual_address) {
    uint64_t *table = access_table(vmm, physical_address, virtual_address);
    if (table == NULL) {
        return false;
    }
    for (unsigned index = 0; index < VMM_PAGE_TABLE_ENTRIES; ++index) {
        uint64_t entry = table[index];
        if (!entry_is_present(entry)) {
            continue;
        }
        if (level == 0) {
            table[index] = 0;
            continue;
        }
        if (!entry_is_child(entry) ||
            !destroy_table(vmm, entry_physical(entry), level - 1,
                           virtual_address)) {
            return report_fault(vmm, VMM_FAULT_TABLE_ENTRY, virtual_address);
        }
        table[index] = 0;
        if (!frame_free(vmm->frames, entry_physical(entry))) {
            return report_fault(vmm, VMM_FAULT_FRAME_LIFECYCLE,
                                virtual_address);
        }
    }
    return true;
}

bool vmm_destroy(struct vmm *vmm) {
    uint64_t root;

    if (vmm == NULL || !vmm->initialized) {
        return false;
    }
    root = vmm->root_physical;
    if (!destroy_table(vmm, root, 3, 0) ||
        !frame_free(vmm->frames, root)) {
        return report_fault(vmm, VMM_FAULT_FRAME_LIFECYCLE, 0);
    }
    vmm->root_physical = 0;
    vmm->initialized = false;
    return true;
}

uint64_t vmm_root_physical(const struct vmm *vmm) {
    return vmm == NULL || !vmm->initialized ? 0 : vmm->root_physical;
}
