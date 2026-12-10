#ifndef NORTHSTAR_MEMORY_MAP_H
#define NORTHSTAR_MEMORY_MAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NORTHSTAR_PAGE_SIZE UINT64_C(4096)

/* The first implementation accepts the normalized Multiboot memory map. */
enum memory_range_type {
    MEMORY_RANGE_AVAILABLE = 1,
    MEMORY_RANGE_RESERVED = 2,
};

struct memory_range {
    uint64_t base;
    uint64_t length;
    enum memory_range_type type;
    uint32_t source_tag;
};

struct memory_map {
    const struct memory_range *ranges;
    size_t count;
};

static inline bool memory_range_end(const struct memory_range *range,
                                    uint64_t *end) {
    if (range == NULL || end == NULL || range->length > UINT64_MAX - range->base) {
        return false;
    }
    *end = range->base + range->length;
    return true;
}

#endif
