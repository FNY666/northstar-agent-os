#ifndef NORTHSTAR_FRAME_ALLOCATOR_H
#define NORTHSTAR_FRAME_ALLOCATOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "memory_map.h"

enum frame_state {
    FRAME_FREE = 0,
    FRAME_RESERVED = 1,
    FRAME_ALLOCATED = 2,
    FRAME_INVALID = 3,
};

enum frame_allocator_fault {
    FRAME_FAULT_NONE = 0,
    FRAME_FAULT_BAD_ARGUMENT,
    FRAME_FAULT_MEMORY_MAP_OVERFLOW,
    FRAME_FAULT_BITMAP_TOO_SMALL,
    FRAME_FAULT_ADDRESS_NOT_PAGE_ALIGNED,
    FRAME_FAULT_OUT_OF_RANGE,
    FRAME_FAULT_INVALID_STATE,
    FRAME_FAULT_DOUBLE_FREE,
    FRAME_FAULT_RESERVE_ALLOCATED,
};

typedef void (*frame_allocator_fault_fn)(enum frame_allocator_fault fault,
                                           uint64_t address,
                                           void *context);

struct frame_allocator {
    /* Two bits per physical frame: free, reserved, allocated, or invalid. */
    uint8_t *state_bitmap;
    size_t bitmap_bytes;
    uint64_t frame_count;
    uint64_t free_count;
    frame_allocator_fault_fn fault;
    void *fault_context;
};

size_t frame_allocator_bitmap_bytes(uint64_t frame_count);

bool frame_allocator_init(struct frame_allocator *allocator,
                          const struct memory_map *memory_map,
                          void *bitmap_storage,
                          size_t bitmap_bytes,
                          frame_allocator_fault_fn fault,
                          void *fault_context);

bool frame_allocator_reserve_range(struct frame_allocator *allocator,
                                   uint64_t base,
                                   uint64_t length);

bool frame_alloc(struct frame_allocator *allocator, uint64_t *physical_address);
bool frame_free(struct frame_allocator *allocator, uint64_t physical_address);

enum frame_state frame_allocator_state(const struct frame_allocator *allocator,
                                       uint64_t physical_address);

uint64_t frame_allocator_free_count(const struct frame_allocator *allocator);
uint64_t frame_allocator_frame_count(const struct frame_allocator *allocator);

#endif
