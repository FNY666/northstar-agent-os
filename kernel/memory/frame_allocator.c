#include "frame_allocator.h"

#define FRAME_STATE_BITS 2u
#define FRAME_STATES_PER_BYTE (8u / FRAME_STATE_BITS)
#define FRAME_STATE_MASK UINT8_C(0x3)

static bool allocator_fault(struct frame_allocator *allocator,
                            enum frame_allocator_fault fault,
                            uint64_t address) {
    if (allocator != NULL && allocator->fault != NULL) {
        allocator->fault(fault, address, allocator->fault_context);
    }
    return false;
}

size_t frame_allocator_bitmap_bytes(uint64_t frame_count) {
    uint64_t bits;

    if (frame_count > UINT64_MAX / FRAME_STATE_BITS) {
        return 0;
    }
    bits = frame_count * FRAME_STATE_BITS;
    bits = (bits + 7u) / 8u;
    if (bits > (uint64_t)SIZE_MAX) {
        return 0;
    }
    return (size_t)bits;
}

static enum frame_state bitmap_get(const struct frame_allocator *allocator,
                                   uint64_t frame) {
    uint64_t bit = frame * FRAME_STATE_BITS;
    size_t byte = (size_t)(bit / 8u);
    unsigned shift = (unsigned)(bit % 8u);
    return (enum frame_state)((allocator->state_bitmap[byte] >> shift) &
                              FRAME_STATE_MASK);
}

static void bitmap_set(struct frame_allocator *allocator, uint64_t frame,
                       enum frame_state state) {
    uint64_t bit = frame * FRAME_STATE_BITS;
    size_t byte = (size_t)(bit / 8u);
    unsigned shift = (unsigned)(bit % 8u);
    uint8_t mask = (uint8_t)(FRAME_STATE_MASK << shift);

    allocator->state_bitmap[byte] =
        (uint8_t)((allocator->state_bitmap[byte] & (uint8_t)~mask) |
                  ((uint8_t)state << shift));
}

static bool align_up_page(uint64_t value, uint64_t *aligned) {
    uint64_t remainder = value % NORTHSTAR_PAGE_SIZE;
    uint64_t addition = remainder == 0 ? 0 : NORTHSTAR_PAGE_SIZE - remainder;

    if (value > UINT64_MAX - addition) {
        return false;
    }
    *aligned = value + addition;
    return true;
}

static uint64_t align_down_page(uint64_t value) {
    return value - (value % NORTHSTAR_PAGE_SIZE);
}

static bool frame_for_address(const struct frame_allocator *allocator,
                              uint64_t address, uint64_t *frame) {
    if (allocator == NULL || frame == NULL ||
        address % NORTHSTAR_PAGE_SIZE != 0) {
        return false;
    }
    *frame = address / NORTHSTAR_PAGE_SIZE;
    return *frame < allocator->frame_count;
}

static void set_state(struct frame_allocator *allocator, uint64_t frame,
                      enum frame_state state) {
    enum frame_state old = bitmap_get(allocator, frame);

    if (old == FRAME_FREE && state != FRAME_FREE) {
        --allocator->free_count;
    } else if (old != FRAME_FREE && state == FRAME_FREE) {
        ++allocator->free_count;
    }
    bitmap_set(allocator, frame, state);
}

static bool mark_available(struct frame_allocator *allocator,
                           const struct memory_range *range) {
    uint64_t end;
    uint64_t first;
    uint64_t last;

    if (!memory_range_end(range, &end)) {
        return allocator_fault(allocator, FRAME_FAULT_MEMORY_MAP_OVERFLOW,
                                range == NULL ? 0 : range->base);
    }
    if (!align_up_page(range->base, &first)) {
        return allocator_fault(allocator, FRAME_FAULT_MEMORY_MAP_OVERFLOW,
                                range->base);
    }
    last = end - (end % NORTHSTAR_PAGE_SIZE);
    if (first >= last) {
        return true;
    }
    if (last / NORTHSTAR_PAGE_SIZE > allocator->frame_count) {
        last = allocator->frame_count * NORTHSTAR_PAGE_SIZE;
    }
    for (uint64_t address = first; address < last;
         address += NORTHSTAR_PAGE_SIZE) {
        set_state(allocator, address / NORTHSTAR_PAGE_SIZE, FRAME_FREE);
    }
    return true;
}

bool frame_allocator_init(struct frame_allocator *allocator,
                          const struct memory_map *memory_map,
                          void *bitmap_storage,
                          size_t bitmap_bytes,
                          frame_allocator_fault_fn fault,
                          void *fault_context) {
    uint64_t max_end = 0;
    uint64_t aligned_end;
    size_t required_bytes;

    if (allocator == NULL || memory_map == NULL || bitmap_storage == NULL ||
        memory_map->ranges == NULL || memory_map->count == 0) {
        return allocator_fault(allocator, FRAME_FAULT_BAD_ARGUMENT, 0);
    }
    allocator->state_bitmap = (uint8_t *)bitmap_storage;
    allocator->bitmap_bytes = bitmap_bytes;
    allocator->frame_count = 0;
    allocator->free_count = 0;
    allocator->fault = fault;
    allocator->fault_context = fault_context;

    for (size_t i = 0; i < memory_map->count; ++i) {
        uint64_t end;
        if (!memory_range_end(&memory_map->ranges[i], &end)) {
            return allocator_fault(allocator, FRAME_FAULT_MEMORY_MAP_OVERFLOW,
                                    memory_map->ranges[i].base);
        }
        if (end > max_end) {
            max_end = end;
        }
    }
    if (!align_up_page(max_end, &aligned_end)) {
        return allocator_fault(allocator, FRAME_FAULT_MEMORY_MAP_OVERFLOW,
                                max_end);
    }
    allocator->frame_count = aligned_end / NORTHSTAR_PAGE_SIZE;
    required_bytes = frame_allocator_bitmap_bytes(allocator->frame_count);
    if (required_bytes == 0 || bitmap_bytes < required_bytes) {
        return allocator_fault(allocator, FRAME_FAULT_BITMAP_TOO_SMALL,
                                required_bytes);
    }

    for (size_t i = 0; i < required_bytes; ++i) {
        allocator->state_bitmap[i] = 0;
    }
    for (uint64_t frame = 0; frame < allocator->frame_count; ++frame) {
        bitmap_set(allocator, frame, FRAME_RESERVED);
    }
    for (size_t i = 0; i < memory_map->count; ++i) {
        const struct memory_range *range = &memory_map->ranges[i];
        if (range->type == MEMORY_RANGE_AVAILABLE) {
            if (!mark_available(allocator, range)) {
                return false;
            }
        } else if (range->type != MEMORY_RANGE_RESERVED) {
            return allocator_fault(allocator, FRAME_FAULT_BAD_ARGUMENT,
                                    range->base);
        }
    }
    return true;
}

bool frame_allocator_reserve_range(struct frame_allocator *allocator,
                                   uint64_t base,
                                   uint64_t length) {
    uint64_t end;
    uint64_t first;
    uint64_t last;

    if (allocator == NULL || allocator->state_bitmap == NULL) {
        return allocator_fault(allocator, FRAME_FAULT_BAD_ARGUMENT, base);
    }
    if (length == 0) {
        return true;
    }
    if (length > UINT64_MAX - base) {
        return allocator_fault(allocator, FRAME_FAULT_MEMORY_MAP_OVERFLOW,
                                base);
    }
    first = align_down_page(base);
    end = base + length;
    if (!align_up_page(end, &last)) {
        return allocator_fault(allocator, FRAME_FAULT_MEMORY_MAP_OVERFLOW,
                                end);
    }
    if (first / NORTHSTAR_PAGE_SIZE >= allocator->frame_count ||
        last / NORTHSTAR_PAGE_SIZE > allocator->frame_count) {
        return allocator_fault(allocator, FRAME_FAULT_OUT_OF_RANGE, base);
    }
    for (uint64_t address = first; address < last;
         address += NORTHSTAR_PAGE_SIZE) {
        uint64_t frame = address / NORTHSTAR_PAGE_SIZE;
        enum frame_state state = bitmap_get(allocator, frame);
        if (state == FRAME_ALLOCATED) {
            return allocator_fault(allocator, FRAME_FAULT_RESERVE_ALLOCATED,
                                    address);
        }
        if (state == FRAME_INVALID) {
            return allocator_fault(allocator, FRAME_FAULT_INVALID_STATE,
                                    address);
        }
        set_state(allocator, frame, FRAME_RESERVED);
    }
    return true;
}

bool frame_alloc(struct frame_allocator *allocator, uint64_t *physical_address) {
    if (allocator == NULL || physical_address == NULL ||
        allocator->state_bitmap == NULL) {
        return allocator_fault(allocator, FRAME_FAULT_BAD_ARGUMENT, 0);
    }
    for (uint64_t frame = 0; frame < allocator->frame_count; ++frame) {
        if (bitmap_get(allocator, frame) == FRAME_FREE) {
            set_state(allocator, frame, FRAME_ALLOCATED);
            *physical_address = frame * NORTHSTAR_PAGE_SIZE;
            return true;
        }
    }
    return false;
}

bool frame_free(struct frame_allocator *allocator, uint64_t physical_address) {
    uint64_t frame;

    if (allocator == NULL || allocator->state_bitmap == NULL) {
        return allocator_fault(allocator, FRAME_FAULT_BAD_ARGUMENT,
                                physical_address);
    }
    if (!frame_for_address(allocator, physical_address, &frame)) {
        return allocator_fault(allocator,
                                physical_address % NORTHSTAR_PAGE_SIZE == 0
                                    ? FRAME_FAULT_OUT_OF_RANGE
                                    : FRAME_FAULT_ADDRESS_NOT_PAGE_ALIGNED,
                                physical_address);
    }
    if (bitmap_get(allocator, frame) == FRAME_FREE) {
        return allocator_fault(allocator, FRAME_FAULT_DOUBLE_FREE,
                                physical_address);
    }
    if (bitmap_get(allocator, frame) != FRAME_ALLOCATED) {
        return allocator_fault(allocator, FRAME_FAULT_INVALID_STATE,
                                physical_address);
    }
    set_state(allocator, frame, FRAME_FREE);
    return true;
}

enum frame_state frame_allocator_state(const struct frame_allocator *allocator,
                                       uint64_t physical_address) {
    uint64_t frame;
    if (!frame_for_address(allocator, physical_address, &frame)) {
        return FRAME_INVALID;
    }
    return bitmap_get(allocator, frame);
}

uint64_t frame_allocator_free_count(const struct frame_allocator *allocator) {
    return allocator == NULL ? 0 : allocator->free_count;
}

uint64_t frame_allocator_frame_count(const struct frame_allocator *allocator) {
    return allocator == NULL ? 0 : allocator->frame_count;
}
