#ifndef TCPWATCH_RING_BUFFER_H
#define TCPWATCH_RING_BUFFER_H

#include <stdint.h>
#include <stddef.h>
#include <pthread.h>

/* Power-of-2 capacity for bitmask indexing. */
#define RING_CAPACITY    1024
#define RING_CAPACITY_MASK (RING_CAPACITY - 1)
#define RING_SLOT_SIZE   65536

typedef struct {
    uint8_t data[RING_SLOT_SIZE];
    size_t  len;
} ring_slot_t;

typedef struct {
    ring_slot_t    *slots;       /* heap-allocated array of RING_CAPACITY slots */
    uint32_t        head;        /* next write position (producer) */
    uint32_t        tail;        /* next read position (consumers) */
    uint32_t        count;       /* current number of items */
    uint32_t        drops;       /* frames dropped when buffer was full */
    uint64_t        pushed;      /* total frames offered to the ring (including drops) */
    pthread_mutex_t lock;
    pthread_cond_t  not_empty;
    int             shutdown;    /* set to 1 to wake all consumers for exit */
} ring_buffer_t;

/* Allocate slots and initialise synchronisation primitives.
   Returns 0 on success, -1 on error. */
int  ring_init(ring_buffer_t *rb);

/* Free slots and destroy mutex/condvar. */
void ring_destroy(ring_buffer_t *rb);

/* Producer: copy a frame into the ring.
   Non-blocking — if the ring is full the frame is dropped and drops counter
   is incremented.  Returns 0 on success, -1 on drop. */
int  ring_push(ring_buffer_t *rb, const uint8_t *data, size_t len);

/* Consumer: copy the next frame out of the ring into *out (up to out_size bytes).
   Blocks until a frame is available or shutdown is signalled.
   Returns the frame length on success, 0 on shutdown. */
size_t ring_pop(ring_buffer_t *rb, uint8_t *out, size_t out_size);

/* Signal all blocked consumers to wake up and exit. */
void ring_shutdown(ring_buffer_t *rb);

#endif /* TCPWATCH_RING_BUFFER_H */
