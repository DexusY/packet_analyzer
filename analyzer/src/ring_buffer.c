#include "ring_buffer.h"

#include <stdlib.h>
#include <string.h>

int ring_init(ring_buffer_t *rb)
{
    if (!rb) return -1;

    rb->slots = malloc(sizeof(ring_slot_t) * RING_CAPACITY);
    if (!rb->slots) return -1;

    rb->head     = 0;
    rb->tail     = 0;
    rb->count    = 0;
    rb->drops    = 0;
    rb->pushed   = 0;
    rb->shutdown = 0;

    if (pthread_mutex_init(&rb->lock, NULL) != 0) {
        free(rb->slots);
        rb->slots = NULL;
        return -1;
    }

    if (pthread_cond_init(&rb->not_empty, NULL) != 0) {
        pthread_mutex_destroy(&rb->lock);
        free(rb->slots);
        rb->slots = NULL;
        return -1;
    }

    return 0;
}

void ring_destroy(ring_buffer_t *rb)
{
    if (!rb) return;

    pthread_cond_destroy(&rb->not_empty);
    pthread_mutex_destroy(&rb->lock);

    free(rb->slots);
    rb->slots = NULL;
}

int ring_push(ring_buffer_t *rb, const uint8_t *data, size_t len)
{
    if (len > RING_SLOT_SIZE) len = RING_SLOT_SIZE;

    pthread_mutex_lock(&rb->lock);

    rb->pushed++;

    if (rb->count == RING_CAPACITY) {
        /* Ring full — drop the frame so the producer never stalls. */
        rb->drops++;
        pthread_mutex_unlock(&rb->lock);
        return -1;
    }

    ring_slot_t *slot = &rb->slots[rb->head & RING_CAPACITY_MASK];
    memcpy(slot->data, data, len);
    slot->len = len;

    rb->head++;
    rb->count++;

    pthread_cond_signal(&rb->not_empty);
    pthread_mutex_unlock(&rb->lock);

    return 0;
}

size_t ring_pop(ring_buffer_t *rb, uint8_t *out, size_t out_size)
{
    pthread_mutex_lock(&rb->lock);

    while (rb->count == 0 && !rb->shutdown) {
        pthread_cond_wait(&rb->not_empty, &rb->lock);
    }

    if (rb->count == 0 && rb->shutdown) {
        pthread_mutex_unlock(&rb->lock);
        return 0;
    }

    ring_slot_t *slot = &rb->slots[rb->tail & RING_CAPACITY_MASK];
    size_t len = slot->len;
    if (len > out_size) len = out_size;
    memcpy(out, slot->data, len);

    rb->tail++;
    rb->count--;

    pthread_mutex_unlock(&rb->lock);

    return len;
}

void ring_shutdown(ring_buffer_t *rb)
{
    pthread_mutex_lock(&rb->lock);
    rb->shutdown = 1;
    pthread_cond_broadcast(&rb->not_empty);
    pthread_mutex_unlock(&rb->lock);
}
