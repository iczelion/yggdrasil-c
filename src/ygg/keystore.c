/* yggdrasil-c: thread-safe exact IPv6 host-address to Ed25519-key table. */
#include "yggdrasil/keystore.h"
#include "yggdrasil/addr.h"
#include "ironwood/iw_platform.h"

#include <stdlib.h>
#include <string.h>

/* Go keyStoreTimeout (ipv6rwc): entries expire after 2 idle minutes. */
#define YGG_KEYSTORE_TIMEOUT_MS 120000u

typedef struct ygg_keystore_entry {
    uint8_t key[32];
    uint8_t address[YGG_ADDR_SIZE];
    uint8_t subnet[YGG_SUBNET_SIZE];
    uint64_t last_used_ms;
} ygg_keystore_entry;

struct ygg_keystore {
    iw_mutex *lock;
    ygg_keystore_entry *entries;
    size_t count;
    size_t capacity;
};

/* Caller holds the lock. */
static void keystore_sweep(ygg_keystore *store, uint64_t now_ms)
{
    size_t i, w = 0;
    for (i = 0; i < store->count; i++) {
        if (now_ms >= store->entries[i].last_used_ms &&
            now_ms - store->entries[i].last_used_ms >=
                YGG_KEYSTORE_TIMEOUT_MS)
            continue;
        if (w != i)
            store->entries[w] = store->entries[i];
        w++;
    }
    store->count = w;
}

void ygg_keystore_expire(ygg_keystore *store, uint64_t now_ms)
{
    if (store == NULL)
        return;
    iw_mutex_lock(store->lock);
    keystore_sweep(store, now_ms);
    iw_mutex_unlock(store->lock);
}

ygg_keystore *ygg_keystore_create(void)
{
    ygg_keystore *store = (ygg_keystore *)calloc(1, sizeof *store);
    if (store == NULL)
        return NULL;
    store->lock = iw_mutex_create();
    if (store->lock == NULL) {
        free(store);
        return NULL;
    }
    return store;
}

void ygg_keystore_destroy(ygg_keystore *store)
{
    if (store == NULL)
        return;
    if (store->lock != NULL)
        iw_mutex_destroy(store->lock);
    free(store->entries);
    free(store);
}

ygg_keystore_result ygg_keystore_add(ygg_keystore *store,
                                     const uint8_t key[32])
{
    uint8_t address[YGG_ADDR_SIZE];
    uint8_t subnet[YGG_SUBNET_SIZE];
    size_t i;

    if (store == NULL || key == NULL)
        return YGG_KEYSTORE_ERR_ARGUMENT;
    ygg_addr_for_key(key, address);
    ygg_subnet_for_key(key, subnet);

    iw_mutex_lock(store->lock);
    keystore_sweep(store, iw_now_ms());
    for (i = 0; i < store->count; i++) {
        if (memcmp(store->entries[i].key, key, 32) == 0) {
            /* Go update(): refresh the idle timer on re-notification. */
            store->entries[i].last_used_ms = iw_now_ms();
            iw_mutex_unlock(store->lock);
            return YGG_KEYSTORE_EXISTS;
        }
        /* Address collides with a different key: Go addrToInfo is
         * last-write-wins (update() overwrites the mapping), so append
         * the new entry and let lookups return the most recent match. */
    }
    if (store->count == store->capacity) {
        size_t next = store->capacity == 0 ? 8 : store->capacity * 2;
        ygg_keystore_entry *grown;
        if (next < store->capacity || next > (size_t)-1 / sizeof *grown) {
            iw_mutex_unlock(store->lock);
            return YGG_KEYSTORE_ERR_NOMEM;
        }
        grown = (ygg_keystore_entry *)realloc(store->entries,
                                               next * sizeof *grown);
        if (grown == NULL) {
            iw_mutex_unlock(store->lock);
            return YGG_KEYSTORE_ERR_NOMEM;
        }
        store->entries = grown;
        store->capacity = next;
    }
    memcpy(store->entries[store->count].key, key, 32);
    memcpy(store->entries[store->count].address, address, YGG_ADDR_SIZE);
    memcpy(store->entries[store->count].subnet, subnet, YGG_SUBNET_SIZE);
    store->entries[store->count].last_used_ms = iw_now_ms();
    store->count++;
    iw_mutex_unlock(store->lock);
    return YGG_KEYSTORE_OK;
}

ygg_keystore_result ygg_keystore_remove(ygg_keystore *store,
                                        const uint8_t key[32])
{
    size_t i;
    if (store == NULL || key == NULL)
        return YGG_KEYSTORE_ERR_ARGUMENT;
    iw_mutex_lock(store->lock);
    for (i = 0; i < store->count; i++) {
        if (memcmp(store->entries[i].key, key, 32) == 0) {
            if (i + 1 < store->count)
                memmove(&store->entries[i], &store->entries[i + 1],
                        (store->count - i - 1) * sizeof store->entries[0]);
            store->count--;
            iw_mutex_unlock(store->lock);
            return YGG_KEYSTORE_OK;
        }
    }
    iw_mutex_unlock(store->lock);
    return YGG_KEYSTORE_ERR_NOT_FOUND;
}

ygg_keystore_result ygg_keystore_lookup(ygg_keystore *store,
                                        const uint8_t destination[16],
                                        uint8_t key_out[32])
{
    size_t i;
    int found;

    if (store == NULL || destination == NULL || key_out == NULL)
        return YGG_KEYSTORE_ERR_ARGUMENT;
    if (!ygg_addr_is_valid(destination))
        return YGG_KEYSTORE_ERR_NOT_FOUND;
    iw_mutex_lock(store->lock);
    keystore_sweep(store, iw_now_ms());
    found = 0;
    for (i = 0; i < store->count; i++) {
        ygg_keystore_entry *entry = &store->entries[i];
        if (memcmp(entry->address, destination, YGG_ADDR_SIZE) == 0) {
            memcpy(key_out, entry->key, 32);
            entry->last_used_ms = iw_now_ms();
            found = 1; /* Go addrToInfo: last update wins */
        }
    }
    iw_mutex_unlock(store->lock);
    return found ? YGG_KEYSTORE_OK : YGG_KEYSTORE_ERR_NOT_FOUND;
}

ygg_keystore_result ygg_keystore_lookup_subnet(ygg_keystore *store,
                                               const uint8_t subnet[16],
                                               uint8_t key_out[32])
{
    size_t i;
    int found = 0;

    if (store == NULL || subnet == NULL || key_out == NULL)
        return YGG_KEYSTORE_ERR_ARGUMENT;
    if (!ygg_subnet_is_valid(subnet))
        return YGG_KEYSTORE_ERR_NOT_FOUND;
    iw_mutex_lock(store->lock);
    keystore_sweep(store, iw_now_ms());
    for (i = 0; i < store->count; i++) {
        if (memcmp(store->entries[i].subnet, subnet,
                   YGG_SUBNET_SIZE) == 0) {
            memcpy(key_out, store->entries[i].key, 32);
            store->entries[i].last_used_ms = iw_now_ms();
            found = 1; /* Go subnetToInfo: last update wins */
        }
    }
    iw_mutex_unlock(store->lock);
    return found ? YGG_KEYSTORE_OK : YGG_KEYSTORE_ERR_NOT_FOUND;
}

size_t ygg_keystore_count(ygg_keystore *store)
{
    size_t count;
    if (store == NULL)
        return 0;
    iw_mutex_lock(store->lock);
    keystore_sweep(store, iw_now_ms());
    count = store->count;
    iw_mutex_unlock(store->lock);
    return count;
}

int ygg_keystore_route(void *context, const uint8_t destination[16],
                       uint8_t key_out[32])
{
    ygg_keystore_result result;
    if (context == NULL || destination == NULL || key_out == NULL)
        return -2;
    if (ygg_addr_is_valid(destination))
        result = ygg_keystore_lookup((ygg_keystore *)context,
                                       destination, key_out);
    else if (ygg_subnet_is_valid(destination))
        result = ygg_keystore_lookup_subnet((ygg_keystore *)context,
                                              destination, key_out);
    else
        return 0;
    if (result == YGG_KEYSTORE_OK)
        return 1;
    if (result == YGG_KEYSTORE_ERR_NOT_FOUND)
        return 0;
    if (result == YGG_KEYSTORE_ERR_AMBIGUOUS)
        return -1;
    return -2;
}
