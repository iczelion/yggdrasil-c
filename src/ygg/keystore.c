/* yggdrasil-c: thread-safe exact IPv6 host-address to Ed25519-key table. */
#include "yggdrasil/keystore.h"
#include "yggdrasil/addr.h"
#include "ironwood/iw_platform.h"

#include <stdlib.h>
#include <string.h>

typedef struct ygg_keystore_entry {
    uint8_t key[32];
    uint8_t address[YGG_ADDR_SIZE];
    uint8_t subnet[YGG_SUBNET_SIZE];
} ygg_keystore_entry;

struct ygg_keystore {
    iw_mutex *lock;
    ygg_keystore_entry *entries;
    size_t count;
    size_t capacity;
};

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
    for (i = 0; i < store->count; i++) {
        if (memcmp(store->entries[i].key, key, 32) == 0) {
            iw_mutex_unlock(store->lock);
            return YGG_KEYSTORE_EXISTS;
        }
        if (memcmp(store->entries[i].address, address, YGG_ADDR_SIZE) == 0) {
            iw_mutex_unlock(store->lock);
            return YGG_KEYSTORE_ERR_ADDR_COLLISION;
        }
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

    if (store == NULL || destination == NULL || key_out == NULL)
        return YGG_KEYSTORE_ERR_ARGUMENT;
    if (!ygg_addr_is_valid(destination))
        return YGG_KEYSTORE_ERR_NOT_FOUND;
    iw_mutex_lock(store->lock);
    for (i = 0; i < store->count; i++) {
        const ygg_keystore_entry *entry = &store->entries[i];
        if (memcmp(entry->address, destination, YGG_ADDR_SIZE) == 0) {
            memcpy(key_out, entry->key, 32);
            iw_mutex_unlock(store->lock);
            return YGG_KEYSTORE_OK;
        }
    }
    iw_mutex_unlock(store->lock);
    return YGG_KEYSTORE_ERR_NOT_FOUND;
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
    for (i = 0; i < store->count; i++) {
        if (memcmp(store->entries[i].subnet, subnet,
                   YGG_SUBNET_SIZE) == 0) {
            memcpy(key_out, store->entries[i].key, 32);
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
