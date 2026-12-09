/* ironwood-c: message nodes (OS-independent, part of every build). */
#include "ironwood/iw_platform.h"

#include <stdlib.h>

iw_msg *iw_msg_new(uint32_t type, void *data, size_t len,
                   void (*free_fn)(void *data))
{
    iw_msg *m = (iw_msg *)malloc(sizeof *m);
    if (!m)
        return NULL;
    m->type = type;
    m->data = data;
    m->len = len;
    m->free_fn = free_fn;
    m->next = NULL;
    return m;
}

void iw_msg_free(iw_msg *m)
{
    if (!m)
        return;
    if (m->free_fn && m->data)
        m->free_fn(m->data);
    free(m);
}
