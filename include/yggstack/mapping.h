/* yggstack-c: -local-tcp/-remote-tcp/-local-udp/-remote-udp mapping
 * spec parsing, ported from yggstack-go src/types/mapping.go
 * (parseMappingString) plus the IP-literal helpers the CLI shares.
 * Limits vs Go's unbounded strings: at most 63 ':'-tokens and
 * 127-char addresses (a spec realistically needs <=10 tokens and
 * <=45-char addresses). */
#ifndef YGGSTACK_MAPPING_H
#define YGGSTACK_MAPPING_H

#include <stddef.h>
#include <stdint.h>

enum addr_kind { ADDR_NONE, ADDR_V4, ADDR_V6 };

typedef struct {
    char first_addr[128];
    long long first_port;
    char second_addr[128];
    long long second_port;
    int first_kind;
    uint32_t first_v4;
    uint8_t first_v6[16];
    int second_kind;
    uint32_t second_v4;
    uint8_t second_v6[16];
} go_mapping;

int go_parse_mapping(const char *value, go_mapping *out, char *err,
                     size_t errcap);
int go_parse_ip(const char *s, int *kind_out, uint32_t *v4_out,
                uint8_t v6_out[16]);
int go_split_hostport(const char *s, char *host, size_t hostcap,
                      char *port, size_t portcap);

#endif /* YGGSTACK_MAPPING_H */
