/* yggdrasilctl-c core: Go cmd/yggdrasilctl v0.5.16 (release behavior) port.
 * Pure logic exposed for unit tests; I/O goes through ctl_run() so tests
 * can capture stdout/stderr byte-for-byte. */
#ifndef YGG_CTLCORE_H
#define YGG_CTLCORE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Default config file / admin endpoint fallbacks.
 * Windows, Darwin, FreeBSD, OpenBSD and other platforms use the
 * Go source GetDefaults() values (src/config/defaults_*.go).
 * Linux keeps the official-packaging ldflags set
 * (contrib/deb/generate.sh: /etc/yggdrasil/yggdrasil.conf,
 * unix:///var/run/yggdrasil/yggdrasil.sock), matching distro
 * yggdrasilctl builds; plain-source Go Linux builds use
 * /etc/yggdrasil.conf and unix:///var/run/yggdrasil.sock. */
#ifdef _WIN32
#define CTL_DEFAULT_CONFIG_FILE "C:\\Program Files\\Yggdrasil\\yggdrasil.conf"
#define CTL_DEFAULT_ADMIN_LISTEN "tcp://localhost:9001"
#elif defined(__APPLE__)
#define CTL_DEFAULT_CONFIG_FILE "/etc/yggdrasil.conf"
#define CTL_DEFAULT_ADMIN_LISTEN "unix:///var/run/yggdrasil.sock"
#elif defined(__FreeBSD__)
#define CTL_DEFAULT_CONFIG_FILE "/usr/local/etc/yggdrasil.conf"
#define CTL_DEFAULT_ADMIN_LISTEN "unix:///var/run/yggdrasil.sock"
#elif defined(__OpenBSD__)
#define CTL_DEFAULT_CONFIG_FILE "/etc/yggdrasil.conf"
#define CTL_DEFAULT_ADMIN_LISTEN "unix:///var/run/yggdrasil.sock"
#elif defined(__linux__)
#define CTL_DEFAULT_CONFIG_FILE "/etc/yggdrasil/yggdrasil.conf"
#define CTL_DEFAULT_ADMIN_LISTEN "unix:///var/run/yggdrasil/yggdrasil.sock"
#else
#define CTL_DEFAULT_CONFIG_FILE "/etc/yggdrasil.conf"
#define CTL_DEFAULT_ADMIN_LISTEN "tcp://localhost:9001"
#endif

#define CTL_BUILD_NAME "yggdrasil"
#define CTL_BUILD_VERSION "0.5.16"

/* ---- log buffer, Go log.New(&buf, "", log.LstdFlags) style ---- */
void ctl_log_reset(void);
void ctl_logf(const char *fmt, ...);
const char *ctl_log_data(void);
size_t ctl_log_size(void);

/* ---- Go-compatible formatters (unit-tested) ---- */
void ctl_duration_string(int64_t ns, char *out, size_t cap);
void ctl_dataunit_string(uint64_t bytes, char *out, size_t cap);
void ctl_duration_round_sec(int64_t ns, int64_t *out_ns);
/* url.Parse(uri); RawQuery=""; String() — strip ?query, keep #fragment */
void ctl_url_strip_query(const char *uri, char *out, size_t cap);
/* Go fmt.Sprintf("%v", []uint64) — "[1 2 3]", "[]" */
void ctl_u64list_string(const uint64_t *v, size_t n, char *out, size_t cap);
/* Display width in UTF-8 code points (all table text is ASCII here). */
size_t ctl_display_width(const char *s);

/* ---- table writer, tablewriter v1.1.5 geometry ---- */
typedef struct ctl_table ctl_table;
ctl_table *ctl_table_new(int ncols, int borders);
void ctl_table_free(ctl_table *t);
int ctl_table_set_header(ctl_table *t, const char *const *cols);
int ctl_table_add_row(ctl_table *t, const char *const *vals);
void ctl_table_render(const ctl_table *t, FILE *out);

/* ---- Go flag parsing (subset used by yggdrasilctl) ---- */
typedef struct ctl_opts {
    const char *endpoint;      /* resolved endpoint string (release default if unset) */
    const char *server;        /* raw -endpoint value or the default */
    int injson;
    int borders;               /* default 1 */
    int ver;
    int help;
    char **args;               /* positional args: command [key=value]... */
    int nargs;
} ctl_opts;

/* Returns 0 on success (usage already handled by caller on return 2),
 * 2 for a Go-style flag error (message written to err text buffer). */
int ctl_parse_flags(int argc, char **argv, ctl_opts *o,
                    char *errmsg, size_t errcap);

/* ---- Go url.Parse subset: 0 ok (scheme lowercased, host filled), 1 parse error ---- */
int ctl_url_parse(const char *s, char *scheme, size_t schemecap,
                  char *host, size_t hostcap);

/* ---- Go json.MarshalIndent(raw, "", "  ") on a scanned value (raw spans kept) ---- */
int ctl_json_indent_value(const char *text, size_t len, char **out);

/* ---- Go-style dial error text ---- */
const char *ctl_go_errno_text(int err);

/* ---- top level ---- */
int ctl_run(int argc, char **argv, FILE *out, FILE *err);

#endif /* YGG_CTLCORE_H */
