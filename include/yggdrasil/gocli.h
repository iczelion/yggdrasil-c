/* Go flag-package mimic + gologme/log-compatible logger + Go panic
 * emulation, shared by the yggdrasil / yggstack / yggdrasilctl front ends
 * so their CLI surface matches the Go release byte for byte. */
#ifndef YGGDRASIL_GOCLI_H
#define YGGDRASIL_GOCLI_H

#include <stddef.h>
#include <stdio.h>

typedef enum {
    YGG_FLAG_BOOL,
    YGG_FLAG_STRING,
    YGG_FLAG_INT,
    YGG_FLAG_CUSTOM
} ygg_flag_kind;

/* Custom flag setter (Go flag.Value): returns 0 on success, nonzero with
 * err filled with the error text (the part after "invalid value ...: "). */
typedef int (*ygg_flag_set_fn)(void *ctx, const char *value, char *err,
                               size_t errcap);

typedef struct ygg_flag {
    const char *name;
    ygg_flag_kind kind;
    int *bool_ptr;
    const char **str_ptr;
    long long *int_ptr;
    ygg_flag_set_fn set_fn;
    void *set_ctx;
} ygg_flag;

typedef struct ygg_flags ygg_flags;
typedef void (*ygg_usage_fn)(ygg_flags *fs);

struct ygg_flags {
    ygg_flag defs[24];
    int ndefs;
    ygg_usage_fn usage; /* called on error/help unless quiet */
    const char *argv0;
    char errmsg[640]; /* captured error message (quiet mode) */
    const char *const *args; /* leftover positional arguments */
    int nargs;
};

void ygg_flags_init(ygg_flags *fs, const char *argv0);
void ygg_flags_set_usage(ygg_flags *fs, ygg_usage_fn fn);
int ygg_flag_bool(ygg_flags *fs, const char *name, int *ptr);
int ygg_flag_string(ygg_flags *fs, const char *name, const char **ptr);
int ygg_flag_int(ygg_flags *fs, const char *name, long long *ptr);
int ygg_flag_custom(ygg_flags *fs, const char *name, ygg_flag_set_fn fn,
                    void *ctx);

/* Go flag.Parse with ExitOnError. Returns 0 on success, 1 when -h/-help
 * was given (ErrHelp), 2 on a parse error. Unless quiet, errors print
 * "<message>\n" + usage to stderr and help prints usage to stderr --
 * exactly like the Go flag package. Errors are always also stored in
 * fs->errmsg. Leftover arguments land in fs->args/fs->nargs. */
int ygg_flags_parse(ygg_flags *fs, int argc, char **argv, int quiet);

/* strconv.ParseBool / ParseInt(s, 0, 64). ParseInt returns 0 ok,
 * 1 syntax error, 2 range error (value clamped like Go). */
int ygg_go_parse_bool(const char *s, int *out);
int ygg_go_parse_int(const char *s, long long *out);

/* ---- gologme/log-compatible logger ---- */

enum {
    YGG_LOG_PANIC = 0,
    YGG_LOG_FATAL,
    YGG_LOG_ERROR,
    YGG_LOG_WARN,
    YGG_LOG_INFO,
    YGG_LOG_DEBUG,
    YGG_LOG_TRACE,
    YGG_LOG_COUNT
};

typedef struct ygg_logger {
    FILE *out;      /* log destination (stdout when NULL) */
    FILE *owned;    /* file opened by ygg_logger_open, to close later */
    int syslog_fd;  /* connected /dev/log datagram socket, -1 when unused */
    int enabled[YGG_LOG_COUNT];
    char ident[32]; /* syslog ident (BuildName) */
} ygg_logger;

void ygg_logger_init(ygg_logger *lg); /* stdout sink, gologme New() levels */
void ygg_logger_open(ygg_logger *lg, const char *logto, const char *ident);
void ygg_logger_close(ygg_logger *lg);
void ygg_logger_set_level(ygg_logger *lg, const char *level);
int ygg_logger_is_enabled(const ygg_logger *lg, int level);
/* level -1 = Printf (always printed), otherwise YGG_LOG_* */
void ygg_logger_write(ygg_logger *lg, int level, const char *message);
void ygg_logger_printf(ygg_logger *lg, const char *fmt, ...);
void ygg_logger_infof(ygg_logger *lg, const char *fmt, ...);
void ygg_logger_warnf(ygg_logger *lg, const char *fmt, ...);
void ygg_logger_errorf(ygg_logger *lg, const char *fmt, ...);
void ygg_logger_debugf(ygg_logger *lg, const char *fmt, ...);

/* Go regexp/syntax validator (RE2): returns 1 when pattern compiles,
 * 0 with err holding the full MustCompile panic message
 * ("regexp: Compile(`...`): error parsing regexp: ..."). */
int ygg_go_regexp_validate(const char *pattern, char *err, size_t errcap);

/* ---- Go panic emulation ---- */
/* Prints "panic: <message>\n\n<trace>" to stderr and exits with code 2
 * (the Go runtime's panic exit status). trace is a preformatted
 * goroutine dump, e.g.
 *   "goroutine 1 [running]:\nmain.main()\n\t/path/main.go:230 +0x26fb\n" */
void ygg_go_panic(const char *message, const char *trace);
/* panicOrInterrupt: panic only when the run was not cancelled. */
void ygg_go_panic_or_interrupt(int cancelled, const char *message,
                               const char *trace);

#endif /* YGGDRASIL_GOCLI_H */
