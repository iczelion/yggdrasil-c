/* yggdrasil-c: PPROFLISTEN debug HTTP server (Go core/debug.go parity).
 *
 * If the PPROFLISTEN environment variable is set (non-empty), the Go
 * daemon starts a net/http/pprof server in an init() function. This
 * mirrors the observable surface: startup log lines, listen/address
 * error texts, index/cmdline/symbol endpoints and Go's 404 shapes.
 * Profile payloads are stubs (the Go runtime profiles cannot be
 * reproduced by a C binary).
 */
#ifndef YGGDRASIL_PPROF_H
#define YGGDRASIL_PPROF_H

/* Call once at process start (daemon and ctl mains). No-op when
 * PPROFLISTEN is unset or empty. */
void ygg_pprof_maybe_start(int argc, char **argv);

#endif /* YGGDRASIL_PPROF_H */
