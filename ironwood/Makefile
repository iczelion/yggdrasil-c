# ironwood-c - portable Makefile, C23.
# Windows: w64devkit (mingw32-make), XP via _WIN32_WINNT.
# POSIX (Linux/macOS/OpenWRT): GNU make + cc.
CC      ?= cc
AR      ?= ar
CFLAGS  ?= -std=c23 -O2 -Wall -Wextra
CFLAGS  += -Iinclude -Ivendor
LDFLAGS ?=
LIBS    :=

ifeq ($(OS),Windows_NT)
ifeq ($(WIN64),1)
  CFLAGS  += -D_WIN32_WINNT=0x0601 -m64
  LDFLAGS += -m64
else
  CFLAGS  += -D_WIN32_WINNT=0x0501 -m32
  LDFLAGS += -m32
endif
  LIBS    += -ladvapi32 -lws2_32
  RANDOM_SRC := src/os/iw_random_win.c
  OS_SRC     := src/os/iw_os_win.c
  SOCKET_SRC := src/os/iw_socket_win.c
else
  CFLAGS    += -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE
  RANDOM_SRC := src/os/iw_random_posix.c
  OS_SRC     := src/os/iw_os_posix.c
  SOCKET_SRC := src/os/iw_socket_posix.c
  LIBS      += -lpthread
endif

# vendor/tweetnacl_ext.c #includes tweetnacl.c (internal access); do NOT
# compile vendor/tweetnacl.c separately.
OBJS = \
	vendor/tweetnacl_ext.o \
	src/iw_types.o \
	src/iw_wire.o \
	src/iw_wiremsg.o \
	src/iw_crypto.o \
	src/iw_bloom.o \
	src/iw_msg.o \
	src/iw_config.o \
	src/iw_map.o \
	src/iw_pq.o \
	src/iw_core.o \
	src/iw_router.o \
	src/iw_pathfinder.o \
	src/iw_blooms.o \
	src/iw_debug.o \
	src/iw_conn.o \
	src/iw_peers.o \
	src/iw_packetconn.o \
	src/iw_signed.o \
	src/iw_session.o \
	$(RANDOM_SRC:.c=.o) \
	$(OS_SRC:.c=.o) \
	$(SOCKET_SRC:.c=.o)

all: libironwood.a test_iw test_plat test_wire test_net test_router test_core test_pmon test_signed

libironwood.a: $(OBJS)
	$(AR) rcs $@ $(OBJS)

test_iw: tests/test_main.c libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_main.c libironwood.a $(LIBS)

test_plat: tests/test_platform.c libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_platform.c libironwood.a $(LIBS)

test_wire: tests/test_wiremsg.c libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_wiremsg.c libironwood.a $(LIBS)

test_net: tests/test_net.c libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_net.c libironwood.a $(LIBS)

test_router: tests/test_router.c libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_router.c libironwood.a $(LIBS)

test_core: tests/test_core.c libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_core.c libironwood.a $(LIBS)

test_pmon: tests/test_peer_monitor.c libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_peer_monitor.c libironwood.a $(LIBS)

test_signed: tests/test_signed.c libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_signed.c libironwood.a $(LIBS)

test_fuzz: tests/test_fuzz.c libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_fuzz.c libironwood.a $(LIBS)

fuzz: test_fuzz
	./test_fuzz

test: test_iw test_plat test_wire test_net test_router test_core test_pmon test_signed
	./test_iw
	./test_plat
	./test_wire
	./test_net
	./test_router
	./test_core
	./test_pmon
	./test_signed

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

$(OBJS): include/ironwood/iw_types.h include/ironwood/iw_wire.h \
         include/ironwood/iw_crypto.h include/ironwood/iw_bloom.h \
         include/ironwood/iw_platform.h include/ironwood/iw_wiremsg.h \
         include/ironwood/iw_config.h include/ironwood/iw_map.h \
         include/ironwood/iw_pq.h include/ironwood/iw_core.h \
         include/ironwood/iw_router.h include/ironwood/iw_conn.h \
         include/ironwood/iw_peers.h include/ironwood/iw_packetconn.h \
         include/ironwood/iw_signed.h \
         include/ironwood/iw_session.h

clean:
	rm -f $(OBJS) libironwood.a \
	      test_iw test_iw.exe test_plat test_plat.exe \
	      test_wire test_wire.exe test_net test_net.exe \
	      test_router test_router.exe test_core test_core.exe \
      test_pmon test_pmon.exe test_signed test_signed.exe \
      test_fuzz test_fuzz.exe

.PHONY: all test fuzz clean
