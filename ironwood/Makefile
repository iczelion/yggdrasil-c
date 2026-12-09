# ironwood-c — Makefile for w64devkit (MinGW-w64 gcc) on Windows.
# The x86 kit targets Windows XP by default; _WIN32_WINNT pins the API level.
#
# Usage (on the Windows host):
#   mingw32-make            # builds library + tests
#   mingw32-make test       # runs the test binary
#   mingw32-make clean

CC      ?= gcc
AR      ?= ar
CFLAGS  ?= -std=c99 -O2 -Wall -Wextra
CFLAGS  += -Iinclude -Ivendor -D_WIN32_WINNT=0x0501 -m32
LDFLAGS ?= -m32
LIBS     = -ladvapi32

# vendor/tweetnacl_ext.c #includes tweetnacl.c (internal access); do NOT
# compile vendor/tweetnacl.c separately.
OBJS = \
	vendor/tweetnacl_ext.o \
	src/iw_types.o \
	src/iw_wire.o \
	src/iw_crypto.o \
	src/iw_bloom.o \
	src/iw_random.o

all: libironwood.a test_iw

libironwood.a: $(OBJS)
	$(AR) rcs $@ $(OBJS)

test_iw: tests/test_main.c libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_main.c libironwood.a $(LIBS)

test: test_iw
	./test_iw

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

# Header deps (coarse but sufficient for this project).
$(OBJS): include/ironwood/iw_types.h include/ironwood/iw_wire.h \
         include/ironwood/iw_crypto.h include/ironwood/iw_bloom.h

clean:
	rm -f $(OBJS) libironwood.a test_iw test_iw.exe

.PHONY: all test clean
