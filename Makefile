# yggdrasil-c top-level build.  The routing library retains its own Makefile.
CC      ?= cc
CFLAGS  ?= -std=c23 -O2 -Wall -Wextra
CFLAGS  += -Iinclude
LDFLAGS ?=
LIBS    :=

ifeq ($(OS),Windows_NT)
  CFLAGS  += -D_WIN32_WINNT=0x0501 -m32
  LDFLAGS += -m32
  YGG_ADDR_TEST := test_ygg_addr.exe
  YGG_IP6_TEST  := test_ygg_ip6.exe
else
  YGG_ADDR_TEST := test_ygg_addr
  YGG_IP6_TEST  := test_ygg_ip6
endif

all: ironwood-build ygg-test-bin

ironwood-build:
	$(MAKE) -C ironwood all

ygg-test-bin: $(YGG_ADDR_TEST) $(YGG_IP6_TEST)

$(YGG_ADDR_TEST): tests/test_addr.c src/ygg/addr.c include/yggdrasil/addr.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_addr.c src/ygg/addr.c $(LIBS)

$(YGG_IP6_TEST): tests/test_ip6.c src/ygg/ip6.c include/yggdrasil/ip6.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_ip6.c src/ygg/ip6.c $(LIBS)

ygg-test: ygg-test-bin
	./$(YGG_ADDR_TEST)
	./$(YGG_IP6_TEST)

test: ironwood-test ygg-test

ironwood-test:
	$(MAKE) -C ironwood test

clean:
	$(MAKE) -C ironwood clean
	rm -f test_ygg_addr test_ygg_addr.exe test_ygg_ip6 test_ygg_ip6.exe

.PHONY: all ironwood-build ygg-test-bin ygg-test ironwood-test test clean
