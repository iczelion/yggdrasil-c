# yggdrasil-c top-level build.  The routing library retains its own Makefile.
CC      ?= cc
CFLAGS  ?= -std=c23 -O2 -Wall -Wextra
CFLAGS  += -Iinclude -Iironwood/include
LDFLAGS ?=
LIBS    :=

ifeq ($(OS),Windows_NT)
  CFLAGS  += -D_WIN32_WINNT=0x0501 -m32
  LDFLAGS += -m32
  LIBS    += -ladvapi32 -lws2_32
  YGG_ADDR_TEST := test_ygg_addr.exe
  YGG_IP6_TEST  := test_ygg_ip6.exe
  YGG_NET_TEST  := test_ygg_net.exe
  YGG_TCP_TEST  := test_ygg_tcp.exe
  YGG_TCP_STACK_TEST := test_ygg_tcp_stack.exe
  YGG_HJSON_TEST := test_ygg_hjson.exe
  YGG_KEYSEED_TEST := test_ygg_keyseed.exe
  YGG_CONFIG_TEST := test_ygg_config.exe
  YGG_SOCKS5_TEST := test_ygg_socks5.exe
  YGG_DNS_TEST := test_ygg_dns.exe
  YGG_EVENT_LOOP_TEST := test_ygg_event_loop.exe
  YGG_SOCKS5_SERVER_TEST := test_ygg_socks5_server.exe
  YGG_APP := yggdrasil-c.exe
else
  LIBS    += -lpthread
  YGG_ADDR_TEST := test_ygg_addr
  YGG_IP6_TEST  := test_ygg_ip6
  YGG_NET_TEST  := test_ygg_net
  YGG_TCP_TEST  := test_ygg_tcp
  YGG_TCP_STACK_TEST := test_ygg_tcp_stack
  YGG_HJSON_TEST := test_ygg_hjson
  YGG_KEYSEED_TEST := test_ygg_keyseed
  YGG_CONFIG_TEST := test_ygg_config
  YGG_SOCKS5_TEST := test_ygg_socks5
  YGG_DNS_TEST := test_ygg_dns
  YGG_EVENT_LOOP_TEST := test_ygg_event_loop
  YGG_SOCKS5_SERVER_TEST := test_ygg_socks5_server
  YGG_APP := yggdrasil-c
endif

all: ironwood-build ygg-test-bin $(YGG_APP)

ironwood-build:
	$(MAKE) -C ironwood all

ironwood/libironwood.a:
	$(MAKE) -C ironwood libironwood.a

ygg-test-bin: $(YGG_ADDR_TEST) $(YGG_IP6_TEST) $(YGG_NET_TEST) \
              $(YGG_TCP_TEST) $(YGG_TCP_STACK_TEST) $(YGG_HJSON_TEST) \
              $(YGG_KEYSEED_TEST) $(YGG_CONFIG_TEST) $(YGG_SOCKS5_TEST) \
              $(YGG_EVENT_LOOP_TEST) $(YGG_SOCKS5_SERVER_TEST) $(YGG_DNS_TEST)

$(YGG_APP): src/main.c src/ygg/config.c src/ygg/hjson.c src/ygg/addr.c \
            src/ygg/ip6.c src/ygg/keystore.c src/ygg/netif.c \
            src/ygg/tcp_wire.c src/ygg/tcp_stack.c src/ygg/event_loop.c \
            src/ygg/socks5.c src/ygg/socks5_server.c src/ygg/dns.c \
            include/yggdrasil/config.h include/yggdrasil/hjson.h \
            include/yggdrasil/addr.h include/yggdrasil/ip6.h \
            include/yggdrasil/keystore.h include/yggdrasil/netif.h \
            include/yggdrasil/tcp_stack.h include/yggdrasil/tcp_wire.h \
            include/yggdrasil/event_loop.h include/yggdrasil/socks5.h \
            include/yggdrasil/socks5_server.h include/yggdrasil/dns.h \
            ironwood/include/ironwood/iw_packetconn.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ src/main.c \
	    src/ygg/config.c src/ygg/hjson.c src/ygg/addr.c src/ygg/ip6.c \
	    src/ygg/keystore.c src/ygg/netif.c src/ygg/tcp_wire.c \
	    src/ygg/tcp_stack.c src/ygg/event_loop.c src/ygg/socks5.c \
	    src/ygg/socks5_server.c src/ygg/dns.c ironwood/libironwood.a $(LIBS)

$(YGG_ADDR_TEST): tests/test_addr.c src/ygg/addr.c include/yggdrasil/addr.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_addr.c src/ygg/addr.c $(LIBS)

$(YGG_IP6_TEST): tests/test_ip6.c src/ygg/ip6.c include/yggdrasil/ip6.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_ip6.c src/ygg/ip6.c $(LIBS)

$(YGG_TCP_TEST): tests/test_tcp_wire.c src/ygg/tcp_wire.c src/ygg/ip6.c \
                 include/yggdrasil/tcp_wire.h include/yggdrasil/ip6.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_tcp_wire.c \
	    src/ygg/tcp_wire.c src/ygg/ip6.c $(LIBS)

$(YGG_TCP_STACK_TEST): tests/test_tcp_stack.c src/ygg/addr.c src/ygg/ip6.c \
                        src/ygg/tcp_wire.c src/ygg/tcp_stack.c \
                        src/ygg/keystore.c src/ygg/netif.c \
                        include/yggdrasil/tcp_stack.h include/yggdrasil/tcp_wire.h \
                        include/yggdrasil/ip6.h include/yggdrasil/addr.h \
                        include/yggdrasil/keystore.h include/yggdrasil/netif.h \
                        ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_tcp_stack.c \
	    src/ygg/addr.c src/ygg/ip6.c src/ygg/tcp_wire.c src/ygg/tcp_stack.c \
	    src/ygg/keystore.c src/ygg/netif.c ironwood/libironwood.a $(LIBS)

$(YGG_NET_TEST): tests/test_netif.c src/ygg/addr.c src/ygg/ip6.c \
                 src/ygg/keystore.c src/ygg/netif.c \
                 include/yggdrasil/addr.h include/yggdrasil/ip6.h \
                 include/yggdrasil/keystore.h include/yggdrasil/netif.h \
                 ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_netif.c \
	    src/ygg/addr.c src/ygg/ip6.c src/ygg/keystore.c src/ygg/netif.c \
	    ironwood/libironwood.a $(LIBS)

$(YGG_HJSON_TEST): tests/test_hjson.c src/ygg/hjson.c include/yggdrasil/hjson.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_hjson.c src/ygg/hjson.c $(LIBS)

$(YGG_KEYSEED_TEST): tests/test_keyseed.c ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_keyseed.c ironwood/libironwood.a $(LIBS)

$(YGG_CONFIG_TEST): tests/test_config.c tests/fixtures/genconf-0.5.15.hjson \
                    src/ygg/config.c src/ygg/hjson.c include/yggdrasil/config.h \
                    include/yggdrasil/hjson.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_config.c \
	    src/ygg/config.c src/ygg/hjson.c ironwood/libironwood.a $(LIBS)

$(YGG_SOCKS5_TEST): tests/test_socks5.c src/ygg/socks5.c include/yggdrasil/socks5.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_socks5.c src/ygg/socks5.c $(LIBS)

$(YGG_EVENT_LOOP_TEST): tests/test_event_loop.c src/ygg/event_loop.c \
                        include/yggdrasil/event_loop.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_event_loop.c \
	    src/ygg/event_loop.c ironwood/libironwood.a $(LIBS)

$(YGG_DNS_TEST): tests/test_dns.c src/ygg/dns.c include/yggdrasil/dns.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_dns.c src/ygg/dns.c ironwood/libironwood.a $(LIBS)

$(YGG_SOCKS5_SERVER_TEST): tests/test_socks5_server.c src/ygg/addr.c src/ygg/ip6.c \
                               src/ygg/keystore.c src/ygg/netif.c \
                               src/ygg/tcp_wire.c src/ygg/tcp_stack.c \
                               src/ygg/socks5.c src/ygg/event_loop.c \
                               src/ygg/socks5_server.c src/ygg/dns.c \
                               include/yggdrasil/socks5_server.h \
                               include/yggdrasil/socks5.h \
                               include/yggdrasil/dns.h \
                               include/yggdrasil/event_loop.h \
                               include/yggdrasil/tcp_stack.h \
                               include/yggdrasil/tcp_wire.h \
                               include/yggdrasil/ip6.h include/yggdrasil/addr.h \
                               include/yggdrasil/keystore.h include/yggdrasil/netif.h \
                               ironwood/include/ironwood/iw_conn.h \
                               ironwood/include/ironwood/iw_platform.h \
                               ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_socks5_server.c \
	    src/ygg/addr.c src/ygg/ip6.c src/ygg/keystore.c src/ygg/netif.c \
	    src/ygg/tcp_wire.c src/ygg/tcp_stack.c src/ygg/socks5.c \
	    src/ygg/event_loop.c src/ygg/socks5_server.c src/ygg/dns.c \
	    ironwood/libironwood.a $(LIBS)
ygg-test: ygg-test-bin $(YGG_APP)
	./$(YGG_ADDR_TEST)
	./$(YGG_IP6_TEST)
	./$(YGG_NET_TEST)
	./$(YGG_TCP_TEST)
	./$(YGG_TCP_STACK_TEST)
	./$(YGG_HJSON_TEST)
	./$(YGG_KEYSEED_TEST)
	./$(YGG_CONFIG_TEST)
	./$(YGG_SOCKS5_TEST)
	./$(YGG_EVENT_LOOP_TEST)
	./$(YGG_DNS_TEST)
	./$(YGG_SOCKS5_SERVER_TEST)
	./$(YGG_APP) --help

test: ironwood-test ygg-test

ironwood-test:
	$(MAKE) -C ironwood test

clean:
	$(MAKE) -C ironwood clean
	rm -f src/ygg/*.o test_ygg_addr test_ygg_addr.exe test_ygg_ip6 test_ygg_ip6.exe \
	      test_ygg_net test_ygg_net.exe test_ygg_tcp test_ygg_tcp.exe \
	      test_ygg_tcp_stack test_ygg_tcp_stack.exe test_ygg_hjson test_ygg_hjson.exe test_ygg_keyseed test_ygg_keyseed.exe \
	      test_ygg_config test_ygg_config.exe test_ygg_socks5 test_ygg_socks5.exe \
	      yggdrasil-c yggdrasil-c.exe \
	      test_ygg_event_loop test_ygg_event_loop.exe test_ygg_socks5_server test_ygg_socks5_server.exe test_ygg_dns test_ygg_dns.exe

.PHONY: all ironwood-build ygg-test-bin ygg-test ironwood-test test clean
