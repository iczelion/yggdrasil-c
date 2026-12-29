# yggdrasil-c top-level build.  The routing library retains its own Makefile.
CC      ?= cc
CFLAGS  ?= -std=c23 -O2 -Wall -Wextra
PYTHON  ?= python
GO_WIN7 ?= C:/Users/Admin/tools/go-win7-1.27.5/bin/go.exe
CFLAGS  += -Iinclude -Iironwood/include -Ithird_party/kcp
LDFLAGS ?=
LIBS    :=

ifeq ($(OS),Windows_NT)
ifeq ($(WIN64),1)
  # 64-bit build (DEV-PC, x64 w64devkit): PE32+, Windows 7+ baseline.
  CFLAGS  += -D_WIN32_WINNT=0x0601 -m64
  LDFLAGS += -m64
else
  # 32-bit build: Windows XP baseline (the historical default).
  CFLAGS  += -D_WIN32_WINNT=0x0501 -m32
  LDFLAGS += -m32
endif
  LIBS    += -ladvapi32 -lws2_32 -liphlpapi -lsetupapi
ifeq ($(STATIC_WINPTHREAD),1)
  # POSIX-thread MinGW toolchains: link winpthreads statically
  # so produced exes carry no libwinpthread-1.dll import. The
  # driver flag -static is the mechanism: the specs emit
  # -Bstatic + -lpthread, picking the static libpthread.a.
  # (-Wl,-Bstatic does NOT work: the driver hoists -Wl options
  # before the objects, so the archive is searched too early.)
  # msvcrt.dll stays dynamic (no static msvcrt exists). Set by
  # contrib/msi/build-msi.sh for release/MSI builds only.
  LIBS    += -static
endif
  YGG_ADDR_TEST := test_ygg_addr.exe
  YGG_IP6_TEST  := test_ygg_ip6.exe
  YGG_ICMP6_TEST := test_ygg_icmp6.exe
  YGG_TUNTAP_TEST := test_ygg_tuntap.exe
  YGG_WINTUN_TEST := test_ygg_wintun.exe
  YGG_NET_TEST  := test_ygg_net.exe
  YGG_TCP_TEST  := test_ygg_tcp.exe
  YGG_TCP_STACK_TEST := test_ygg_tcp_stack.exe
  YGG_HJSON_TEST := test_ygg_hjson.exe
  YGG_HJSON_CONF_TEST := test_ygg_hjson_conf.exe
  YGG_KEYSEED_TEST := test_ygg_keyseed.exe
  YGG_CONFIG_TEST := test_ygg_config.exe
  YGG_SOCKS5_TEST := test_ygg_socks5.exe
  YGG_DNS_TEST := test_ygg_dns.exe
  YGG_MAPPING_TEST := test_ygg_mapping.exe
  YGG_PEER_HANDSHAKE_TEST := test_ygg_peer_handshake.exe
  YGG_SESSION_CRYPTO_TEST := test_session_crypto.exe
  YGG_ADMIN_TEST := test_ygg_admin.exe
  YGG_MULTICAST_TEST := test_ygg_multicast.exe
  YGG_TLS_TEST := test_ygg_link_tls.exe
  YGG_TLS12_TEST := test_tls12_crypto.exe
  YGG_PEERING_TEST := test_ygg_link_peering.exe
  YGG_LINKPROTO_TEST := test_ygg_linkproto.exe
  YGG_PEER_URI_TEST := test_ygg_peer_uri.exe
  YGG_QUIC_TEST := test_ygg_quic
  YGG_STUN_TEST := test_ygg_stun
  YGG_KCP_LINK_TEST := test_ygg_kcp_link
  YGG_PUNCH_TEST := test_ygg_punch
  YGG_CTL_TEST := test_ygg_yggdrasilctl.exe
  YGG_CTL_TEST := test_ygg_yggdrasilctl.exe
  YGG_SESSION_PROBE := session_interop_probe.exe
  YGG_HOST_UDP_APP := host_udp_app.exe
  YGG_EVENT_LOOP_TEST := test_ygg_event_loop.exe
  YGG_SOCKS5_SERVER_TEST := test_ygg_socks5_server.exe
  YGG_APP := yggdrasil-c.exe
  YGG_STACK_APP := yggstack-c
  YGG_CTL_APP := yggdrasilctl-c.exe
  YGG_CTL_APP := yggdrasilctl-c.exe
  YGG_GENKEYS_APP := yggdrasil-genkeys-c.exe
else
  CFLAGS  += -D_DEFAULT_SOURCE
  LIBS    += -lpthread
  YGG_ADDR_TEST := test_ygg_addr
  YGG_IP6_TEST  := test_ygg_ip6
  YGG_ICMP6_TEST := test_ygg_icmp6
  YGG_TUNTAP_TEST := test_ygg_tuntap
  YGG_WINTUN_TEST := test_ygg_wintun
  YGG_NET_TEST  := test_ygg_net
  YGG_TCP_TEST  := test_ygg_tcp
  YGG_TCP_STACK_TEST := test_ygg_tcp_stack
  YGG_HJSON_TEST := test_ygg_hjson
  YGG_HJSON_CONF_TEST := test_ygg_hjson_conf
  YGG_KEYSEED_TEST := test_ygg_keyseed
  YGG_CONFIG_TEST := test_ygg_config
  YGG_SOCKS5_TEST := test_ygg_socks5
  YGG_DNS_TEST := test_ygg_dns
  YGG_MAPPING_TEST := test_ygg_mapping
  YGG_PEER_HANDSHAKE_TEST := test_ygg_peer_handshake
  YGG_SESSION_CRYPTO_TEST := test_session_crypto
  YGG_ADMIN_TEST := test_ygg_admin
  YGG_MULTICAST_TEST := test_ygg_multicast
  YGG_TLS_TEST := test_ygg_link_tls
  YGG_TLS12_TEST := test_tls12_crypto
  YGG_PEERING_TEST := test_ygg_link_peering
  YGG_LINKPROTO_TEST := test_ygg_linkproto
  YGG_PEER_URI_TEST := test_ygg_peer_uri
  YGG_QUIC_TEST := test_ygg_quic
  YGG_STUN_TEST := test_ygg_stun
  YGG_KCP_LINK_TEST := test_ygg_kcp_link
  YGG_PUNCH_TEST := test_ygg_punch
  YGG_SESSION_PROBE := session_interop_probe
  YGG_HOST_UDP_APP := host_udp_app
  YGG_EVENT_LOOP_TEST := test_ygg_event_loop
  YGG_SOCKS5_SERVER_TEST := test_ygg_socks5_server
  YGG_APP := yggdrasil-c
  YGG_STACK_APP := yggstack-c
  YGG_CTL_APP := yggdrasilctl-c
  YGG_GENKEYS_APP := yggdrasil-genkeys-c
endif

# release: size-optimized stripped binaries in dist/ (the dev ironwood
# build is restored afterwards). Usage: mingw32-make release
RELEASE_CFLAGS  = -std=c23 -Os -Wall -Wextra -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables -fno-unwind-tables -DNDEBUG
RELEASE_LDFLAGS = -Wl,--gc-sections -s

release:
	CFLAGS='$(RELEASE_CFLAGS)' LDFLAGS='$(RELEASE_LDFLAGS)' $(MAKE) -C ironwood clean libironwood.a
	mkdir -p dist
	CFLAGS='$(RELEASE_CFLAGS)' LDFLAGS='$(RELEASE_LDFLAGS)' $(MAKE) YGG_APP=dist/$(YGG_APP) YGG_STACK_APP=dist/$(YGG_STACK_APP) dist/$(YGG_APP) dist/$(YGG_STACK_APP)
	$(MAKE) -C ironwood clean all
	@echo "release binaries in dist/: $(YGG_APP) $(YGG_STACK_APP) - dev ironwood restored"

all: ironwood-build ygg-test-bin $(YGG_APP) $(YGG_STACK_APP) $(YGG_CTL_APP) $(YGG_GENKEYS_APP)

ironwood-build:
	$(MAKE) -C ironwood all

ironwood/libironwood.a:
	$(MAKE) -C ironwood libironwood.a

ygg-test-bin: $(YGG_ADDR_TEST) $(YGG_IP6_TEST) $(YGG_ICMP6_TEST) $(YGG_TUNTAP_TEST) $(YGG_WINTUN_TEST) $(YGG_NET_TEST) \
              $(YGG_TCP_TEST) $(YGG_TCP_STACK_TEST) $(YGG_HJSON_TEST) $(YGG_HJSON_CONF_TEST) \
              $(YGG_KEYSEED_TEST) $(YGG_CONFIG_TEST) $(YGG_SOCKS5_TEST) \
              $(YGG_EVENT_LOOP_TEST) $(YGG_SOCKS5_SERVER_TEST) $(YGG_DNS_TEST) $(YGG_MAPPING_TEST) \
              $(YGG_PEER_HANDSHAKE_TEST) $(YGG_SESSION_CRYPTO_TEST) \
              $(YGG_ADMIN_TEST) $(YGG_MULTICAST_TEST) $(YGG_TLS_TEST) $(YGG_TLS12_TEST) \
              $(YGG_PEERING_TEST) $(YGG_LINKPROTO_TEST) $(YGG_PEER_URI_TEST) \
              $(YGG_QUIC_TEST) $(YGG_STUN_TEST) $(YGG_KCP_LINK_TEST) \
              $(YGG_PUNCH_TEST) $(YGG_CTL_TEST)

$(YGG_APP): src/main.c src/ygg/node.c src/ygg/config.c src/ygg/hjson.c src/ygg/gocli.c \
            src/ygg/pprof.c \
            src/ygg/json.c src/ygg/admin.c \
            src/ygg/addr.c src/ygg/ip6.c src/ygg/icmp6.c src/ygg/keystore.c \
            src/ygg/netif.c \
            src/ygg/hostudp.c src/ygg/blake2b.c src/ygg/peer_handshake.c \
            src/ygg/tuntap.c src/ygg/wintun.c \
            src/ygg/sha256.c src/ygg/session_crypto.c \
            src/ygg/tls13.c src/ygg/tls13_crypto.c src/ygg/linkproto.c \
    src/ygg/quic.c src/ygg/quic_tls.c \
            src/ygg/stun_client.c src/ygg/udp_link.c \
            third_party/kcp/ikcp.c include/yggdrasil/stun_client.h \
            include/yggdrasil/udp_link.h third_party/kcp/ikcp.h \
            include/yggdrasil/node.h include/yggdrasil/config.h \
            include/yggdrasil/hjson.h include/yggdrasil/json.h \
            include/yggdrasil/admin.h include/yggdrasil/addr.h \
            include/yggdrasil/ip6.h include/yggdrasil/keystore.h \
            include/yggdrasil/netif.h include/yggdrasil/hostudp.h \
            include/yggdrasil/multicast.h \
            include/yggdrasil/blake2b.h \
            include/yggdrasil/peer_handshake.h include/yggdrasil/sha256.h \
            include/yggdrasil/wintun.h \
            include/yggdrasil/session_crypto.h \
            ironwood/include/ironwood/iw_packetconn.h \
            ironwood/include/ironwood/iw_config.h \
            ironwood/include/ironwood/iw_session.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ src/main.c src/ygg/node.c \
	    src/ygg/config.c src/ygg/hjson.c src/ygg/gocli.c src/ygg/json.c src/ygg/admin.c \
	    src/ygg/pprof.c \
	    src/ygg/addr.c src/ygg/ip6.c src/ygg/icmp6.c \
	    src/ygg/keystore.c src/ygg/netif.c src/ygg/hostudp.c \
	    src/ygg/multicast.c src/ygg/blake2b.c src/ygg/tuntap.c \
	    src/ygg/wintun.c \
	    src/ygg/peer_handshake.c src/ygg/sha256.c src/ygg/session_crypto.c \
	    src/ygg/tls13.c src/ygg/tls13_crypto.c src/ygg/linkproto.c \
	    src/ygg/quic.c src/ygg/quic_tls.c \
	    src/ygg/stun_client.c src/ygg/udp_link.c third_party/kcp/ikcp.c \
	    ironwood/libironwood.a $(LIBS)

YGG_CORE_SRC = src/ygg/node.c src/ygg/config.c src/ygg/hjson.c src/ygg/gocli.c \
               src/ygg/pprof.c \
               src/ygg/json.c src/ygg/admin.c \
               src/ygg/addr.c src/ygg/ip6.c src/ygg/icmp6.c \
               src/ygg/keystore.c \
               src/ygg/netif.c src/ygg/multicast.c src/ygg/blake2b.c \
               src/ygg/peer_handshake.c src/ygg/tuntap.c \
               src/ygg/wintun.c \
               src/ygg/sha256.c src/ygg/session_crypto.c \
               src/ygg/tls13.c src/ygg/tls13_crypto.c src/ygg/linkproto.c \
               src/ygg/quic.c src/ygg/quic_tls.c \
               src/ygg/stun_client.c src/ygg/udp_link.c \
               third_party/kcp/ikcp.c
YGG_STACK_SRC = src/yggstack/yggstack.c src/yggstack/tcp_forward.c \
                src/yggstack/udp_forward.c \
                src/yggstack/tcp_wire.c \
                src/yggstack/tcp_stack.c src/yggstack/event_loop.c \
                src/yggstack/socks5.c src/yggstack/socks5_server.c \
                src/yggstack/dns.c src/yggstack/mapping.c

$(YGG_STACK_APP): src/yggstack/main.c $(YGG_STACK_SRC) $(YGG_CORE_SRC) \
                  include/yggstack/yggstack.h include/yggstack/tcp_forward.h \
                  include/yggstack/udp_forward.h \
                  include/yggstack/tcp_stack.h \
                  include/yggstack/tcp_wire.h include/yggstack/event_loop.h \
                  include/yggstack/socks5.h include/yggstack/socks5_server.h \
                  include/yggstack/dns.h include/yggstack/mapping.h \
                  include/yggdrasil/node.h \
                  include/yggdrasil/netif.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ src/yggstack/main.c $(YGG_STACK_SRC) \
	    $(YGG_CORE_SRC) ironwood/libironwood.a $(LIBS)

# Admin CLI client (yggdrasilctl port, contract 2.11): links only the JSON
# and HJSON parsers, no node/ironwood code.
YGG_CTL_SRC = src/yggdrasilctl/main.c src/yggdrasilctl/ctlcore.c

$(YGG_CTL_APP): $(YGG_CTL_SRC) src/ygg/json.c src/ygg/hjson.c src/ygg/gocli.c \
                src/ygg/pprof.c \
                include/yggdrasil/json.h include/yggdrasil/hjson.h \
                include/yggdrasil/ctlcore.h include/yggdrasil/pprof.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(YGG_CTL_SRC) src/ygg/json.c \
	    src/ygg/hjson.c src/ygg/gocli.c src/ygg/pprof.c $(LIBS)

# Key grinder (cmd/genkeys port): links addr + ironwood crypto/platform.
$(YGG_GENKEYS_APP): src/genkeys/main.c src/ygg/addr.c \
                     include/yggdrasil/addr.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ src/genkeys/main.c src/ygg/addr.c \
	    ironwood/libironwood.a $(LIBS)

genkeys: $(YGG_GENKEYS_APP)

yggdrasilctl: $(YGG_CTL_APP)

$(YGG_CTL_TEST): tests/test_ygg_yggdrasilctl.c src/yggdrasilctl/ctlcore.c \
                 src/ygg/json.c src/ygg/hjson.c include/yggdrasil/json.h \
                 include/yggdrasil/hjson.h include/yggdrasil/ctlcore.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_ygg_yggdrasilctl.c \
	    src/yggdrasilctl/ctlcore.c src/ygg/json.c src/ygg/hjson.c \
	    src/ygg/gocli.c $(LIBS)


$(YGG_ADDR_TEST): tests/test_addr.c src/ygg/addr.c include/yggdrasil/addr.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_addr.c src/ygg/addr.c $(LIBS)

$(YGG_IP6_TEST): tests/test_ip6.c src/ygg/ip6.c include/yggdrasil/ip6.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_ip6.c src/ygg/ip6.c $(LIBS)

$(YGG_ICMP6_TEST): tests/test_icmp6.c src/ygg/icmp6.c src/ygg/ip6.c \
                    include/yggdrasil/ip6.h include/yggdrasil/icmp6.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_icmp6.c src/ygg/icmp6.c \
	    src/ygg/ip6.c $(LIBS)

$(YGG_TUNTAP_TEST): tests/test_tuntap.c src/ygg/tuntap.c src/ygg/addr.c \
                    include/yggdrasil/tuntap.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_tuntap.c src/ygg/tuntap.c \
	    src/ygg/addr.c $(LIBS)

$(YGG_WINTUN_TEST): tests/test_wintun.c src/ygg/wintun.c src/ygg/addr.c \
                    include/yggdrasil/wintun.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_wintun.c src/ygg/wintun.c \
	    src/ygg/addr.c $(LIBS)

$(YGG_TCP_TEST): tests/test_tcp_wire.c src/yggstack/tcp_wire.c src/ygg/ip6.c \
                 include/yggstack/tcp_wire.h include/yggdrasil/ip6.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_tcp_wire.c \
	    src/yggstack/tcp_wire.c src/ygg/ip6.c $(LIBS)

$(YGG_TCP_STACK_TEST): tests/test_tcp_stack.c src/ygg/addr.c src/ygg/ip6.c \
                        src/yggstack/tcp_wire.c src/yggstack/tcp_stack.c \
                        src/ygg/keystore.c src/ygg/netif.c \
                        include/yggstack/tcp_stack.h include/yggstack/tcp_wire.h \
                        include/yggdrasil/ip6.h include/yggdrasil/addr.h \
                        include/yggdrasil/keystore.h include/yggdrasil/netif.h \
                        ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_tcp_stack.c \
	    src/ygg/addr.c src/ygg/ip6.c src/yggstack/tcp_wire.c src/yggstack/tcp_stack.c \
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
$(YGG_HJSON_CONF_TEST): tests/test_hjson_conformance.c src/ygg/hjson.c src/ygg/json.c \
                    include/yggdrasil/hjson.h include/yggdrasil/json.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_hjson_conformance.c src/ygg/hjson.c src/ygg/json.c $(LIBS) -lm

$(YGG_KEYSEED_TEST): tests/test_keyseed.c ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_keyseed.c ironwood/libironwood.a $(LIBS)

$(YGG_CONFIG_TEST): tests/test_config.c tests/fixtures/genconf-0.5.16.hjson \
                    src/ygg/config.c src/ygg/hjson.c include/yggdrasil/config.h \
                    include/yggdrasil/hjson.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_config.c \
	    src/ygg/config.c src/ygg/hjson.c ironwood/libironwood.a $(LIBS)

$(YGG_SOCKS5_TEST): tests/test_socks5.c src/yggstack/socks5.c include/yggstack/socks5.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_socks5.c src/yggstack/socks5.c $(LIBS)

$(YGG_EVENT_LOOP_TEST): tests/test_event_loop.c src/yggstack/event_loop.c \
                        include/yggstack/event_loop.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_event_loop.c \
	    src/yggstack/event_loop.c ironwood/libironwood.a $(LIBS)

$(YGG_DNS_TEST): tests/test_dns.c src/yggstack/dns.c src/ygg/addr.c include/yggstack/dns.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_dns.c src/yggstack/dns.c src/ygg/addr.c ironwood/libironwood.a $(LIBS)

$(YGG_MAPPING_TEST): tests/test_mapping.c src/yggstack/mapping.c src/ygg/addr.c include/yggstack/mapping.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_mapping.c src/yggstack/mapping.c src/ygg/addr.c ironwood/libironwood.a $(LIBS)

$(YGG_SOCKS5_SERVER_TEST): tests/test_socks5_server.c src/ygg/addr.c src/ygg/ip6.c \
                               src/ygg/keystore.c src/ygg/netif.c \
                               src/yggstack/tcp_wire.c src/yggstack/tcp_stack.c \
                               src/yggstack/socks5.c src/yggstack/event_loop.c \
                               src/yggstack/socks5_server.c src/yggstack/dns.c src/yggstack/mapping.c \
                               include/yggstack/socks5_server.h \
                               include/yggstack/socks5.h \
                               include/yggstack/dns.h \
                               include/yggstack/event_loop.h \
                               include/yggstack/tcp_stack.h \
                               include/yggstack/tcp_wire.h \
                               include/yggdrasil/ip6.h include/yggdrasil/addr.h \
                               include/yggdrasil/keystore.h include/yggdrasil/netif.h \
                               ironwood/include/ironwood/iw_conn.h \
                               ironwood/include/ironwood/iw_platform.h \
                               ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_socks5_server.c \
	    src/ygg/addr.c src/ygg/ip6.c src/ygg/keystore.c src/ygg/netif.c \
	    src/yggstack/tcp_wire.c src/yggstack/tcp_stack.c src/yggstack/socks5.c \
	    src/yggstack/event_loop.c src/yggstack/socks5_server.c src/yggstack/dns.c \
	    src/yggstack/mapping.c \
	    ironwood/libironwood.a $(LIBS)
$(YGG_PEER_HANDSHAKE_TEST): tests/test_peer_handshake.c src/ygg/blake2b.c \
                            src/ygg/peer_handshake.c src/ygg/linkproto.c \
                            src/ygg/tls13.c src/ygg/tls13_crypto.c \
                            src/ygg/addr.c include/yggdrasil/blake2b.h \
                            include/yggdrasil/peer_handshake.h \
                            include/yggdrasil/linkproto.h \
                            include/yggdrasil/tls13.h \
                            include/yggdrasil/tls13_crypto.h \
                            include/yggdrasil/addr.h \
                            ironwood/include/ironwood/iw_crypto.h \
                            ironwood/include/ironwood/iw_conn.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_peer_handshake.c \
	    src/ygg/blake2b.c src/ygg/peer_handshake.c src/ygg/linkproto.c \
	    src/ygg/tls13.c src/ygg/tls13_crypto.c src/ygg/addr.c \
	    ironwood/libironwood.a $(LIBS)

$(YGG_SESSION_CRYPTO_TEST): tests/test_session_crypto.c src/ygg/sha256.c \
                            src/ygg/session_crypto.c include/yggdrasil/sha256.h \
                            include/yggdrasil/session_crypto.h \
                            ironwood/include/ironwood/iw_crypto.h \
                            ironwood/include/ironwood/iw_session.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_session_crypto.c \
	    src/ygg/sha256.c src/ygg/session_crypto.c ironwood/libironwood.a $(LIBS)

$(YGG_SESSION_PROBE): tests/session_interop_probe.c src/ygg/addr.c \
                       src/ygg/ip6.c src/ygg/blake2b.c src/ygg/peer_handshake.c \
                       src/ygg/sha256.c src/ygg/session_crypto.c \
                       include/yggdrasil/addr.h include/yggdrasil/ip6.h \
                       include/yggdrasil/peer_handshake.h \
                       include/yggdrasil/session_crypto.h \
                       ironwood/include/ironwood/iw_config.h \
                       ironwood/include/ironwood/iw_core.h \
                       ironwood/include/ironwood/iw_packetconn.h \
                       ironwood/include/ironwood/iw_session.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/session_interop_probe.c \
	    src/ygg/addr.c src/ygg/ip6.c src/ygg/blake2b.c src/ygg/peer_handshake.c \
	    src/ygg/sha256.c src/ygg/session_crypto.c ironwood/libironwood.a $(LIBS)

# Host application for the host UDP endpoint (tests/host_udp_app.c): binds a
# real OS UDP socket and exchanges raw IPv6 packets through -host-udp.
host-udp-app: $(YGG_HOST_UDP_APP)

$(YGG_HOST_UDP_APP): tests/host_udp_app.c src/ygg/ip6.c src/ygg/addr.c \
                    include/yggdrasil/ip6.h include/yggdrasil/addr.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/host_udp_app.c src/ygg/ip6.c \
	    src/ygg/addr.c $(LIBS)

session-interop-probe: $(YGG_SESSION_PROBE)

# Focused live test: Go Core.ReadFrom validates one C IPv6/UDP packet, then
# Core.WriteTo returns a reply which the C session probe checks.
session-interop-go-core-udp: $(YGG_SESSION_PROBE)
	$(PYTHON) tests/interop_session_udp_yggdrasil_go.py --go "$(GO_WIN7)" --probe "$(YGG_SESSION_PROBE)"

# Optional live C-runtime SOCKS5 TCP echo using a temporary YggStack test peer.
socks5-interop-yggstack-tcp: $(YGG_STACK_APP)
	$(PYTHON) tests/interop_socks5_tcp_yggstack.py

# Three-node C-only live test: yggstack-c -> yggdrasil-c -> yggstack-c with
# local-tcp/remote-tcp forwards and a TCP echo across two hops.
cnode-forward-interop: $(YGG_APP) $(YGG_STACK_APP)
	$(PYTHON) tests/interop_cnode_tcp_forward.py

# UDP forwards, built-in pk.ygg resolution, and -nameserver (DNS over
# Yggdrasil) live test across the same three-node topology.
cnode-udp-forward-interop: $(YGG_APP) $(YGG_STACK_APP)
	$(PYTHON) tests/interop_cnode_udp_forward.py

yggstack-bridge-test:
	$(PYTHON) -m unittest discover -s tests -p test_yggstack_bridge.py -v

ygg-test: ygg-test-bin $(YGG_APP) $(YGG_STACK_APP)
	./$(YGG_ADDR_TEST)
	./$(YGG_IP6_TEST)
	./$(YGG_ICMP6_TEST)
	./$(YGG_TUNTAP_TEST)
	./$(YGG_NET_TEST)
	./$(YGG_TCP_TEST)
	./$(YGG_TCP_STACK_TEST)
	./$(YGG_HJSON_TEST)
	./$(YGG_HJSON_CONF_TEST)
	./$(YGG_KEYSEED_TEST)
	./$(YGG_CONFIG_TEST)
	./$(YGG_SOCKS5_TEST)
	./$(YGG_EVENT_LOOP_TEST)
	./$(YGG_DNS_TEST)
	./$(YGG_MAPPING_TEST)
	./$(YGG_SOCKS5_SERVER_TEST)
	./$(YGG_PEER_HANDSHAKE_TEST)
	./$(YGG_SESSION_CRYPTO_TEST)
	./$(YGG_MULTICAST_TEST)
	./$(YGG_TLS_TEST)
	./$(YGG_TLS12_TEST)
	./$(YGG_PEERING_TEST)
	./$(YGG_LINKPROTO_TEST)
	./$(YGG_PEER_URI_TEST)
	./$(YGG_ADMIN_TEST)
	./$(YGG_STUN_TEST)
	./$(YGG_KCP_LINK_TEST)
	./$(YGG_PUNCH_TEST)
	./$(YGG_APP) --help
	./$(YGG_STACK_APP) --help

$(YGG_ADMIN_TEST): tests/test_admin.c $(YGG_CORE_SRC) \
                    include/yggdrasil/admin.h include/yggdrasil/json.h \
                    ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_admin.c $(YGG_CORE_SRC) \
	    ironwood/libironwood.a $(LIBS)

$(YGG_MULTICAST_TEST): tests/test_multicast.c $(YGG_CORE_SRC) \
                       include/yggdrasil/multicast.h \
                       ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_multicast.c $(YGG_CORE_SRC) \
	    ironwood/libironwood.a $(LIBS)

$(YGG_PEERING_TEST): tests/test_link_peering.c $(YGG_CORE_SRC) \
                     include/yggdrasil/tls13.h \
                     ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_link_peering.c $(YGG_CORE_SRC) \
	    ironwood/libironwood.a $(LIBS)

$(YGG_LINKPROTO_TEST): tests/test_linkproto.c src/ygg/linkproto.c \
                       src/ygg/tls13.c src/ygg/tls13_crypto.c \
                       include/yggdrasil/linkproto.h \
                       include/yggdrasil/tls13.h \
                       include/yggdrasil/tls13_crypto.h \
                       ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_linkproto.c \
	    src/ygg/linkproto.c src/ygg/tls13.c src/ygg/tls13_crypto.c \
	    src/ygg/addr.c ironwood/libironwood.a $(LIBS)

$(YGG_PEER_URI_TEST): tests/test_peer_uri.c $(YGG_CORE_SRC) \
                    include/yggdrasil/admin.h \
                    ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_peer_uri.c $(YGG_CORE_SRC) \
	    ironwood/libironwood.a $(LIBS)

$(YGG_QUIC_TEST): tests/test_quic.c src/ygg/quic.c src/ygg/quic_tls.c \
                 src/ygg/tls13.c src/ygg/tls13_crypto.c \
                 include/yggdrasil/quic.h include/yggdrasil/quic_tls.h \
                 ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_quic.c src/ygg/quic.c \
	    src/ygg/quic_tls.c src/ygg/tls13.c src/ygg/tls13_crypto.c \
	    ironwood/libironwood.a $(LIBS)

$(YGG_TLS_TEST): tests/test_link_tls.c src/ygg/tls13.c src/ygg/tls13_crypto.c \
                 include/yggdrasil/tls13.h include/yggdrasil/tls13_crypto.h \
                 ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_link_tls.c src/ygg/tls13.c \
	    src/ygg/tls13_crypto.c ironwood/libironwood.a $(LIBS)

$(YGG_TLS12_TEST): tests/test_tls12_crypto.c src/ygg/tls13_crypto.c \
                   include/yggdrasil/tls13_crypto.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_tls12_crypto.c \
	    src/ygg/tls13_crypto.c $(LIBS)

$(YGG_STUN_TEST): tests/test_stun.c src/ygg/stun_client.c src/ygg/udp_link.c \
                  third_party/kcp/ikcp.c \
                  include/yggdrasil/stun_client.h include/yggdrasil/udp_link.h \
                  third_party/kcp/ikcp.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_stun.c src/ygg/stun_client.c \
	    src/ygg/udp_link.c third_party/kcp/ikcp.c \
	    ironwood/libironwood.a $(LIBS)

$(YGG_KCP_LINK_TEST): tests/test_kcp_link.c src/ygg/udp_link.c \
                      src/ygg/stun_client.c third_party/kcp/ikcp.c \
                      include/yggdrasil/udp_link.h \
                      include/yggdrasil/stun_client.h \
                      third_party/kcp/ikcp.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_kcp_link.c src/ygg/udp_link.c \
	    src/ygg/stun_client.c third_party/kcp/ikcp.c \
	    ironwood/libironwood.a $(LIBS)

$(YGG_PUNCH_TEST): tests/test_punch.c src/ygg/udp_link.c \
                      src/ygg/stun_client.c third_party/kcp/ikcp.c \
                      include/yggdrasil/udp_link.h \
                      include/yggdrasil/stun_client.h \
                      third_party/kcp/ikcp.h ironwood/libironwood.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_punch.c src/ygg/udp_link.c \
	    src/ygg/stun_client.c third_party/kcp/ikcp.c \
	    ironwood/libironwood.a $(LIBS)

test: ironwood-test ygg-test

ironwood-test:
	$(MAKE) -C ironwood test

clean:
	$(MAKE) -C ironwood clean
	rm -f src/ygg/*.o test_ygg_addr test_ygg_addr.exe test_ygg_ip6 test_ygg_ip6.exe \
	      test_ygg_net test_ygg_net.exe test_ygg_tcp test_ygg_tcp.exe \
	      test_ygg_tcp_stack test_ygg_tcp_stack.exe test_ygg_hjson test_ygg_hjson.exe test_ygg_keyseed test_ygg_keyseed.exe \
	      test_ygg_config test_ygg_config.exe test_ygg_socks5 test_ygg_socks5.exe \
	      yggdrasil-c yggdrasil-c.exe yggstack-c yggstack-c.exe \
      yggdrasilctl-c yggdrasilctl-c.exe $(YGG_CTL_TEST) \
	      test_ygg_event_loop test_ygg_event_loop.exe test_ygg_socks5_server test_ygg_socks5_server.exe test_ygg_dns test_ygg_dns.exe test_ygg_mapping test_ygg_mapping.exe \
	      test_ygg_peer_handshake test_ygg_peer_handshake.exe \
	      test_session_crypto test_session_crypto.exe \
	      test_ygg_admin test_ygg_admin.exe \
      test_ygg_multicast test_ygg_multicast.exe \
      test_ygg_link_tls test_ygg_link_tls.exe \
      test_tls12_crypto test_tls12_crypto.exe \
      test_ygg_link_peering test_ygg_link_peering.exe \
      test_ygg_linkproto test_ygg_linkproto.exe \
      test_ygg_peer_uri test_ygg_peer_uri.exe \
      test_ygg_hjson_conf test_ygg_hjson_conf.exe \
      test_ygg_quic test_ygg_quic.exe \
      test_ygg_stun test_ygg_stun.exe \
      test_ygg_kcp_link test_ygg_kcp_link.exe \
      test_ygg_punch test_ygg_punch.exe \
	      session_interop_probe session_interop_probe.exe \
      host_udp_app host_udp_app.exe

.PHONY: all ironwood-build ygg-test-bin ygg-test ironwood-test test clean yggdrasilctl \
        session-interop-probe session-interop-go-core-udp host-udp-app \
        socks5-interop-yggstack-tcp yggstack-bridge-test \
        cnode-forward-interop cnode-udp-forward-interop
