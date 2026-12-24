# 03. Карта репозитория и Makefile

Обновлено: 2026-12-24. Источники: содержимое /home/user/yggrepo, Makefile.

## Расположение

- `/home/user/yggrepo` — git-зеркало репозитория (Linux-песочница), ветка master.
  Рабочие деревья дублируются на XP: `C:\yggdrasil-c` (свой git,
  `C:\Git\bin\git.exe`). Коммиты делаются В ОБА (см. 04-contracts.md).
- Untracked-мусор НЕ коммитить: `probe_admin_api*.py`, `probe_admin_work/`,
  `src/ygg/yggheapwrap.c` (инструмент диагностики кучи), бинари `test_*`,
  `*.exe`, `ironwood/test_*`.

## Дерево

```
Makefile                  цели сборки (см. ниже)
README.md                 правила проекта (англ.)
src/main.c                CLI демона yggdrasil-c (-genconf/-json/-c/--config/-host-udp)
src/ygg/                  ядро ноды: node.c admin.c config.c hjson.c json.c addr.c
                          netif.c keystore.c ip6.c icmp6.c multicast.c linkproto.c
                          peer_handshake.c session_crypto.c quic.c quic_tls.c
                          tls13*.c tuntap.c wintun.c hostudp.c blake2b.c sha256.c
src/yggdrasilctl/         ctlcore.c (ядро админ-клиента) + main.c (yggdrasilctl-c)
src/yggstack/             main.c tcp_stack.c tcp_wire.c socks5*.c dns.c
                          tcp_forward.c udp_forward.c event_loop.c
include/yggdrasil/        заголовки ядра (+ ctlcore.h)
include/yggstack/         заголовки гейтвея
ironwood/                 портованная библиотека маршрутизации (iw_*), свои тесты,
                          libironwood.a
third_party/wintun/       вендоринг wintun 0.14.1
tests/                    юнит-тесты test_*.c, интероп-скрипты interop_*.py,
                          XP-батники interop_xp_*.bat, yggdrasilctl_live.sh,
                          fixtures/ (hjson-фикстуры, genconf-0.5.15.hjson)
tools/                    yggstack_bridge.py, yggstack-bridge.example.json
docs/                     контракт и совместимость (см. 04-contracts.md), rag/ (эта база)
```

## Цели Makefile (основные)

| Цель | Что делает |
|---|---|
| `all` | ironwood-build + юнит-тесты + `yggdrasil-c` + `yggstack-c` + `yggdrasilctl-c` |
| `yggdrasil-c`, `yggstack-c`, `yggdrasilctl-c` | соответствующие бинари (линк: только json.c/hjson.c для ctl; node/ironwood — для демона/гейтвея) |
| `yggdrasilctl` | алиас сборки yggdrasilctl-c |
| `ygg-test-bin`, `ironwood-test`, `ygg-test`, `test` | юнит-тесты |
| `release` | stripped `-Os` в `dist/` |
| `host-udp-app`, `session-interop-probe` | вспомогательные бинари интеропа |
| `cnode-forward-interop`, `cnode-udp-forward-interop`, `yggstack-bridge-test` | live-интероп-прогоны |

Флаги: Linux `-std=c23 -O2 -Wall -Wextra`; WinXP-сборка на самом XP:
`cc -std=c23 -O2 -Wall -Wextra -Iinclude -Iironwood/include
-D_WIN32_WINNT=0x0501 -m32 … -ladvapi32 -lws2_32 -liphlpapi`
(TEMP=`C:\yggtemp` обязателен — иначе cc1 падает «Cannot create temporary file»).

## Юнит-тесты (tests/*.c)

test_addr, test_admin, test_config, test_dns, test_event_loop, test_hjson,
test_hjson_conformance, test_icmp6, test_ip6, test_keyseed, test_link_peering,
test_link_tls, test_linkproto, test_multicast, test_netif, test_peer_handshake,
test_peer_uri, test_quic, test_session_crypto, test_socks5, test_socks5_server,
test_tcp_stack, test_tcp_wire, test_tuntap, test_wintun, test_ygg_yggdrasilctl.
Плюс ironwood/tests: test_core, test_iw, test_net, test_plat, test_pmon,
test_router, test_wire. Вспомогательные: host_udp_app.c, session_interop_probe.c,
socks5get.c.
