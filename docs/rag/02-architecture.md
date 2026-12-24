# 02. Архитектура: слои и связи Go↔C

Обновлено: 2026-12-24. Источники: go-porting-contract.md §0, исходники.

## Слои (схема из контракта §0)

```
tun.TunAdapter ─────────────┐
yggstack netstack (gVisor) ─┤
прочие host-apps ────────────┴─► ipv6rwc.ReadWriteCloser ──► core.Core
                                                                    │
                        admin.AdminSocket ◄── SetAdmin(AddHandler) ─┤
                        multicast.Multicast ────────────────────────┤
                                                                    ▼
                                     ironwood/encrypted.PacketConn  (сессии)
                                                    │
                                     ironwood/network.PacketConn   (роутинг)
                                                    │
                              peers (net.Conn от link-транспортов: TCP/TLS/
                                     UNIX/SOCKS/QUIC/WS/WSS)
```

## Правила слоёв (контракт связей, соблюдаются в C)

1. `ironwood/types` не знает о других пакетах; `network`, `encrypted`, `signed`
   реализуют `types.PacketConn`.
2. `encrypted.PacketConn` ДЕКОРИРУЕТ `network.PacketConn` (сессии поверх
   маршрутизации).
3. `core.Core` владеет ОДНИМ `encrypted.PacketConn`; поверх него — протокол узла
   (handshake, proto/nodeinfo) и API ReadFrom/WriteTo с адресацией по ключу.
4. `ipv6rwc` — единственный мост «адрес IPv6 → ключ» (keystore + partial lookup
   + буферизация). ВСЕ host-приложения ходят в сеть только через него.
5. `tun` и `yggstack netstack` — потребители `ipv6rwc.ReadWriteCloser`, между
   собой независимы.

## Соответствие Go-пакетов и C-файлов

| Go | C |
|---|---|
| ironwood/network + encrypted | `ironwood/src/iw_*.c` (+ `ironwood/include/ironwood/iw_*.h`) |
| ironwood/types | `ironwood/include/ironwood/iw_types.h` |
| core.Core | `src/ygg/node.c` + `include/yggdrasil/node.h` (ygg_node_*) |
| admin.AdminSocket | `src/ygg/admin.c` (admin_commands[], wire JSON) |
| config | `src/ygg/config.c` + `src/ygg/hjson.c` (NodeConfig, JSON/HJSON) |
| address + ipv6rwc | `src/ygg/addr.c`, `src/ygg/netif.c`, `src/ygg/keystore.c`, `src/ygg/ip6.c` |
| version/handshake | `src/ygg/peer_handshake.c` (преамбула "meta", TLV, Ed25519/BLAKE2b-512) |
| multicast | `src/ygg/multicast.c` ([ff02::114]:9001 биконы, автодозвон) |
| link-транспорты | `src/ygg/linkproto.c` (tcp/tls/unix/socks/ws/wss listener'ы) + `src/ygg/quic.c`/`quic_tls.c` + `src/ygg/tls13*.c` |
| сессии (NaCl box/ratchet) | `src/ygg/session_crypto.c` |
| tun.TunAdapter | `src/ygg/tuntap.c` (TAP-Windows, NDIS5) + `src/ygg/wintun.c` (wintun.dll, Win7+) + `src/ygg/hostudp.c` (host-UDP endpoint) |
| cmd/yggdrasil | `src/main.c` (CLI демона) |
| cmd/yggdrasilctl | `src/yggdrasilctl/ctlcore.c` + `main.c` + `include/yggdrasil/ctlcore.h` |
| yggstack netstack (gVisor) | `src/yggstack/tcp_stack.c`, `tcp_wire.c` (свой userland TCP) + `src/yggstack/socks5*.c`, `dns.c`, `tcp_forward.c`, `udp_forward.c`, `event_loop.c` |
| yggstack-go CLI/types | `src/yggstack/main.c`, `include/yggstack/*` |

## Транспорты пиринга (URI-схемы)

`tcp://`, `tls://` (с `?sni=`), `unix://`, `socks://`, `sockstls://`, `ws://`,
`wss://` (listener-отказы Go-дословные), `quic://` (реализован 2026-12-24,
совместим с quic-go v0.66.0). Query-параметры: `?key=HEX&priority=N&password=TEXT&
maxbackoff=&sni=&sintf=`; `#<64-hex>` — C-пин ключа.

## Режимы TUN (Windows)

- **TAP-Windows** (OpenVPN NDIS5) — XP; адрес/маршруты через netsh,
  proxy-NDP, честный getTun.
- **wintun.dll 0.14.1** — Win7+ (`YGG_TUN_BACKEND=tap|wintun`); адрес через
  CreateUnicastIpAddressEntry + SetIpInterfaceEntry; доставка на собственный
  адрес в TUN (ygg_node_set_tun_local_delivery, паритет с Go).
- **host-UDP endpoint** — работа без драйвера (`-host-udp HOST:PORT`).
