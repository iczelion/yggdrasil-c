# TODO портирования: сверка yggdrasil-c с Go-контрактом

Основа: `docs/go-porting-contract.md` (референс yggdrasil-go 0.5.15 /
ironwood / yggstack-go 1.0.7). Сверка выполнена 2026-12-17 по исходникам
`C:\yggdrasil-c` (findstr-пробы маркеров и значений) и Go-исходникам
(локальные клоны). Дополнено 2026-12-23: закрыты B12 (TUN через
TAP-Windows) и эхо-обработчик ICMPv6 из gVisor netstack (часть С-1) —
коммит `60ab024`, живой пинг в обе стороны на XP. Обозначения: **[x]** — портировано и соответствует
контракту; **[~]** — портировано с отклонением (описано); **[ ]** — не
сделано.

## A. ironwood (сетевой слой)

- [x] **A1. types** (И-1.1): `iw_types.h` — Addr=pubkey, ошибка Error-набор,
  контракт PacketConn. Эvidence: `ironwood\include\ironwood\` (16 заголовков).
- [x] **A2. PacketConn API** (И-1.2.1): `iw_packetconn.h/.c` —
  ReadFrom/WriteTo/HandleConn/SendLookup/MTU/дедлайны; «thread (tick +
  keepalives)».
- [x] **A3. Опции и дефолты** (И-1.2.2): `iw_config.c:5-16` —
  router_refresh=4min, router_timeout=5min, peer_keepalive=1s,
  peer_timeout=3s, peer_max_message_size=1048576, path_timeout=60s,
  path_throttle=1s. **Сверено значением** с Go `network/config.go
  configDefaults()` — совпадает 7/7; bloom_transform + path_notify опции
  на месте.
- [x] **A4. wire-формат** (И-1.2.3): `iw_wiremsg.h` — фрейминг
  «uvarint(1+payload_len) || type || payload», `IW_WT_TRAFFIC = 9`
  (таблица 0–9 как в Go), iw_traffic size/encode/decode/free. Косвенно:
  интероп-тесты против Go-узлов.
- [x] **A5. peers + peerMonitor** (И-1.2.4): `iw_peers.h` — keepalive_due_ms,
  response-deadline, закрытие half-open; покрыто
  `ironwood\tests\test_peer_monitor.c` (коммит `3f4a11c`).
- [x] **A6. router** (И-1.2.5): `iw_router.h/.c` — sig_req/sig_res/announce,
  cost/lookup/announce-цепочки; имена обработчиков 1:1 к Go
  (handle_request/response/announce/…). История: двойной free в
  IW_RT_TIMEOUT исправлен (`34b3c2c`).
- [x] **A7. pathfinder** (И-1.2.6): `iw_pathfinder.c` + `iw_router.h`
  handle_lookup/notify/broken, румор-lookup, path_timeout/throttle.
- [x] **A8. bloomfilter** (И-1.2.8): `iw_bloom.h` — layout bits-and-blooms
  v3 (m=8192, k=8, flag-байты), encode/decode «flags0+flags1+8 per mixed
  word» = Go `bloom.size()`; OR-merge, bloom_transform.
- [x] **A9. packetqueue** (И-1.2.9): `iw_pq.c` (+`iw_map.c`).
- [x] **A10. traffic** (И-1.2.7): `iw_wiremsg.h` iw_traffic{src,dst,…}.
- [x] **A11. encrypted-сессии** (И-1.3): `iw_session.c` + `session_crypto.c`
  (NaCl box, ratchet, e2c-конверсия); GroupPassword в handshake
  (совпадение/расхождение проверены live-пробой). Tests:
  `test_session_crypto.c` (55 проверок), `test_keyseed.c`.
- [ ] **A12. signed** (И-1.4): не портировано — в yggdrasil не используется;
  приоритет низкий (опционально).

## B. yggdrasil core

- [x] **B1. Core API** (Я-2.1.1–2.1.5): `node.h` — create/start/stop,
  `ygg_node_send_packet`/`ygg_node_read_packet` (= WriteTo/ReadFrom по
  ключу), MTU/Address/Subnet/PublicKey, `ygg_node_set_path_notify`.
  Evidence: тест host-udp (гэп 1) 30/30.
- [x] **B2. GetSelf/Peers/Tree/Paths/Sessions** (Я-2.1.6): `admin.c`
  cmd_get_* + структуры полей; `test_admin.c` (51 проверка).
- [x] **B3. Listen/AddPeer/RemovePeer** (Я-2.1.7): `node.c`
  ygg_node_add_peer/remove_peer + admin-обработчики.
- [~] **B4. SetAdmin/AddHandler** (Я-2.1.8): работает, но вместо
  динамической регистрации — фиксированная таблица `admin_commands[]`;
  getmulticastinterfaces/gettun встроены в admin.c (см. B9/B10).
- [x] **B5. SetupOption/config** (Я-2.1.10, Я-2.6): `config.c/.h` — все поля
  NodeConfig (Peers/Listen/AdminListen/MulticastInterfaces/GroupPassword/
  IfName/IfMTU/LogLookups/NodeInfoPrivacy/NodeInfo), HJSON+JSON, KeyBytes,
  PEM, defaults Windows (Yggdrasil, 65535). Tests: `test_config.c` +
  `tests/fixtures/genconf-0.5.15.hjson`, `test_hjson.c`.
- [x] **B6. link TCP + URI** (Я-2.2.1–2.2.5, частично): TCP-транспорт +
  URI-параметры `key=HEX&priority=N&password=TEXT&maxbackoff=4m` (help
  yggdrasil-c/yggstack-c; `#<64-hex>` = C-pin-расширение).
- [~] **B7. TLS/UNIX/SOCKS/QUIC/WS/WSS** (Я-2.2): **TLS 1.3 ГОТОВ
  (`66d0d18`)** — собственный стек (X25519/Ed25519/ChaCha20-Poly1305/AES-GCM,
  HRR, KeyUpdate; 123 проверки test_link_tls) + схема `tls://` (+`?sni=`) в
  node.c (dial/accept-обёртка, getPeers) + node-level харнес
  test_link_peering (tcp://, tls://, scheme-guard; 5/5). Осталось:
  UNIX/SOCKS/QUIC/WS/WSS-транспорты (+ свои харнесы), multicast-автодозвон
  `tls://` (сейчас `tcp://` — отклонение), SNI-конфиг Go-совместимо.
  Ранее: отсутствуют (проба
  `quic/websocket/wintun/tap-win` по src — 0 совпадений). Это гэп 5:
  TLS+SNI, остальные носители, per-interface binding (sintf/InterfacePeers).
- [x] **B8. handshake** (Я-2.3): `peer_handshake.c:22` — `total = 123u`,
  преамбула "meta" + TLV + подпись BLAKE2b-512(password)/Ed25519; ошибки
  malformed. Tests: `test_peer_handshake.c` + live-интероп с Go.
- [~] **B9. admin-протокол** (Я-2.5): 11 команд (addpeer,
  getmulticastinterfaces, getnodeinfo, getpaths, getpeers, getself,
  getsessions, gettree, gettun, list, removepeer) — все описания/fields
  совпадают с Go; имена принимаются **регистронезависимо** (`find_command`
  делает tolower) → camelCase Go-клиентов работает. Отклонение: `list`
  отдаёт имена в нижнем регистре (Go — camelCase). Удалённые debug-команды
  (debugGetSelf/Peers/Tree из core/proto.go) — не реализованы.
- [x] **B10. address/ipv6rwc** (Я-2.7): `addr.c:42,92` — префикс `0x02`
  (200::/7), AddrForKey/GetKey(partial)/IsValid; `netif.c` + `keystore.c` —
  keystore-таблица, pending-очередь до lookup, MTU. Tests: `test_addr.c`,
  `test_netif.c`, `test_ip6.c`.
- [x] **B11. multicast** (Я-2.8): `src/ygg/multicast.c` — группа
  `[ff02::114]:9001`, бикон = u16 major(0)|u16 minor(5)|pubkey[32]|u16
  port|u16 hashLen|hash, hash = BLAKE2b-512(key=password, msg=pubkey),
  фильтр версий/self, скан интерфейсов (regex-подмножество `^ $ . * + ?
  [..]`), announce-темп как в Go (1–2 c, интервал до 15 c), автодозвон
  `tcp://[fe80::x%if]:port?key=…&priority=…&password=…`; admin
  `getmulticastinterfaces` — реальный список (name/address/beacon/listen/
  password). Транспорт расширен до IPv6 TCP (`iw_tcp_*6`, `parse_host_port`
  принимает `[v6%zone]:PORT`, `resolve_scope` — имя/номер интерфейса).
  Tests: `test_multicast` (49 проверок: кодек, KAT BLAKE2b-512, матчер);
  живой прогон на XP: два узла нашли друг друга, `getPeers` показал
  `up:true` + Ygg-адрес + cost (Ironwood-сессия поднялась). Замечание:
  тестируемые узлы конкурируют с админ-сокетом демона на 9001
  (SO_REUSEADDR) — для проверок брать свободный порт.
- [x] **B12. tun** (Я-2.9): **ГОТОВО (2026-12-23, `60ab024`)** — TUN через
  TAP-Windows (OpenVPN NDIS5, tap-windows 9.9.2_3): `src/ygg/tuntap.c`
  (реестр-обнаружение адаптера, `\\.\Global\{GUID}.tap`, media status,
  netsh адрес + маршруты 200::/7 и 300::/64), proxy-NDP (NS→NA),
  доставка в TAP адреса узла и его 300::/64, честный getTun
  (`enabled/name/mtu`). Live на XP: DEV-PC→XP 4/4 0% (отвечает ОС через
  TAP), ОС XP→DEV-PC 4/4 0%. host-UDP endpoint (`hostudp.c`) сохранён
  как альтернатива без драйвера. В оригинале контракта — wintun/TAP;
  на XP выбран TAP (wintun не поддерживает XP).
- [x] **B13. CLI** (Я-2.10): `main.c` (-genconf/-json/-c/--config/-host-udp) и
  `yggstack/main.c` повторяют словарь Go.

## C. yggstack

- [~] **C1. netstack** (С-1): gVisor заменён собственным userland TCP
  (`tcp_stack.c`, `tcp_wire.c`); покрыто `test_tcp_stack.c`,
  `test_tcp_wire.c`, live `interop_cnode_tcp_forward.py`. Девиация
  задокументирована в контракте. **Дополнено 2026-12-23:** эхо-обработчик
  ICMPv6 из gVisor netstack портирован (`src/ygg/icmp6.c`, RFC 4443:
  is_echo_request/build_echo_reply + NDP NS/NA; `test_icmp6.c` 45/0;
  live: DEV-PC→XP 4/4 без TUN — отвечает yggstack). Остаётся только
  девиация «свой TCP вместо gVisor» (осознанная, постоянная).
- [x] **C2. Маппинги** (С-2.2.1/2.2.2): грамматика `P`, `P1:P2`, `P:H:P2`,
  `H:P:H:P2` для -remote-tcp/-local-tcp/-remote-udp/-local-udp
  (tcp_forward.c/udp_forward.c; интероп `interop_cnode_*`).
- [x] **C3. Резолвер** (С-2.2.3): `dns.c:73,111,162` — встроенный
  `<64-hex>.pk.ygg` + AAAA через `-nameserver` (комментарий
  socks5_server.c:803 прямо цитирует порядок YggStack 1.0.7). Tests:
  `test_dns.c`, `interop_cnode_udp_forward.py`.
- [x] **C4. Прокси** (С-2.2.4): ProxyTCP/ReverseProxyUDP-семантика в
  tcp_forward/udp_forward (MTU, 8192-байтовая датаграмма в интеропе).
- [x] **C5. CLI/UDPSession** (С-2.2.5): флаги совпадают; UDP-флоу учится из
  первой датаграммы, GC 60s (udp_forward.c).
- [ ] **C6. Multi-hop SOCKS5 в реальной сети** (остаток гэпа 2): локально
  покрыто `interop_cnode_udp_forward.py`; нужен XP-прогон через публичные
  пиры (по образцу `tests/interop_xp_service_forward.bat`).

## D. Тесты поверх fixtures (гэп 6)

- [ ] **D1. Отрицательные кейсы handshake**: частично (malformed в
  `test_peer_handshake.c`); расширить: битая преамбула, длина, подпись,
  неверный пароль — каждый как отдельный кейс.
- [ ] **D2. URI-тесты**: все query-параметры (key/priority/password/
  maxbackoff) + невалидные значения + `#<64-hex>`-пин.
- [ ] **D3. HJSON-конформность**: дельта-фикстуры против поведения
  hjson-go/v4 (кроме `tests/fixtures/genconf-0.5.15.hjson`).

## E. Контроль качества

- [x] **E1. Gate**: `mingw32-make test` TESTS-RC=0 (15 юнит-тестов +
  ironwood-test); live-пробы admin 13/13.
- [x] **E2. Реальная сеть**: service-forward 60/60 за 30 мин (`1d548b7`),
  host-udp 30/30 (`3bf6659`).
- [~] **E3. Флаки**: `test_admin` (getNodeInfo) — гонка под нагрузкой гейта
  (2/53 в одном прогоне, стабильно 51/51 одиночно). Наблюдать.

---
Итого сверки (обновлено 2026-12-23): **[x] 24, [~] 4, [ ] 7**.
Следующие пункты для работы: B7 (гэп 5: UNIX/SOCKS/QUIC/WS-носители +
multicast-автодозвон tls:// + per-interface binding), C6 (гэп 2 остаток),
D1–D3 (гэп 6). Опционально: A12 (signed), B9 отклонения (camelCase list,
debug-команды).

---

## F. Порт yggdrasil 0.5.15 → 0.5.16 (выполнено 2026-12-23, коммит 96266d6)

Источник: yggdrasil-go v0.5.15..v0.5.16 (19 коммитов, 2026-12-20) +
ironwood 0712eccb..92de31e0 (4 файла). Что перенесено в C-порт:

- [x] **F1. ironwood packetqueue**: очистка stale-ссылок в backing-массивах
  при pop/drop/remove (heap-операции у нас и так in-place по указателю —
  Go-баг с копиями не воспроизводился).
- [x] **F2. ironwood pathfinder**: notify, адресованный нам, принимается
  даже при устаревших координатах (форвард — только если адресован не нам);
  проверка подписи во всех случаях приёма; отложенное обновление на
  здоровом пути только двигает seq (без сброса таймера и реплея трафика);
  broken-путь восстанавливается даже при неизменных координатах; защита
  таймеров путей/rumor от устаревших колбэков (поле updated_ms).
- [x] **F3. ironwood router**: трафик, адресованный нам, доставляется
  локально ДО поиска next-hop; координаты обновляются при реконнекте к
  тому же родителю с другим портом (portChanged в _fix); в _lookup для
  каждого пира остаются только линки с наименьшим приоритетом.
- [x] **F4. node**: ?key= ровно 32 байта (иначе отказ URI); addPeer на уже
  настроенный пир — kick существующего линка + ошибка «peer is already
  configured» (YGG_NODE_ERR_EXISTS); дубликаты входящих соединений
  отбрасываются; dial-воркер не регистрирует соединение удалённой записи;
  self-connect останавливает автоповторы, ручной addPeer возвращает их;
  новый API ygg_node_set_peers_callback (+счётчик подключённых пиров).
- [x] **F5. admin**: getPeers up=true только после link handshake и
  регистрации сессии в ironwood; build_version 0.5.16 (getSelf/nodeinfo).
- [x] **F6. multicast**: правила интерфейсов в порядке конфигурации,
  первое совпавшее решает, явное отключение (beacon=0,listen=0) сильнее
  последующих правил (ygg_multicast_select_rule — покрыто тестами).
- [x] **F7. Тесты**: test_link_peering 5→19 (pin, duplicate addPeer,
  peers callback 0→1→0, removePeer configured/incoming), test_multicast
  52→59 (порядок правил), test_router +регрессии 0.5.16 (восстановление
  broken-пути при неизменных координатах, seq-advance без реплея).

Не применимо / уже выполнено в C-порту (N/A): буферы отправки уже
выделялись целиком; multicast stop/announce_now без Go-дедлоков; DNS
резолвится при разборе URI, не при dial; linux/macOS InterfacePeers-фиксы;
QUIC/WS/WSS/mobile/debian/CI.

Проверено на XP: батарея 27/27 бинарей RC=0; служба yggstackd работает на
0.5.16 (getSelf build_version=0.5.16, getPeers up только после handshake);
пинг DEV-PC↔XP 2/2 в обе стороны; живой пир up:true с latency/uptime.
