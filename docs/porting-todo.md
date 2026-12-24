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
- [x] **B7. TLS/UNIX/SOCKS/QUIC/WS/WSS** (Я-2.2): **ЗАКРЫТО 2026-12-23;
  quic:// dial/listen ДОПОЛНЕНО и ЗАКРЫТО 2026-12-24** (полноценный QUIC v1,
  совместимый с quic-go v0.66.0).
  TLS 1.3 (`66d0d18`, 123 проверки test_link_tls) + `tls://` с `?sni=`
  (SNI по умолчанию из hostname, как Go 0.5.16). Все носители в
  `linkproto.c`+`node.c`: tcp/tls/unix/socks/sockstls/ws (клиент и
  listener); listener-отказы socks/sockstls/wss — Go-дословно
  («SOCKS listener not supported», «WSS listener not supported, use WS
  listener behind reverse proxy instead», «link schema unknown»).
  Multicast: автодозвон И per-interface listener на `tls://` (Go 0.5.15
  multicast-паритет). Per-interface binding `?sintf=`/InterfacePeers
  («interface "name" not found»). Evidence: `test_linkproto` 38/38,
  `test_link_peering` 19/19, `test_peer_uri` 57/57 (живые ws:// и unix://
  лупбеки, up:true с обеих сторон). Девиация (задокументирована в
  peer-transport-compatibility.md): ~~`quic://` принимается addPeer, но
  dial/listen отвечают «QUIC transport is not supported by this C port»~~
  **ЗАКРЫТО 2026-12-24, XP-верифицировано**: quic:// реализован
  (src/ygg/quic.c + quic_tls.c),
  dial/listen/accept/close работают, совместимость с Go 0.5.16 / quic-go
  v0.66.0 проверена живым стендом в обе стороны (HTTP 200, up:true,
  стабильно минутами; WinXP: BUILD_RC=0, test_ygg_quic 99-120/0 стабильно,
  test_ygg_peer_uri RC=0 включая quic:// loopback), tests/test_quic.c (echo до 60000, key update,
  zero-length SCID).
- [x] **B8. handshake** (Я-2.3): `peer_handshake.c:22` — `total = 123u`,
  преамбула "meta" + TLV + подпись BLAKE2b-512(password)/Ed25519; ошибки
  malformed. Tests: `test_peer_handshake.c` + live-интероп с Go.
- [x] **B9. admin-протокол** (Я-2.5): **ЗАКРЫТО 2026-12-23.** 11 команд
  (addpeer, getmulticastinterfaces, getnodeinfo, getpaths, getpeers,
  getself, getsessions, gettree, gettun, list, removepeer) + три
  debug-команды `debug_remotegetself`/`debug_remotegetpeers`/
  `debug_remotegettree` (wire `[2][255][dType][payload]`, dType 1/3/5 →
  2/4/6, ответ `{"<ipv6>": msg}`, Go-дословные ошибки hex/длины/timeout;
  live-интероп C↔Go в обе стороны). Имена регистронезависимы. Прежнее
  «отклонение: list в нижнем регистре» — ЛОЖНОЕ: живая проба Go-эталона
  2026-12-23 показала, что Go 0.5.15/0.5.16 сам отдаёт list в нижнем
  регистре — наш C совпадает.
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
- [x] **B12a. Сближение с оригиналом: yggstack без TUN + IfBackend
  (2026-12-24)**: `yggstack-c` не создаёт TUN никогда (паритет yggstack-go
  1.0.7; `ygg_node_set_tun_disabled`, IfName/IfMTU/IfBackend игнорируются —
  пригодно для Termux/Android и иных сред без TUN); `yggdrasil-c` — поле
  конфига `IfBackend: auto|wintun|tap` (C-расширение: в Go 0.5.16
  Windows-бэкенд только wintun; поле input-only, в -genconf/-normaliseconf
  не выводится — байт-совместимость вывода с Go сохранена). Приоритет:
  IfBackend > YGG_TUN_BACKEND (тестовый) > auto. Проверено живьём на XP:
  yggstackd с IfName "Yggdrasil" в node.conf — getTun=false, TAP свободен,
  :2227 работает; матрица демона: tap→TUN up, auto→TAP-fallback up,
  wintun→«selected but unavailable» без TUN, IfName none→без TUN, конфиг
  главнее env. Юнит `test_ygg_config` 73/0 (+13 проверок IfBackend).
- [x] **B13. CLI** (Я-2.10): `main.c` (-genconf/-json/-c/--config/-host-udp) и
  `yggstack/main.c` повторяют словарь Go (CLI демона).
- [x] **B14. yggdrasilctl — админ-клиент** (Я-2.11): **ЗАКРЫТ
  2026-12-24.** Бинарь `yggdrasilctl-c` (Linux + WinXP/MinGW) по
  спецификации Я-2.11.1–2.11.8 реализован (src/yggdrasilctl/{ctlcore,main}.c,
  include/yggdrasil/ctlcore.h): флаги в духе Go flag pkg (-h/-help →
  Usage+RC0, невалидный bool → `invalid boolean value "X" for -json:
  parse error` + RC2, флаги до команды), резолв endpoint с дефолтами
  релиза 0.5.16 (Linux unix:///var/run/yggdrasil/yggdrasil.sock,
  Windows tcp://localhost:9001, HJSON/конфиг с UTF-16 BOM), wire-формат
  байт-в-байт, юникод-таблицы как tablewriter v1.1.5, -json (MarshalIndent
  2 пробела), -borders=false, -version, коды 0/1/2, лог-буфер в stdout
  при panic. Тесты: tests/test_ygg_yggdrasilctl.c (95 проверок Linux /
  94 Win, стаб-сервер POSIX fork + Win32 CreateThread, работает на XP и
  без TEMP) + tests/yggdrasilctl_live.sh (51/0 байт-в-байт против
  релизного yggdrasilctl 0.5.16). Прогнано на Linux, XP (живой прогон
  против yggstackd :9001, все пути) и DEV-PC Win7 (юнит 94/0, живой
  против Go-службы :9001; байтовая сверка с установленным 0.5.15 —
  совпадение кроме строки версии; Go-релиз 0.5.16 для Windows на Win7/XP
  не запускается — PE OSver=10.0, Go 1.21+ требует Windows 10+).
  Исходная формулировка задачи: В Go 0.5.16 это отдельная программа
  `cmd/yggdrasilctl` (431 строка: main.go + cmd_line_env.go), в C-порт не
  перенесена — §2.10 контракта раньше неточно подразумевал обратное
  (исправлено). Что УЖЕ готово: админ-сервер admin.c покрывает весь
  словарь 0.5.16 (list/getself/getpeers/gettree/getpaths/getsessions/
  getnodeinfo/getmulticastinterfaces/gettun/addpeer/removepeer + 3
  debug_*), wire-формат совпадает с Go (живая проба релизным
  yggdrasilctl 0.5.16 против C-ноды 2026-12-24: getself/getpeers/gettree/
  list печатаются корректно, -json и ошибки работают). Что сделать:
  бинарь `yggdrasilctl-c` (Linux + WinXP/MinGW) по спецификации Я-2.11.1–
  2.11.8 (флаги, резолв endpoint с дефолтами релиза, wire-формат,
  таблицы с юникод-рамками как tablewriter v1.1.5, -json/-borders/-version,
  коды возврата, лог-буфер при panic) + unit/live тесты + байтовая сверка
  с эталоном — официальный релизный `yggdrasilctl` 0.5.16
  (yggdrasil-0.5.16-amd64.deb; пробные прогоны против стенда уже сняты).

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
- [x] **C6. Multi-hop SOCKS5 в реальной сети** (остаток гэпа 2) —
  **ЗАКРЫТО 2026-12-24:** новый live-тест `tests/interop_xp_socks5_multihop.bat`
  (+ `tests/socks5get.c` — минимальный SOCKS5 CONNECT-клиент, и
  `tests/interop_xp_socks5_multihop_conf.pl` — патч конфига под публичные
  пиры). Эфемерная C-нода на XP пирится ТОЛЬКО с публичными пирами
  (waw01/sunsung/box.paulll.cc, без LAN-связи с демоном, multicast выключен,
  IfName none), SOCKS5 CONNECT через неё к `-remote-tcp`-сервису демона
  `[200:122f:5d33:15ac:8b84:d392:edf9:3522]:2222` — маршрут multi-hop через
  публичную сеть. Прогон 2026-12-24: `==OK=10 of 10==`, баннер
  `SSH-2.0-OpenSSH_7.3` на каждой пробе, `RN-TEST-PASS`
  (log: C:\yggtemp\b48.log). Попутно восстановлен service-forward службы
  yggstackd на XP (перезапущена с `-remote-tcp 2222:127.0.0.1:22`, как в
  `interop_xp_service_forward.bat`). Локально по-прежнему покрыто
  `interop_cnode_udp_forward.py`.

## D. Тесты поверх fixtures (гэп 6)

- [x] **D1. Отрицательные кейсы handshake** — **ЗАКРЫТО 2026-12-23:**
  `test_peer_handshake.c` расширен до 49 проверок: битая преамбула ×2,
  битая/over-long/zero длина, битая подпись ×2, битое поле ключа,
  неверный пароль ×2, усечения ×3, argument guards, неверные
  major/minor версии (Go meta.check паритет: «remote node incompatible
  version»; подпись НЕ покрывает версию — сверено с version.go).
- [x] **D2. URI-тесты** — **ЗАКРЫТО 2026-12-23:** `tests/test_peer_uri.c`
  57/57: Go-дословные ошибки addPeer/removePeer, принятие Go-эквивалентных
  URI (tcp://, :1, example, порт 99999, userinfo, unix://, ws/wss/socks/quic
  схемы, все query-опции, #<64-hex> C-пин), дедуп по query-stripped URI
  (фрагмент — часть ключа, как Go urlForLinkInfo), removePeer «peer is not
  configured», listen-контракты, живые ws:// и unix:// лупбеки, sintf
  «interface %q not found». Попутно исправлено: фрагмент не-64-hex теперь
  принимается как в Go (игнорируется, хранится в URI).
- [x] **D3. HJSON-конформность** — **ЗАКРЫТО 2026-12-23:**
  `tests/fixtures/hjson/` — 21 фикстура + эталонные `*.expected.json`,
  сгенерированные hjson-go/v4 (парсер yggdrasil-go; в 0.5.16 закреплён
  v4.7.1): Unmarshal → encoding/json Marshal. `test_hjson_conformance.c`
  105/105 байт-в-байт. Попутно исправлено под Go: дубли ключей в рендере
  JSON — last-wins (AST хранит все, object_get возвращает последний),
  принятие корневого массива и корневых скаляров, рендер чисел
  байт-в-байт как Go encoding/json float64 (кратчайшая форма, 'f'/'e',
  -0, субнормали; массовая фикстура 218 чисел).

## E. Контроль качества

- [x] **E1. Gate**: `mingw32-make test` TESTS-RC=0 (15 юнит-тестов +
  ironwood-test); live-пробы admin 13/13.
- [x] **E2. Реальная сеть**: service-forward 60/60 за 30 мин (`1d548b7`),
  host-udp 30/30 (`3bf6659`).
- [~] **E3. Флаки**: `test_admin` (getNodeInfo) — гонка под нагрузкой гейта
  (2/53 в одном прогоне, стабильно 51/51 одиночно). Наблюдать.

---
Итого сверки (обновлено 2026-12-24, после закрытия B14):
**[x] 31, [~] 3, [ ] 1**.
Остатки: A12 (signed, опционально — в yggdrasil не используется);
наблюдаемые
девиации: B4 (фиксированная таблица команд вместо динамической
регистрации — на wire не влияет), C1 (свой TCP вместо gVisor —
осознанная, постоянная), E3 (наблюдение за флаками test_admin).
Транспортных девиаций больше нет: quic:// ЗАКРЫТ 2026-12-24 (был
Go-дословный отказ, задокументировано).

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
