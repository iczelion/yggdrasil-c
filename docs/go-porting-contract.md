# Контракт Go-референса для портирования

Референс: **yggdrasil-go v0.5.16**, **ironwood** (github.com/Arceliar/ironwood,
версия из go.mod yggdrasil-go: v0.0.0-20261023231900-0712eccbb962),
**yggstack-go 1.0.7** (github.com/yggdrasil-network/yggstack).
Документ фиксирует типы, функции, связи и поведенческие инварианты как
**контракт, который обязана соблюдать C-реализация** (`C:\yggdrasil-c`).
Каждый пункт имеет номер (И-*, Я-*, С-*) — по ним ведётся портирование.

Условные обозначения статуса в C-порте (см. также
`docs/*-compatibility.md`):
- **[OK]** — портировано и покрыто тестами;
- **[Ч]** — частично / с отклонением (описано);
- **[Н]** — не портировано.

---

## 0. Слои и связи (сквозная архитектура)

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

Правила слоёв (контракт связей):
1. `ironwood/types` не знает о других пакетах; `network`, `encrypted`,
   `signed` реализуют `types.PacketConn`.
2. `encrypted.PacketConn` ДЕКОРИРУЕТ `network.PacketConn`: сессионный слой
   (NaCl box, ratchet, GroupPassword) поверх маршрутизации.
3. `core.Core` владеет ОДНИМ `encrypted.PacketConn` и поверх него
   реализует протокол узла (handshake, proto/nodeinfo) и API (ReadFrom/
   WriteTo с адресацией по ключу).
4. `ipv6rwc` — единственный мост «адрес IPv6 → ключ» (keystore + partial
   lookup + буферизация). ВСЕ host-приложения ходят в сеть только через него.
5. `tun` и `yggstack netstack` — потребители `ipv6rwc.ReadWriteCloser`;
   между собой они независимы.

C-аналоги: `iron/` (iw_*) = ironwood network+encrypted; `src/ygg/node.c` =
core.Core; `src/ygg/netif.c`+`keystore.c` = ipv6rwc; `src/yggstack/*` =
yggstack (с заменой gVisor на собственный userland TCP — см. С-1).

---

## 1. ironwood-go — контракт

### 1.1. types  [OK → ironwood/include/ironwood/iw_types.h]

| Пункт | Контракт |
|---|---|
| И-1.1.1 | `type Addr ed25519.PublicKey` — реализует `net.Addr`; `String()` = hex-ключ; `Network()` = "ironwood". |
| И-1.1.2 | `IsPublicKeyValid[T ~[32]byte](key T) bool` — валидность точки Ed25519 (не тождественная, каноничная кодировка). |
| И-1.1.3 | `Error uint`: `ErrUndefined, ErrEncode, ErrDecode, ErrClosed, ErrTimeout, ErrBadMessage, ErrEmptyMessage, ErrOversizedMessage, ErrUnrecognizedMessage, ErrPeerNotFound, ErrBadAddress, ErrBadKey`. |
| И-1.1.4 | Интерфейс `PacketConn`: `ReadFrom(p) (n, from net.Addr, err)`, `WriteTo(p, addr) (n, err)`, `Close()`, `LocalAddr()`, `SetDeadline/SetReadDeadline/SetWriteDeadline`, `MTU() uint64`. |

### 1.2. network — маршрутизация  [OK → ironwood/src/iw_*.c]

**Публичный сокет (И-1.2.1):** `NewPacketConn(secret ed25519.PrivateKey, options ...Option)`;
`ReadFrom(p []byte) (n int, from net.Addr, err error)` — `from` = ключ
отправителя (`types.Addr`); блокирующий с дедлайнами; `ErrClosed` после
Close. `WriteTo(p, addr)` — `addr` = ключ назначения; доставка «best effort»
с очередями. `HandleConn(key ed25519.PublicKey, conn net.Conn, prio uint8)` —
добавляет внешний пир (используется link-слоем yggdrasil). `SendLookup(key)` —
запуск partial-key lookup. `MTU()` — производная от max message size.
`LocalAddr()`/`PrivateKey()`/`IsClosed()`.

**Опции (И-1.2.2)** — именованные функции + дефолты:
`WithRouterRefresh(d)` (4 min), `WithRouterTimeout(d)` (5 min), `WithPeerKeepAliveDelay(d)` (1 s),
`WithPeerTimeout(d)` (3 s), `WithPeerMaxMessageSize(n)` (1 MiB + overhead),
`WithBloomTransform(f)` (f: ключ→ключ для Bloom; в yggdrasil = `address.bloom_xform`),
`WithPathNotify(f)`, `WithPathTimeout(d)`, `WithPathThrottle(d)`.

**wire-формат (И-1.2.3)** — тип пакета (1 байт), значения:
`0 wireDummy, 1 wireKeepAlive, 2 wireProtoSigReq, 3 wireProtoSigRes,
4 wireProtoAnnounce, 5 wireProtoBloomFilter, 6 wireProtoPathLookup,
7 wireProtoPathNotify, 8 wireProtoPathBroken, 9 wireTraffic`.
Кодирование: varint-числа (`wireAppendUint`/`wireChopUint`), пути =
`[]peerPort` (varint-цепочка), тела: `traffic{}` (см. И-1.2.7).

**peers / peerMonitor (И-1.2.4)** [OK, покрыто `ironwood/tests/test_peer_monitor.c`]:
`addPeer(key, conn, prio)`, `removePeer(p)`. Монитор: любой непустой
отправляемый пакет взводит per-peer дедлайн ответа (`peer_timeout`, 3 s);
любой входящий пакет его снимает; реальный входящий трафик планирует
отложенный keepalive-ответ (`peer_keepalive`, 1 s); истёкший дедлайн
закрывает conn (разрыв half-open). Keepalive-пакеты не взводят дедлайн.
Писатель пишет пакеты последовательно; очередь per-peer.

**router (И-1.2.5)** [OK → iw_router.c]: дерево подписей
(SigReq/SigRes/Announce); выбор корня/предка по стоимости
(`_getCost`, `routerUnknownLatency = 2^32-1`); `_lookup(path, watermark)` —
следующий хоп по пути назначения (эндпоинт = `peerPort`); `sendTraffic`/
`handleTraffic`; `_update(ann)` с проверкой подписи цепочки; forget.

**pathfinder (И-1.2.6)** [OK → iw_pathfinder.c]: partial-key lookup
(`pathLookup` — «румор» с кольцевым буфером и TTL), `pathNotify` (полный
ключ + подпись владельца, `bytesForSig`), `pathBroken`; таймауты путей,
кэш трафика до резолва (`pathfinderTrafficCache`); `SendLookup` из
PacketConn инициирует `_sendLookup`.

**traffic (И-1.2.7)** [OK → iw_wiremsg.c]: `traffic{sourceKey, destKey,
…payload}`; `encode/decode`, `wType()==wireTraffic`; маршрутизация по
`destKey` (не по адресу!).

**bloomfilter (И-1.2.8)** [OK → iw_bloom.c]: `bloom` (сериализация
bitfield+маски), `blooms` — per-дерево фильтры для multicast-рассылки;
`xKey(key)` = трансформация ключа (BloomTransform) перед вставкой;
`sendMulticast` — доставка «всем, кто в фильтре».

**packetqueue (И-1.2.9)** [OK]: приоритетная очередь пакетов до резолва
пути; `push/pop/peek`, дроп по сроку и по лимитам; heap по
`pqDest`-порядку.

### 1.3. encrypted — сессии  [OK → session_crypto.c/peer_handshake.c, sessionconn в node.c]

| Пункт | Контракт |
|---|---|
| И-1.3.1 | `NewPacketConn(secret, options...)` / `NewPacketConnWithPassword(secret, password string, …)` — декоратор над network.PacketConn; `ReadFrom/WriteTo` той же формы, `MTU()` уменьшен на overhead сессии. |
| И-1.3.2 | Сессия: `_newSession(ed, recv, send boxPub, seq)`; INIT содержит current+next box-ключи и keySeq; ACK подтверждает; UPDATE (ratchet) двигает ключи. |
| И-1.3.3 | Nonce = uint64 последовательности; приём принимает только возрастающие (`doRecv`); рассинхрон ключей чинится через `_fixShared`. |
| И-1.3.4 | `groupAuth{password}`: `preimage()` = blake2b-512(password)…; включается в подпись INIT/ACK (GroupPassword обязан совпадать, иначе handshake отвергается). |
| И-1.3.5 | Конверсия ключей Ed25519→Curve25519 (`internal/e2c`) для NaCl box. |
| И-1.3.6 | `Debug.GetSessions()` → `DebugSessionInfo{…}` — источник admin getsessions. |

### 1.4. signed  [OK → ironwood/src/iw_signed.c; в yggdrasil не используется]
`signed.PacketConn` — подпись сообщений без шифрования (для примеров/тестов).
Портирован полностью (2026-12-26): sign = Ed25519(secret, recipient‖msg)‖msg,
verify по (own‖msg) ключом отправителя, плохие пакеты пропускаются,
MTU−64, NULL-адрес → IW_ERR_BAD_ADDRESS. Тест: `ironwood/tests/test_signed.c`
(20 проверок, в `make test` ironwood).

---

## 2. yggdrasil-go — контракт

### 2.1. core.Core — публичный API  [OK → ygg_node_* в node.h]

| Пункт | Контракт |
|---|---|
| Я-2.1.1 | `New(cert *tls.Certificate, logger Logger, opts ...SetupOption) (*Core, error)`; `Stop()`; `RetryPeersNow()`. |
| Я-2.1.2 | `ReadFrom(p []byte) (n int, from net.Addr, err error)` — пакет ИЗ сети для этого узла; `from` = ключ (types.Addr). C-аналог: `ygg_node_read_packet()`. |
| Я-2.1.3 | `WriteTo(p []byte, addr net.Addr) (n int, err error)` — пакет В сеть; `addr` = ключ назначения. C-аналог: `ygg_node_send_packet()`. |
| Я-2.1.4 | `MTU() uint64`; `Address() net.IP`; `Subnet() net.IPNet`; `PublicKey() ed25519.PublicKey`. |
| Я-2.1.5 | `SetPathNotify(func(ed25519.PublicKey))` — колбэк полного ключа после lookup (в C: `ygg_node_set_path_notify`). |
| Я-2.1.6 | `GetSelf() SelfInfo{Address, Subnet, Key, …}`; `GetPeers() []PeerInfo{…, Endpoint, BytesRx/Tx, Uptime, Cost, Priority}`; `GetTree() []TreeEntryInfo`; `GetPaths() []PathEntryInfo`; `GetSessions() []SessionInfo`. |
| Я-2.1.7 | `Listen(u *url.URL, sintf) / ListenLocal(...)`, `AddPeer/RemovePeer/CallPeer(u, sintf)` — управление линками. |
| Я-2.1.8 | `SetAdmin(a AddHandler)`; `AddHandler.AddHandler(name, desc string, args []string, AddHandlerFunc)`; `AddHandlerFunc func(json.RawMessage) (any, error)`. |
| Я-2.1.9 | `Logger` interface (Debugf/Infof/Warnf/Errorf) + `SetLogger`. |

**SetupOption (Я-2.1.10):** `ListenAddress string`, `Peer{URI *url.URL, Interface string}`,
`NodeInfo map[string]any`, `NodeInfoPrivacy bool`, `AllowedPublicKey ed25519.PublicKey`,
`PeerFilter func(net.IP) bool`, `GroupPassword string`.

### 2.2. link — транспорты пиринга  [OK → node.c/linkproto.c; TCP/TLS/UNIX/SOCKS/WS/WSS/QUIC/KCP; см. чек-лист п.5]

| Пункт | Контракт |
|---|---|
| Я-2.2.1 | `linkProtocol` interface: `dial(ctx, url, linkInfo, linkOptions) (net.Conn, error)`, `listen(ctx, url, sintf) (net.Listener, error)`. Реализации: `linkTCP, linkTLS, linkUNIX, linkSOCKS, linkQUIC, linkWS, linkWSS`. |
| Я-2.2.2 | `linkOptions{pinnedEd25519Keys, priority uint8, tlsSNI, password []byte, maxBackoff}`; `linkInfo{uri, sintf}`. |
| Я-2.2.3 | URI-контракт: `tcp://HOST:PORT[?key=HEX&priority=N&password=TEXT&maxbackoff=4m]`; `tls://…?sni=…`; `unix://…`; `socks://…`; `quic://…`; `ws://…`, `wss://…`. |
| Я-2.2.4 | Persistent/ephemeral ссылки, backoff с `kick`-ускорением, учёт `_err/_errtime`. |
| Я-2.2.5 | `Listener{Addr()}` — результат `Core.Listen`. |

### 2.3. version — handshake  [OK → peer_handshake.c (123 байта подтверждены)]

Фиксированный формат (контракт байт-в-байт):
```
"meta" | u16 remaining(len-6) | TLV* | sig[64]
TLV = u16 type | u16 len | value
  type 0 metaVersionMajor : len 2, u16 BE (=0)
  type 1 metaVersionMinor : len 2, u16 BE (=5)
  type 2 metaPublicKey    : len 32, ed25519 pubkey
  type 3 metaPriority     : len 1, u8
sig = ed25519.Sign(priv, blake2b-512(key=password, msg=publicKey))
```
Итого 123 байта. Ошибки: `ErrHandshakeInvalidPreamble` ("meta"),
`ErrHandshakeInvalidLength`, `ErrHandshakeHashFailure`, неверная подпись.
`check()` — валидация версии (major обязан совпадать, minor — по правилам).
GroupPassword = ключ blake2b подписи → рассинхрон пароля = отказ рукопожатия.

### 2.4. proto / nodeinfo  [OK → node.c nodeinfo + admin getNodeInfo]

- `protoHandler` — мультиплексор протокола поверх сессий: getSelf/getPeers/
  getTree запросы-ответы между узлами, debug-канал (`DebugGetSelfRequest/…`).
- `nodeinfo`: `setNodeInfo(map, privacy)` — локальный JSON (privacy=true
  обрезает поля до `name`); `sendReq/handleReq/handleRes` — запрос NodeInfo
  у удалённого ключа с колбэком; admin-обработчик `GetNodeInfoRequest{Key…}`
  → `GetNodeInfoResponse`.
- C: `ygg_node_nodeinfo_local()` (компактный JSON с сортировкой ключей) и
  `ygg_node_nodeinfo_request()`.

### 2.5. admin — AdminSocket  [OK → admin.c; 13/13 live-проб]

Транспорт: unix/tcp сокет; запрос = JSON `{"request": NAME, "arguments": {…}}`,
ответ = `{"status":…, "response":{…}}` (или `ErrorResponse{Error}`).
Контракт обработчиков (регистрируются через `AddHandler`):
динамическая регистрация в C — `ygg_admin_server_add_handler`
(2026-12-26, B4 закрыт): имя без учёта регистра, дубликат →
`handler already exists` (Go дословно), реестр сортируется по
имени для `list`; встроенные хендлеры сидятся из статической
таблицы при старте сервера.

| Имя | Request | Response |
|---|---|---|
| `list` | — | `ListResponse{Status, List[]{Name, Description, Fields}}` |
| `getSelf` | `GetSelfRequest{}` | `GetSelfResponse{Address, Subnet, Key, …}` |
| `getPeers` | `{}` / `{sort_by}` | `GetPeersResponse{Peers[]{…}}` |
| `getSessions` | `{}` | `GetSessionsResponse{Sessions[]{…}}` |
| `getTree` | `{}` | `GetTreeResponse{RoutingTree[]{…}}` |
| `getPaths` | `{}` | `GetPathsResponse{Paths[]{…}}` |
| `addPeer` / `removePeer` | `{Uri, Interface}` | `{}` |
| `getNodeInfo` | `{Key}` | `map[string]json.RawMessage` |
| `getMulticastInterfaces` | `{}` | `{Interfaces[]{…}}` (из пакета multicast) |
| `getTUN` | `{}` | `{InterfaceName, …}` (из пакета tun) |
| `debugGetSelf/Peers/Tree` | `{Key}` | map (remote-debug) |

`DataUnit uint64` — человекочитаемые байты (`String()`).

### 2.6. config  [OK → config.c + hjson.c; fixtures]

`NodeConfig` (HJSON/JSON, поля — контракт имен):
`Identity, PrivateKey (KeyBytes), Peers []string, Listen []string,
AdminListen string, MulticastInterfaces []MulticastInterfaceConfig{Regex,
Beacon, Listen, Port, Priority, Password}, AllowedPublicKeys []string,
GroupPassword, IfName, IfMTU, LogLookups, NodeInfoPrivacy, NodeInfo`.
- `ReadFrom(io.Reader)` — авто-HJSON; `UnmarshalHJSON`; `postprocessConfig`
  (валидация regex и пр.); `GenerateConfig()` — генерация ключа/identity;
  `NewPrivateKey()`; PEM-методы сертификата/ключа (`MarshalPEMCertificate`,
  `MarshalPEMPrivateKey`, `UnmarshalPEMPrivateKey`); `KeyBytes.MarshalJSON`
  = hex-строка.
- `GetDefaults()` — платформенные дефолты IfName/IfMTU (Windows:
  `Yggdrasil`, 65535).

### 2.7. address + ipv6rwc  [OK → addr.c + netif.c + keystore.c]

- **address (Я-2.7.1):** префикс `GetPrefix() = {0x02}` → 200::/7; бит 0x01
  первого байта различает узлы (0x02) и /64-подсети (0x03).
  `AddrForKey(pub) Address` — BLAKE2b-трансформация ключа (как в C
  `ygg_addr_for_key`); `Address.GetKey()` — ЧАСТИЧНЫЙ ключ (из битов
  адреса; необратим!); `SubnetForKey`, `Subnet.GetKey()`, `IsValid`.
- **ipv6rwc (Я-2.7.2):** `ReadWriteCloser` = `io.ReadWriteCloser` +
  `Address()`, `Subnet()`, `MaxMTU()`, `SetMTU(u)`; `NewReadWriteCloser(c
  *core.Core)`. `keyStore` — таблица адрес→ключ (`update(key)`, таймауты
  `resetTimeout`), `sendToAddress/sendToSubnet` (с буферизацией до lookup),
  `sendKeyLookup(partial)` — partial-key lookup по неизвестному адресу,
  `oobHandler` — обработка служебных пакетов (key response).
  C-аналог: `ygg_netif` (+ pending-очередь + `ygg_keystore`).

### 2.8. multicast  [Н → гэп 5]

`Multicast{New(core, log, opts…)}`; группа по умолчанию
**`[ff02::114]:9001`** (`GroupAddress` — опция); опции
`MulticastInterface{Regex, Beacon, Listen, Port, Priority, Password}`.
`multicastAdvertisement` (wire-контракт):
```
u16 major | u16 minor | pubkey[32] | u16 port | u16 hashLen | hash[]
```
`_announce()` — рассылка; `listen()` — приём; `AnnounceNow()`;
`_getAllowedInterfaces` — фильтр по Regex; `SetupAdminHandlers` (getMulticastInterfaces).

### 2.9. tun  [OK → host-UDP endpoint + платформенные бэкенды (wintun/TAP); см. тело раздела и чек-лист п.7]

- `ReadWriteCloser` interface (контракт потребителя):
  `io.ReadWriteCloser + Address() address.Address + Subnet() address.Subnet
  + MaxMTU() uint64 + SetMTU(uint64)`.
- `TunAdapter{New(rwc, log, opts…), Name(), MTU(), IsStarted(), Stop()}`;
  опции `InterfaceName, InterfaceMTU, FileDescriptor`; `DefaultMTU()/MaximumMTU()`.
- Цикл `read/queue/write` (iface.go): пакеты из TUN → rwc.Write; из rwc.Read
  → TUN; включён/выключен (`isEnabled`); ICMPv6-хелперы (`ipv6rwc/icmpv6.go`).
- C-решение гэпа 1: `ygg_hostudp` (сырые IPv6-пакеты по UDP-датаграммам,
  attach нулевой датаграммой) — семантический эквивалент rwc; см.
  `tests/interop_xp_host_udp_echo.bat` (30/30).
- Сближение с оригиналом (2026-12-24, по директиве пользователя): 
  `yggstack-go` 1.0.7 НИКОГДА не создаёт TUN (TUN-модуль не инстанцируется
  вовсе) — `yggstack-c` повторяет это в точности: TUN отключён всегда
  (`ygg_node_set_tun_disabled`), `IfName` игнорируется, шлюз работает в
  средах без TUN-интерфейса (Termux/Android). Демон `yggdrasil-c` следует
  Go 0.5.16: `IfName: none`/`dummy` — работа без TUN, `auto` — платформенный
  дефолт (Windows: `Yggdrasil`). В оригинале Windows-бэкенд TUN только
  wintun (`tun_windows.go`), TAP-Windows в Go отсутствует; C-порт добавляет
  конфиг-переключатель `IfBackend: auto|wintun|tap` — ВЫНУЖДЕННОЕ
  C-расширение ради Windows XP, где wintun невозможен (задокументировано в
  `docs/configuration-compatibility.md`; поле input-only, в
  -genconf/-normaliseconf не выводится, Go игнорирует незнакомые поля).
  Приоритет выбора бэкенда: `IfBackend` > `YGG_TUN_BACKEND` (тестовый) >
  `auto` (wintun, при недоступности TAP-fallback на XP).
- Жизненный цикл TUN как в оригинале (2026-12-25, по директиве
  пользователя): в yggdrasil-go 0.5.16 wintun-адаптер создаётся при старте
  (`CreateAdapter`) и УДАЛЯЕТСЯ при остановке (`CloseAdapter` в `tun.Stop`)
  — интерфейс живёт только пока работает процесс. C-порт повторяет это
  для TAP-Windows: при старте демон создаёт устройство TAP-Windows
  Adapter V9 средствами SetupAPI (последовательность OpenVPN tapctl;
  драйвер берётся уже установленный в системе, свои файлы не
  распространяются), при завершении удаляет его (DIF_REMOVE) — как
  «Удалить» в диспетчере устройств Windows; остаток от аварийного
  завершения удаляется при следующем старте. См. `docs/windows-service.md`.
- Профили сети NLA на Windows 7 (2026-12-25, по директиве пользователя
  «чтобы всегда был один и тот же интерфейс»): в Go-оригинале нумерованные
  профили «Yggdrasil 2/3/…» в NetworkList\Profiles остаются в реестре, а
  размещение сети спрашивается каждый старт (баг wintun на Win7: запрошенный
  GUID игнорируется — измерено на DEV-PC, три разных NetCfgInstanceId на
  один и тот же запрошенный GUID; yggdrasil-go PR #618 — «Yggrasil 8» на Win7,
  фикс GUID тестировался только на Win10/2016). C-порт — осознанное
  отклонение: перед созданием wintun-адаптера удаляются устаревшие профили
  «<IfName> N» и их сигнатуры Signatures\Unmanaged (NLA создаёт свежий
  профиль со свободным именем ровно «Yggdrasil»), после подъёма адаптера
  категория свежего профиля восстанавливается в пользовательскую («Частная»)
  вместо умолчания NLA («Общедоступная»). Детали и протокол —
  `docs/windows-service.md` §5. Реестр открывается с KEY_WOW64_64KEY
  (32-битный бинарь на x64 Windows). Для службы Go-оригинала та же логика
  вынесена в `tools/windows/cleanup-yggdrasil-profiles.ps1` +
  `install-cleanup-task.bat` (COM API Network List Manager).

### 2.10. cmd/yggdrasil — CLI демона  [OK → src/main.c, src/yggstack/]
`yggdrasil -genconf [-json] -useconffile/-c -autoconf …`. C-CLI
(`yggdrasil-c --config FILE [-host-udp HOST:PORT] [-genconf [-json]]`,
`yggstack-c`) повторяет словарь демона. **Админ-клиент `yggdrasilctl` —
ОТДЕЛЬНАЯ программа и в C-порт НЕ ПЕРЕНЕСЕНА — см. §2.11.**
- Служба Windows (2026-12-25, по директиве пользователя; yggdrasil-go
  0.5.16: регистрация только установщиком MSI, реакция на SCM через
  kardianos/minwinsvc). C-порт: при запуске из-под SCM демон работает
  службой (`StartServiceCtrlDispatcherA` с пустым именем, как
  `svc.Run("")` в оригинале): RegisterServiceCtrlHandlerExA,
  START_PENDING→RUNNING сразу, команды Stop/Shutdown → STOP_PENDING →
  корректная остановка узла → STOPPED (Interrogate поддерживается).
  Консольный режим: SetConsoleCtrlHandler (Ctrl+C/Ctrl+Break/закрытие
  окна/выход из системы) → та же корректная остановка. Ключ `-logto
  FILE|stdout` (паритет аргументов MSI: службе некуда писать в консоль).
  Регистрация службы — `tools/windows/install-service.bat` (зеркало
  ServiceInstall MSI: LocalSystem, auto, own process, NetworkProvider,
  normal). Подробно: `docs/windows-service.md`.

---

### 2.11. cmd/yggdrasilctl — админ-клиент  [OK — src/yggdrasilctl/, include/yggdrasil/ctlcore.h; закрыт 2026-12-24]

Референс: `cmd/yggdrasilctl/main.go` + `cmd_line_env.go` yggdrasil-go
v0.5.16 (тег `acedffb`), эталон поведения — официальный релизный бинарь
`yggdrasilctl` из `yggdrasil-0.5.16-amd64.deb` (дефолты релиза задаются
ldflags и отличаются от дефолтов исходников — контракт фиксирует ПОВЕДЕНИЕ
релиза). Назначение: CLI-клиент админ-сокета работающей ноды. В C-порту
админ-СЕРВЕР полностью покрывает словарь 0.5.16 (admin.c: 14 команд,
имена регистронезависимы, wire-формат совпадает). КЛИЕНТ РЕАЛИЗОВАН:
`yggdrasilctl-c` (по конвенции `yggdrasil-c`/`yggstack-c`), Linux + WinXP
(ядро `src/yggdrasilctl/ctlcore.c` + `main.c`, заголовок
`include/yggdrasil/ctlcore.h`; линкует только json.c/hjson.c, без
node/ironwood). Доп. факты, зафиксированные при закрытии (2026-12-24):
`-h`/`-help`/`--h`/`--help` в Go flag pkg — особый случай: Usage БЕЗ строки
ошибки и RC=0 (flag.ExitOnError); невалидный bool-флаг печатает
`invalid boolean value "X" for -json: parse error` + Usage + RC=2 (текст
именно `parse error`, не strconv-обёртка — проверено на релизе);
пустой запуск (нет аргументов после флагов) → Usage + RC=0; `-h` и
`-version` вместе → Usage + RC=0 (flag pkg выходит до обработки ver).
ВАЖНО про Windows-эталон: официальный `yggdrasilctl.exe` 0.5.16 собран
Go 1.27.5 с PE-заголовком OSver=10.0 — на WinXP/Win7 он НЕ запускается
(загрузчик отвергает/зависает; официальный Go 1.21+ требует Windows 10+),
поэтому байтовая сверка с эталоном 0.5.16 выполнена на Linux, а на Win7
DEV-PC — с установленным `yggdrasilctl.exe` 0.5.15 (PE OSver=6.0,
работает): совпадение байт-в-байт во всём, кроме строки версии
(0.5.15 vs 0.5.16) и живых значений (RX в getsessions и т.п.). Наш
`yggdrasilctl-c.exe` собран MinGW с `_WIN32_WINNT=0x0501` и работает на
WinXP и Win7.

| Пункт | Контракт |
|---|---|
| Я-2.11.1 | CLI: `Usage: <argv0> [options] command [key=value] [key=value] ...`. Опции: `-endpoint string` ( Admin socket endpoint), `-json` ("Output in JSON format (as opposed to pretty-print)"), `-borders` (default true, "Output borders on tables"), `-version` ("Prints the version of this build"). Формат справки — `flag.PrintDefaults()` (две пробелы + таб перед описанием, дефолт в скобках). Опции обязаны идти ДО команды; «флаг» в позиции команды → игнорируется с сообщением `Ignoring flag X as it should be specified before other parameters`. Exit codes: 0 — успех/справка/версия; 1 — ошибка админ-сокета, дозвона, panic. |
| Я-2.11.2 | Резолв endpoint: если `-endpoint` не задан — читается DefaultConfigFile как HJSON/JSON (поддержка UTF-16 BOM `FF FE`/`FE FF`), берётся `AdminListen` (значения `none`/пусто → fallback); иначе fallback на платформенный дефолт. Дефолты РЕЛИЗА 0.5.16 (ldflags `-X …config.defaultConfig=/etc/yggdrasil/yggdrasil.conf -X …config.defaultAdminListen=unix:///var/run/yggdrasil/yggdrasil.sock`): Linux — конфиг `/etc/yggdrasil/yggdrasil.conf`, сокет `unix:///var/run/yggdrasil/yggdrasil.sock`; Windows — конфиг `C:\\Program Files\\Yggdrasil\\yggdrasil.conf`, сокет `tcp://localhost:9001` (исходники без ldflags дают `/etc/yggdrasil.conf` и `unix:///var/run/yggdrasil.sock` — релиз важнее). Диагностические строки (точный текст, попадают в лог-буфер): `Found platform default config file <path>` + `Using endpoint <ep> from AdminListen`; `Configuration file doesn't contain appropriate AdminListen option` + `Falling back to platform default <ep>`; `Can't open config file from default location <path>` + `Falling back to platform default <ep>`; при заданном `-endpoint`: `Using endpoint <ep> from command line`. |
| Я-2.11.3 | Транспорт: `url.Parse(endpoint)`; `unix://PATH` → dial AF_UNIX по `PATH` (после `unix://`), лог `Connecting to UNIX socket <PATH>`; `tcp://HOST:PORT` → dial `HOST:PORT` (localhost Go резолвит сначала в `[::1]` — наблюдено `dial tcp [::1]:PORT: connect: connection refused`), лог `Connecting to TCP socket <HOST:PORT>`; прочая схема → `Unknown protocol or malformed address - check your endpoint` + ошибка `protocol not supported`; не-URL строка → трактуется как TCP-адрес. Обрыв/отказ дозвона → panic → печать ВСЕГО лог-буфера в stdout + `Fatal error: <err>` → rc=1. Диагностика копется в bytes.Buffer и в норме НЕ печатается (только при panic). |
| Я-2.11.4 | Wire-формат (байт-в-байт): запрос — одна JSON-строка с `\n` (json.Encoder): `{"request":<command>,"arguments":{<k>:<v>,…}}`; command отправляется КАК НАБРАН (регистр сохраняется, сервер регистронезависим); arguments — `map[string]string` из токенов после команды, разбор `SplitN(token,"=",2)`, токен без `=` → `Ignoring invalid argument: <tok>` (в лог-буфер). Ответ — `AdminSocketResponse{status, error?, request(эхо запроса), response}`; `status=="error"` → в stdout `Admin socket returned an error: <error>` (или `Admin socket returned an error but didn't specify any error text`) → rc=1. |
| Я-2.11.5 | Режим `-json`: ответ печатается как `json.MarshalIndent(recv.Response, "", "  ")` (2 пробела) в stdout → rc=0. |
| Я-2.11.6 | Pretty-print (по умолчанию, tablewriter v1.1.5): таблицы с ЮНИКОД-рамками `┌─┬┐│├┼┤└┴┘`, заголовки по центру, значения влево; `-borders=false` — те же колонки без рамок, выравнивание пробелами (см. эталонный прогон). Наборы колонок (точные заголовки): `list` — Command/Arguments/Description (поля аргументов с суффиксом `=...`); `getself` — пары строк Build name:/Build version:/IPv6 address:/IPv6 subnet:/Routing table size:/Public key:; `getpeers` — URI/State/Dir/IP Address/Uptime/RTT/RX/TX/Down/Up/Pr/Cost/Last Error (State Up/Down, Dir In/Out, Uptime=`time.Duration(s).String()`, RTT=`%.02fms` или `-`, RX/TX=`DataUnit.String()` вида `5.3KB`, скорости `…/s` или `-`, Last Error=`<duration> ago: <text>` или `-`, URI без query); `gettree` — Public Key/IP Address/Parent/Sequence; `getpaths` — Public Key/IP Address/Path/Seq; `getsessions` — Public Key/IP Address/Uptime/RX/TX; `getnodeinfo` — печатает ПЕРВОЕ значение response-map как есть (сырой JSON); `getmulticastinterfaces` — Name/Listen Address/Beacon/Listen/Password (bool → `Yes`/`-`); `gettun` — `TUN enabled: %#v` + (если true) Interface name:/Interface MTU:; `addpeer`/`removepeer` — БЕЗ вывода; иная команда — сырой `recv.Response` в stdout. Диспетчеризация по `strings.ToLower(command)`. |
| Я-2.11.7 | `-version`: три строки — `Build name: yggdrasil`, `Build version: 0.5.16`, `To get the version number of the running Yggdrasil node, run <argv0> getSelf`. |
| Я-2.11.8 | Сборка/тесты: цель Makefile `yggdrasilctl-c`/`yggdrasilctl-c.exe` (Linux + WinXP/MinGW, Winsock2; на XP без IPv6 localhost обязан резолвиться в 127.0.0.1). Тесты: unit (разбор флагов/аргументов, формат таблиц и JSON, коды возврата на локальном стаб-сервере) + live против C-ноды (все 11 команд + `-json` + `-borders=false` + неизвестная команда + отказ дозвона) + байтовая сверка вывода с Go-эталоном (релизный `yggdrasilctl` 0.5.16, живые пробы 2026-12-24 уже сняты: getself/getpeers/gettree/list/-json/-borders=false/ошибки). |

---
## 3. yggstack-go — контракт

### 3.1. netstack (gVisor)  [OK — с C-девиацией С-1, принята]
Девиация С-1 закрыта по поведенческому паритету (2026-12-26):
собственный userland TCP (`tcp_stack.c`/`tcp_wire.c`) покрывает
семантику маппингов/прокси С-2…С-5 тестами (см. чек-лист п.8) и
живым XP-прогоном (multi-hop SOCKS5 через публичную сеть,
2026-12-24); ICMPv6-echo из gVisor-стека портирован внутрь ноды
(чек-лист п.7). Код gVisor не портируется — паритет не по коду,
а по наблюдаемому сетевому поведению.

- `YggdrasilNetstack{CreateYggdrasilNetstack(ygg *core.Core)}` — userspace
  TCP/IP поверх `ipv6rwc`; `DialContext/DialTCP/DialUDP/ListenTCP/ListenUDP`.
- `YggdrasilNIC` — реализация `stack.LinkEndpoint` поверх rwc
  (`writePacket/WritePackets/queuePacket`, MTU, `MaxHeaderLength=40`).
- **C-девиация (С-1):** вместо gVisor — `tcp_stack.c`/`tcp_wire.c`
  (собственный userland TCP) + `socks5*.c`; сетевое поведение обязано
  совпадать по семантике маппингов/прокси (С-2…С-5), не по коду.

### 3.2. types — маппинги, резолвер, прокси  [OK → tcp_forward.c/udp_forward.c/dns.c]

| Пункт | Контракт |
|---|---|
| С-2.2.1 | Грамматика маппинга (`parseMappingString`): `PORT` (порт=порт), `P1:P2`, `P1:HOST:P2`, `HOST:P1:HOST:P2`. Применяется к `-remote-tcp/-local-tcp/-remote-udp/-local-udp`. |
| С-2.2.2 | `TCPMapping/UDPMapping`, `TCP/UDPLocalMappings`, `TCP/UDPRemoteMappings` — flag.Value (String/Set). |
| С-2.2.3 | `NameResolver{NewNameResolver(netstack, nameserver string)}`; `Resolve(ctx, name) (ctx, net.IP, err)` — строго AAAA через Yggdrasil-UDP к nameserver; `*.pk.ygg` = оффлайн-резолв hex-ключа (не хост-DNS). |
| С-2.2.4 | `ProxyTCP(mtu, c1, c2)` — двунаправленная байтовая труба с учётом MTU; `ReverseProxyUDP(mtu, dst PacketConn, dstAddr, src Conn)`. |
| С-2.2.5 | cmd/yggstack CLI: `-socks`, `-nameserver`, `-remote-tcp P:HOST:PORT`, `-local-tcp HOST:PORT:[YGG]:P`, `-remote-udp`, `-local-udp`; `UDPSession` — per-flow состояние UDP-релея (источник из первого датаграмма). |

---

## 4. Сводный чек-лист портирования (нумерованный)

Ниже — рабочий список «по пунктам» для продолжения портирования.
Статусы соответствуют `docs/*-compatibility.md` на 2026-12-17.

**ironwood**
1. [OK] И-1.1.* types, И-1.2.1–1.2.9 (network полностью: router,
   pathfinder, peers+monitor, blooms, queue, traffic, wire).
2. [OK] И-1.3.* encrypted (сессии, ratchet, GroupPassword).
3. [OK] И-1.4 signed (опционально, в yggdrasil не используется) —
   `iw_signed.{c,h}`, тест `test_signed` 20/0 (2026-12-26).

**yggdrasil core**
4. [OK] Я-2.1.* API Core, Я-2.3 handshake (123 Б), Я-2.4 proto/nodeinfo,
   Я-2.5 admin, Я-2.6 config, Я-2.7 address/ipv6rwc.
5. [OK] Я-2.2 link: TCP, TLS (+SNI), UNIX-сокеты, SOCKS-дозвон,
   WS/WSS — все схемы реализованы (`node.c` разбор схемы, `linkproto.c`
   дозвон/листening); per-interface binding (`sintf` → InterfacePeers) —
   реальная привязка к интерфейсу (`ygg_sintf_source`). QUIC — ЗАКРЫТО
   2026-12-24: quic:// dial/listen реализованы (quic.c/quic_tls.c),
   совместимы с Go 0.5.16 / quic-go v0.66.0. WinXP-верификация: сборка и
   тесты зелёные (test_ygg_quic 99-120/0, peer_uri RC=0, quic:// loopback
   между нодами на XP работает).
   Go-дословный отказ (единственная транспортная девиация, задокументировано
   `docs/peer-transport-compatibility.md`). Тесты (проверено прогоном
   2026-12-24): `test_linkproto` 38/38 (ws_loopback, ws_health_and_rejections,
   socks5_client, unix_sockets, sintf_binding), `test_link_tls` 123.
6. [OK] Я-2.8 multicast discovery: `src/ygg/multicast.c`, объявление
   `[ff02::114]:9001`, формат из §2.8, опции MulticastInterfaces (Regex/
   Beacon/Listen/Port/Priority/Password). Тест: `test_multicast` 59/59
   (прогон 2026-12-24); живой пиринг DEV-PC ↔ XP по multicast подтверждён
   (задачи 1–2, 2026-12-23).
7. [OK] Я-2.9 tun: host-UDP endpoint (`hostudp.c`, гэп 1) + настоящий
   TAP-Windows (`tuntap.c`, OpenVPN NDIS5, `\\.\Global\{GUID}.tap`) +
   эхо-обработчик ICMPv6 из gVisor netstack внутри ноды — пинг ноды на XP
   работает обоими способами (задача 5, 60ab024: «должно быть и так и так»).
   wintun не поддерживает XP — выбран TAP (платформенная опция,
   задокументировано `docs/porting-todo.md`). Тесты (прогон 2026-12-24):
   `test_icmp6` 45/0, `test_ip6` 44/0; host-UDP 30/30 live (`3bf6659`).

**yggstack**
8. [OK] С-2.2.1–2.2.5 (маппинги, резолвер, прокси, CLI) — с C-девиацией С-1
   (собственный TCP вместо gVisor).
9. [OK] Остаток гэпа 2: multi-hop SOCKS5 через реальную сеть —
   **ЗАКРЫТО 2026-12-24:** `tests/interop_xp_socks5_multihop.bat`
   (+ `tests/socks5get.c`, `tests/interop_xp_socks5_multihop_conf.pl`):
   эфемерная нода на XP только с публичными пирами, SOCKS5 CONNECT к
   `-remote-tcp`-сервису демона через публичную сеть — `==OK=10 of 10==`,
   баннер SSH на каждой пробе, `RN-TEST-PASS` (2026-12-24);
   `interop_cnode_udp_forward` покрывает локально.

**Доп. требования поверх fixtures (гэп 6)**
10. [OK] Handshake-тесты: отрицательные кейсы метаданных (preamble/length/
    подпись/пароль), расширение URI-тестов (все параметры query), HJSON:
    строгая сверка с Go `hjson-go/v4` на дельта-фикстурах. — **ЗАКРЫТО
    2026-12-23 (задача 11):** `test_peer_handshake.c` 49 проверок
    (битая преамбула/длина/подпись/ключ/пароль, усечения, guard-ы,
    major/minor — паритет Go meta.check), `test_peer_uri.c` 65 проверок
    (все параметры query: ?key= строгий, ?priority=, ?password=,
    ?maxbackoff=, ?sni=, дубль-кик, #fragment — эталоны ошибок Go-дословно),
    `test_hjson_conformance.c` 105/105 против hjson-go v4.7.1 на
    дельта-фикстурах (tests/fixtures/hjson/, 42 файла) + фиксы hjson.c/json.c.

11. [x] **Я-2.11 yggdrasilctl (админ-клиент)** — ЗАКРЫТ 2026-12-24:
    `yggdrasilctl-c` (Linux + WinXP) с полным CLI-контрактом 0.5.16
    (§2.11, Я-2.11.1–2.11.8). Ядро `src/yggdrasilctl/ctlcore.c` +
    `main.c`, `include/yggdrasil/ctlcore.h`; табличный вывод повторяет
    tablewriter v1.1.5 (юникод-рамки, display_width по UTF-8), `-json` =
    MarshalIndent 2 пробела, семантика Go json.Decoder в приёме ответа
    (invalid character/unexpected EOF/EOF), лог-буфер печатается в stdout
    только при panic, порядок чередования stdout/stderr в Usage как в Go
    (небуферизованные потоки). Тесты: `tests/test_ygg_yggdrasilctl.c`
    (95 проверок на Linux / 94 на Win — форк vs CreateThread стаб-сервер,
    байтовая сверка wire-запроса `{"request":"getself","arguments":{}}\n`,
    форматтеры, флаги, url.Parse-subset, геометрия таблиц, точный JSON
    re-indent) — зелёный на Linux, XP (в т.ч. БЕЗ переменной TEMP — Win32-
    ветка использует обычные файлы, не tmpfile()) и Win7; live
    `tests/yggdrasilctl_live.sh` против релизного Go `yggdrasilctl`
    0.5.16 на живой C-ноде — 51/0 байт-в-байт (все команды, -json,
    -borders=false, -version, usage/-h с кодами возврата, 16 ошибочных
    путей). XP: `yggdrasilctl-c.exe` собран MinGW (200381 Б), живой прогон
    против yggstackd tcp://localhost:9001 — все команды + -json +
    -borders=false + ошибочные пути, RC совпадают с релизом, дефолтный
    endpoint резолвится в 127.0.0.1 без IPv6. DEV-PC (Win7 x64): юнит 94/0,
    живой прогон против Go-службы 127.0.0.1:9001 и байтовая сверка с
    установленным yggdrasilctl.exe 0.5.15 — совпадение во всём, кроме
    строки версии (см. §2.11 про OSver=10.0 у Go-релиза 0.5.16).

**Правила сверки (контракт процесса)**
- Каждый пункт закрывается тестом (unit или live) + коммитом на XP.
- Байтовые форматы §2.3, §2.8, И-1.2.3 сверяются с Go-референсом
  пакет-в-пакет; любое отклонение — только с пометкой в
  docs/*-compatibility.md.
- Имена admin-обработчиков и полей JSON §2.5 — неизменяемы (их видит
  yggdrasilctl/сторонние клиенты).
