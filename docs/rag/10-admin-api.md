# 10. Admin API и админ-клиент (доменная справка)

Обновлено: 2026-12-24. Источники: go-porting-contract.md §2.5/§2.11, admin.c,
ctlcore.c, живые пробы 2026-12-23/24.

## Админ-сервер (реализован в C, src/ygg/admin.c)

Wire-формат: клиент шлёт одну JSON-строку с `\n` (json.Encoder):
`{"request":<command>,"arguments":{<k>:<v>,…}}`; command КАК НАБРАН (сервер
регистронезависим), arguments — map[string]string из токенов `key=value`.
Ответ: `AdminSocketResponse{status, error?, request(эхо), response}`;
`status=="error"` → клиент печатает `Admin socket returned an error: <error>`
(или `…but didn't specify any error text`) → rc=1. Go-сервер после ответа
закрывает соединение (KeepAlive=false).

Команды (словарь 0.5.16, имена регистронезависимы):
`list`, `getself`, `getpeers`, `gettree`, `getpaths`, `getsessions`,
`getnodeinfo`, `getmulticastinterfaces`, `gettun`, `addpeer`, `removepeer`
+ отладочные `debug_remotegetself`/`debug_remotegetpeers`/`debug_remotegettree`
(wire `[2][255][dType][payload]`, dType 1/3/5 → 2/4/6, ответ `{"<ipv6>": msg}`).
Ошибки addpeer/removepeer — Go-дословные («peer is not configured», …).
Поле в getPeers — `remote`. Имена обработчиков и полей JSON НЕИЗМЕНЯЕМЫ (§2.5).

## Админ-клиент yggdrasilctl-c (src/yggdrasilctl/)

Полный контракт Я-2.11.1–2.11.8 (закрыт 2026-12-24):
- Флаги: `-endpoint string` (дефолт релиза: Linux unix:///var/run/yggdrasil/
  yggdrasil.sock, Windows tcp://localhost:9001; читает DefaultConfigFile как
  HJSON, UTF-16 BOM `FF FE`/`FE FF`, ключ AdminListen, `none`/пусто → fallback),
  `-json`, `-borders` (default true), `-version`. Опции ДО команды; флаг в
  позиции команды → `Ignoring flag X as it should be specified before other
  parameters` (в лог-буфер); токен без `=` → `Ignoring invalid argument: <tok>`.
- Exit codes: 0 (успех/справка/версия/-h), 1 (ошибка сокета/дозвона/panic),
  2 (ошибка флага). Тексты ошибок флагов — см. 08-quirks.md.
- Справка: stdout = Options…Examples (457 Б, БЕЗ Usage), stderr =
  ошибка+Usage+defaults (359 Б); при запуске без аргументов — Usage+defaults,
  RC=0. Порядок чередования потоков как в Go (небуферизованные).
- `-json` = json.MarshalIndent(recv.Response, "", "  "), rc=0.
- Pretty-print: tablewriter v1.1.5 (юникод-рамки ┌─┬┐│├┼┤└┴┘, заголовки по
  центру, значения влево); `-borders=false` — те же колонки без рамок.
  Колонки: list=Command/Arguments/Description (поля с `=...`); getself=пары
  Build name:/Build version:/IPv6 address:/IPv6 subnet:/Routing table size:/
  Public key:; getpeers=URI/State/Dir/IP Address/Uptime/RTT/RX/TX/Down/Up/Pr/
  Cost/Last Error; gettree=Public Key/IP Address/Parent/Sequence;
  getpaths=Public Key/IP Address/Path/Seq; getsessions=Public Key/IP Address/
  Uptime/RX/TX; getnodeinfo=первое значение map как есть (сырой JSON);
  getmulticastinterfaces=Name/Listen Address/Beacon/Listen/Password (bool →
  `Yes`/`-`); gettun=`TUN enabled: %#v` (+Interface name:/Interface MTU:);
  addpeer/removepeer=без вывода; иначе сырой recv.Response. Диспетчеризация по
  strings.ToLower(command). Форматтеры: duration 0s/45s/1m30s/1h1m40s/24h0m0s;
  DataUnit 0B/99B/0.1KB/1.0KB/5.3KB/1.0MB/1.0GB/1.0TB; bool %#v.
- `-version`: `Build name: yggdrasil` / `Build version: 0.5.16` /
  `To get the version number of the running Yggdrasil node, run <argv0> getSelf`.
- Лог-буфер (Using endpoint…/Connecting to…/Sending request…/Connected/Request
  sent) печатается в stdout ТОЛЬКО при panic: весь буфер + `Fatal error: <err>`.
- Приём ответа — семантика Go json.Decoder: невалидный символ → сразу
  `invalid character '%c' looking for beginning of value`; обрыв → `unexpected
  EOF`; пробелы+EOF → `EOF`; неполное → ждать.

## Проверка на практике

```bash
# против живой ноды (стенд: tcp://127.0.0.1:19500, XP: tcp://localhost:9001):
yggdrasilctl-c list
yggdrasilctl-c -json getself
yggdrasilctl-c -endpoint tcp://127.0.0.1:9001 gettree
tests/yggdrasilctl_live.sh ./yggdrasilctl-c <go-ref> tcp://127.0.0.1:19500  # 51/0
```
