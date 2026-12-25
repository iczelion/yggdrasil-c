# WORKLOG — хронология проекта yggdrasil-c

Восстановлено 2026-12-24 по: git-логам зеркала `/home/user/yggrepo` (57 коммитов,
09–24.12.2026) и XP `C:\yggdrasil-c` (56 коммитов, свои вершины af25161/bc21e41),
отчётам `/home/user/ИТОГИ-проекта.md`, `/home/user/wintun-devpc/ОТЧЁТ-wintun-DEV-PC.md`,
`/home/user/README-win7.md`, `docs/porting-todo.md`, bat-никам `tests/interop_xp_*.bat`
и логам прогонов (`/tmp/b*.log`, `C:\yggtemp\*.log`, `wintun-devpc/*.log`).
Формат: дата — что сделано (коммиты, артефакты).

---

## 2026-12-08 … 12-09 — старт: Go-референс и ironwood-c

- **08–09.12 (martein/Ubuntu 24.04)**: собрана эталонная Go-сборка
  `yggdrasil-0.5.15-win7.exe` для Windows 7 кросс-компиляцией тулчейном
  XTLS/go-win7 patched-1.27.5 (GOOS=windows GOARCH=amd64, CGO_ENABLED=0,
  -trimpath -ldflags "-s -w") + wintun.dll 0.14.1 (x64). Патчей кода yggdrasil
  не применялось. Требование: KB4474419 (SHA-2) для подписанного wintun.dll.
  См. `/home/user/README-win7.md`.
- **09.12 20:53–20:58**: старт C-проекта. `1142128` ironwood-c milestone1
  (типы/wire/crypto/bloom, 166 тестов зелёные); `6529349` portability: CSPRNG
  OS-бэкенды, multi-OS Makefile, README.
- **09.12 21:13–23:17**: milestone2a–2e: `ba5d3be` C23-платформенный слой
  (threads/mutex/queue: Win32 XP + POSIX); `b5a0d76` wire-типы сообщений
  (sigReq/Res, announce, lookup/notify/broken, traffic, framing); `629ad06`
  сетевые основы (config, core skeleton, key map, packet queue); `1cab676`
  router+pathfinder+bloom state machines (тест test_router 40×40 зелёный);
  `d4025ee` peers, packetconn, real socket I/O, multi-node интеграция.

## 2026-12-10 — Milestone 3a/3b/3c: пакеты, TCP, конфиг

- **10.12**: `5951a8a` address mapping + key transform; `134072b` IPv6/UDP
  примитивы; `2dbc887` keystore + виртуальный IPv6 netif; `bc1b1f4` TCP wire
  parser + опции; `9c8e4f1` кооперативный TCP client/server стек (свой userland
  TCP — будущая замена gVisor); `bd81fc4` контракт конфигурации
  Yggdrasil-совместимой; `4937c54` HJSON+JSON парсер; `7215b97` детерминированный
  Ed25519 из seed; `48eac30` загрузчик конфига; `2f91ba0` SOCKS5 + кооперативный
  event loop; `43c5b73` SOCKS5 CONNECT gateway; `f5e876f` UDP forwarding, DNS,
  CLI runtime.

## 2026-12-15 — Milestone 4 (сессии) и первое XP-развёртывание

- **15.12**: `b2242f5` Go-совместимые шифрованные сессии + интероп-тесты;
  `605025b` zero-length шифрованные payload'ы; `c0817e7`/`1948140` one-hop Go
  Core IPv6 UDP round trip; `6f1731d` standalone YggStack TCP bridge wrapper;
  `220d4ef` фикс фрейминга C-сессий; `fed0833` split yggstack-c gateway + CLI.
- **15.12–16.12 (XP-развёртывание)**: yggstack-c.exe доставлен на XP-VM
  (192.168.3.181), служба yggstackd через cygrunsrv + watchdog.bat,
  freeSSHd :2288 (pubkey-файл `C:\Program Files\freeSSHd\Admin`, StrictModes no
  из-за junction /home), SSH-доступ из песочницы через Yggdril-туннель
  (адрес XP-ноды 200:122f:5d33:15ac:8b84:d392:edf9:3522, ключ f6e85166…).
  Аудит XP-совместимости: iw_os_win.c без Vista+ API, PE32 subsystem 4.0.
  Транспорты: 2224=LAN (независимый), 2227/2228 через демон. Источник:
  `/home/user/.arena/session-memory.md`, `/home/user/ИТОГИ-проекта.md` §2.

## 2026-12-16 — admin API, краш кучи (пойман и исправлен)

- **16.12 00:33**: `42e3283` Milestone 3b5: UDP forwards, pk.ygg/AAAA DNS,
  session INIT seq fix.
- **16.12 09:46–09:51**: `f1de3e8` Milestone admin-api: AdminListen для
  yggdrasilctl 0.5.15 — 11 из 14 команд; `a605d93` nodeinfo: build metadata при
  NodeInfoPrivacy=false (Go parity). Интероп `interop_admin_api.py` 34/0/4.
- **16.12 17:22–19:50**: `806f887` логирование request_stop; `3f4a11c`
  peerMonitor response-deadline (Milestone 4); `55e5ecf` release-цель Makefile
  (dist/, -Os -s).
- **16.12 (главное)**: найден и исправлен AV-краш демона 0xC0000005 каждые 5–9 мин.
  Метод: canary-обёртка кучи `yggheapwrap.c` (--wrap=malloc/free, 0xAB за блоком,
  кольцо операций в C:\yggtemp\heap.log) — оба free в iw_router_tick+618/+630,
  аллокация в iw_router_update (info_store). Причина: двойное освобождение
  iw_router_info в IW_RT_TIMEOUT (одна строка). Коммит `34b3c2c` (23:30).
  ≥30 мин без DAEMON-EXIT. Источник: ИТОГИ-проекта.md §3, §5.
- **16.12**: написан протокол `/home/user/ИТОГИ-проекта.md` (инфраструктура XP,
  жёсткие правила работы — см. rag/08-quirks.md).

## 2026-12-17 — контракт портирования, multicast, TLS 1.3

- **17.12 00:45–08:14**: `1d548b7` реальный сетевой soak service-forward на XP
  (гэпы M4 3+2); `3bf6659` host UDP endpoint (Core.ReadFrom); `79919a3`
  **создан контракт Go-референса** (docs/go-porting-contract.md + инвентарь API,
  decl-*.txt); `320f1d7` **TODO-сверка** (docs/porting-todo.md): 23[x]/5[~]/7[ ],
  дефолты RouterRefresh/Timeout приведены к Go (4/5 мин).
- **17.12 10:01–15:06**: `98923e5` multicast discovery + IPv6 TCP link transport
  (биконы [ff02::114]:9001, BLAKE2b-512-хэш, автодозвон); `66d0d18` **B7:
  собственный TLS 1.3 + tls://-транспорт пиринга (фаза 1)**; `a2d63bb`
  multicast в gateway, Go-совместимый tls:// autoping. ИТОГИ §6: живой прогон
  на XP — два узла нашли друг друга, up:true в обе стороны.

## 2026-12-23 — grandes закрытия: сервисный режим, TUN, апгрейд 0.5.16

- **23.12 14:27–16:06**: `b82698a` TLS 1.3 RFC8446 interop fixes (CCS skip,
  HkdfLabel, raw X25519, cert Name/EKU DER) + multicast ff02::114; `b5e5e77`
  убран дубль multicast start; `f20a0cc` чистка отладочной печати; `d5fa623`
  yggstack **Windows service mode** (SCM dispatcher, stop/shutdown, лог);
  `b35bbba` hardening сервисного режима (bounded abortable peer dialing,
  iw_socket_wrap_fd на Windows, graceful stop).
- **23.12 20:38–22:25**: `60ab024` **ICMPv6 echo responder (порт из gVisor
  netstack) + OpenVPN TAP-Windows TUN backend (B12 закрыт)** — живой пинг на XP
  4/4 в обе стороны; `756deb1` docs: контракт+todo (B12 закрыт); `96266d6`
  **ironwood: порт апстрим-фиксов 0712eccb..92de31e0 — апгрейд референса до
  yggdrasil 0.5.16 (F1–F7)**; `1f1d740` docs: F1–F7 done.
- **23.12 (по todo)**: закрыты также B7 (все транспорты, tls://?sni=),
  B9 (admin 11+3 debug_*), D1 (handshake 49 проверок), D2 (URI 57/57),
  D3 (HJSON 105/105 против hjson-go v4.7.1 — фикстуры tests/fixtures/hjson/).

## 2026-12-24 — QUIC, wintun, yggdrasilctl-c (закрытие контракта)

- **24.12 06:06–09:59**: `7569649` Porting task 11 (остатки контракта);
  `64b239a` **quic:// транспорт (RFC 9000/9001, совместим с quic-go v0.66.0)**;
  `9ec404f` docs: девиация quic:// закрыта.
- **24.12 12:43–13:44**: `c7a1716` QUIC loss recovery + ACK correctness
  (WinXP-verified; test_ygg_quic стабильно 0 fails); `39e4d0e` docs XP-верификация;
  `a934b2d` docs: пункт 2.11 контракта (yggdrasilctl) зафиксирован как НЕ
  портированный.
- **24.12 (C6)**: multi-hop SOCKS5 закрыт — `tests/interop_xp_socks5_multihop.bat`
  (+socks5get.c, interop_xp_socks5_multihop_conf.pl): эфемерная C-нода на XP
  через публичных пиров → SOCKS5 → -remote-tcp сервис демона, `==OK=10 of 10==`,
  баннер SSH-2.0-OpenSSH_7.3 (лог C:\yggtemp\b48.log). Попутно восстановлен
  service-forward yggstackd на XP.
- **24.12 (wintun, задача пользователя «Для Win7+ нужна реализация с
  wintun.dll…»)**: реализация TUN через wintun.dll 0.14.1 (src/ygg/wintun.c,
  include/yggdrasil/wintun.h, YGG_TUN_BACKEND=tap|wintun, CreateUnicastIpAddressEntry,
  local delivery в TUN), юнит test_wintun.c. Живой прогон №1 на DEV-PC вскрыл баг
  (гейт proto_pump_worker: node->tun!=NULL при wintun==NULL — входящие session-
  пакеты терялись; фикс расширенным гейтом). **Прогон №2 зелёный**: наш узел
  поднялся вместо Go-службы, та же идентичность (200:a7f4:…:4163), SSH через наш
  узел работает, ping 4/4 в обе стороны, admin API :9001 отвечает. Go-служба
  восстановлена (PID 2872). Коммиты: зеркало `065e0b4` (15:45), XP `bc21e41`.
  Отчёт: `/home/user/wintun-devpc/ОТЧЁТ-wintun-DEV-PC.md`, логи wtest_run2.log /
  node_out_run2.log. Бинарь DEV-PC: C:\yggtest\yggdrasil-c.exe 612998 Б.
- **24.12 (yggdrasilctl-c, задача пользователя «Портируй теперь yggdrasilctl go
  в yggdrasilctl-c»)**: полный порт cmd/yggdrasilctl 0.5.16 —
  src/yggdrasilctl/{ctlcore.c,main.c}, include/yggdrasil/ctlcore.h; юникод-таблицы
  как tablewriter v1.1.5, -json/-borders/-version, флаги в дуге Go flag (-h→RC0,
  `parse error`), wire байт-в-байт, свой ctl_inet_ntop для WinXP. Тесты:
  test_ygg_yggdrasilctl.c (95 проверок Linux / 94 Win, стаб-сервер POSIX fork +
  Win32 CreateThread; попутно выловлены и исправлены: дедлок стаб-теста,
  SIGSEGV от мутации argv, порядок чередования stdout/stderr в Usage,
  текст bool-ошибки) + tests/yggdrasilctl_live.sh — **51/0 байт-в-байт** против
  релизного Go yggdrasilctl 0.5.16. Прогоны: Linux (гейт зелёный), XP (exe
  200381 Б, юнит 94/0 в т.ч. без TEMP, live против yggstackd tcp://localhost:9001
  — все команды+ошибки), DEV-PC Win7 (юнит 94/0, live против Go-службы :9001,
  байтовая сверка с установленным yggdrasilctl.exe 0.5.15 — совпадение кроме
  строки версии). **Открытие**: официальный yggdrasilctl.exe 0.5.16 (Go 1.27.5,
  PE OSver=10.0) на WinXP/Win7 не запускается (Go 1.21+ требует Windows 10+);
  наш клиент работает на обоих — зафиксировано в контракте §2.11.
  Закрыты: Я-2.11 (чек-лист п.11 [x]), B14 [x]. Коммиты: зеркало `b2bfbc8`
  (17:28), XP `af25161`.
- **24.12 (сближение с оригиналом: yggstack без TUN + IfBackend)**: по
  директиве пользователя (опора на Go-исходники yggdrasil 0.5.16 /
  yggstack 1.0.7) изучены оригиналы: yggstack-go не создаёт TUN никогда,
  в ядре IfName none/dummy→без TUN, auto→«Yggdrasil» на Windows, Windows-
  бэкенд TUN только wintun, contrib/mobile — старт без TUN с IfName="none".
  Реализовано: (1) yggstack-c — TUN отключён всегда (`ygg_node_set_tun_disabled`,
  IfName игнорируется) — сборка пригодна для сред без TUN (Termux/Android);
  (2) yggdrasil-c — поле конфига `IfBackend: auto|wintun|tap` (C-расширение
  ради Windows XP; input-only, в выводе -genconf/-normaliseconf отсутствует —
  байт-совместимость с Go сохранена; приоритет: конфиг > YGG_TUN_BACKEND >
  auto). Юнит test_ygg_config 73/0 (+13); Linux: юниты зелёные, ctl live 51/0;
  XP живая матрица: yggstackd (IfName "Yggdrasil" в node.conf) — getTun=false,
  TAP свободен, SSH :2227 жив, автостарт после ребута работает; демон:
  IfBackend tap/auto→TUN up (auto на XP = TAP-fallback), wintun→«selected
  but unavailable» без TUN, IfName none→без TUN, конфиг главнее env.
  Особенность XP: открытие TAP-адаптера занимает ~60 с (не баг, учтено в
  тестах). Следствие: freeSSHd :2288, слушавший ygg-адрес ОС через TAP,
  через оверлей более недоступен — рабочий канал :2227 (remote-tcp) его
  заменяет. Коммит: XP `d03e54a`, зеркало — см. таблицу ниже.
- **24.12 (документация агента)**: собрана RAG-база docs/rag/ (11 файлов),
  WORKLOG.md (этот файл), AGENTS.md; синхронизированы свежие копии контрактов
  в docs/ репозитория.
- **25.12 — служба Windows + жизненный цикл TAP (директива пользователя:
  «аккуратно создавать TAP-интерфейс при старте и удалять при завершении»)**:
  изучен оригинал yggdrasil-go 0.5.16 (MSI ServiceInstall/ServiceControl,
  kardianos/minwinsvc, tun.Stop→WintunCloseAdapter — адаптер живёт только
  пока работает процесс); эталон создания/удаления TAP — OpenVPN tapctl
  (src/tapctl/tap.c). Реализовано: (A) `ygg_tuntap_create` — демон создаёт
  устройство TAP-Windows при старте (SetupAPI, на XP — через явный INF-путь
  из %windir%\INF, последовательность tapinstall), удаляет остаток прошлого
  запуска, ждёт имя соединения; `ygg_tuntap_close` удаляет ТОЛЬКО свой
  адаптер (DIF_REMOVE — как «Удалить» в диспетчере устройств); node.c —
  create вместо open; (B) main.c: запуск службой SCM
  (StartServiceCtrlDispatcherA/RegisterServiceCtrlHandlerExA,
  Stop/Shutdown→STOP_PENDING→корректная остановка→STOPPED, паритет
  minwinsvc), SetConsoleCtrlHandler, ключ -logto FILE|stdout; (C) Makefile
  -lsetupapi, tools/windows/install-service.bat (зеркало ServiceInstall
  MSI), docs/windows-service.md, обновлены rag/05,07,08 и контракт §2.9/§2.10.
  Живые прогоны на XP (25.12): консольный цикл create→gettun true→кадры
  IPv6→Ctrl-механика; жёсткое снятие→остаток удалён при следующем старте;
  служба YggdrasilC: sc start→RUNNING+адаптер создан→gettun true→sc stop→
  STOPPED→адаптер удалён из диспетчера устройств (ipconfig/реестр чисты),
  повторный цикл — повторяемо. Грабли XP: newdev.dll без DiInstallDevice,
  обязательный INF-путь (ошибка 87), имя соединения появляется не сразу,
  netsh-«призрак» после удаления, опасность ctrl-событий в ssh-сессии
  (подробно — rag/08-quirks.md). Коммиты: зеркало/XP — см. таблицу ниже.

---

## 2026-12-25 (вечер) — профили сети «Yggdrasil N» на DEV-PC: причина и фикс

- **Директива пользователя**: «Проверь почему на DEV-PC при каждом перезапуске службы
  Yggdrasil создаётся интерфейс со следующим номером "Yggdrasil X"… Как это можно
  исправить, чтобы всегда был один и тот же интерфейс? Может быть это стало из-за
  какого-то обновления Windows 7 (поищи в интернете этот вопрос)»; уточнение:
  «Нумеруется не интерфейс, а название сети. Каждый раз в реестре создаётся новый
  профиль».
- **Причина найдена и доказана**: известный баг wintun на Windows 7 — wintun.dll
  игнорирует запрошенный GUID (измерено: 3 разных NetCfgInstanceId на один GUID);
  каждый старт = новая «сеть» NLA = новый профиль «Yggdrasil N» в NetworkList\Profiles.
  Официально не чинится (Mullvad; yggdrasil-go PR #618 — «Yggrasil 8» на Win7). НЕ
  от обновлений Windows 7 (NLA так себя ведёт с 2009–2011; «стало» — после обновления
  wintun/DLL: новые версии удаляют адаптер). Подробно — docs/windows-service.md §5,
  rag/08-quirks.md.
- **Фикс**: (1) wintun.c — чистка устаревших профилей «<IfName> N»+сигнатур до создания
  адаптера и восстановление категории «Частная» после (чистая функция
  ygg_wintun_profile_name_matches + юнит-тесты; KEY_WOW64_64KEY для 32-битного
  бинаря на x64); (2) для Go-службы — tools/windows/cleanup-yggdrasil-profiles.ps1 +
  install-cleanup-task.bat (задание планировщика на SCM 7036). На DEV-PC: 33
  накопленных профиля удалены, 3 прогона нашего демона и перезапуски Go-службы с
  заданием — всегда один профиль «Yggdrasil»/«Частная» (NLM: name=[Yggdrasil] cat=1).
- **Канал**: оверлейный ssh к DEV-PC умирал при каждом останове службы (он шёл через
  неё) — эксперименты велись через проброс `ssh -p 2227 -L …:192.168.3.180:22` через
  XP (LAN, по дирекции «Подключись … через DEV-PC по локальной сети» — симметрично).
- **Попутно**: ironwood test_pmon стабильно флакит (2/10) и падает на чистом HEAD —
  давняя проблема, к правке отношения не имеет (зафиксировано).

## 2026-12-25 — разработка переехала на DEV-PC, 64-битная сборка

- Основное дерево разработки перенесено с Windows XP на DEV-PC:
  `C:\yggdrasil-c` (клон бандла HEAD `05bebaa`), старый каталог сохранён рядом
  как `C:\yggdrasil-c.pre-x64`. На DEV-PC поставлен w64devkit-x64 2.12.1
  (`C:\w64devkit-x64`, multilib, добавлен в user PATH); Git уже был (`C:\Git`).
- Makefile получил переключатель `WIN64=1` (в обоих Makefile): 64 бит —
  `-m64 -D_WIN32_WINNT=0x0601`, по умолчанию прежние `-m32 -D_WIN32_WINNT=0x0501`.
  Сборка: `tools\windows\build64.bat`. Windows XP после переноса выключена.
- 64-битный демон больше не нуждается в helper'е для пина адаптера: на родной
  битности SetupDi-свойства работают, `wintun_pin_adapter` ставит
  `DEVPKEY_Wintun_OwningProcess` напрямую; 32-битная ветка по-прежнему спавнит
  `wintunpin64.exe`. Документация: windows-service.md §5 (правка) и §6 (DEV-PC).

## Сводка коммитов по дням (зеркало /home/user/yggrepo, ветка master)

| Дата | Коммиты |
|---|---|
| 12-09 | 1142128, 6529349, ba5d3be, b5a0d76, 629ad06, 1cab676, d4025ee |
| 12-10 | 5951a8a, 134072b, 2dbc887, bc1b1f4, 9c8e4f1, bd81fc4, 4937c54, 7215b97, 48eac30, 2f91ba0, 43c5b73, f5e876f |
| 12-15 | b2242f5, 605025b, c0817e7, 1948140, 6f1731d, 220d4ef, fed0833 |
| 12-16 | 42e3283, f1de3e8, a605d93, 806f887, 3f4a11c, 55e5ecf, 34b3c2c |
| 12-17 | 1d548b7, 3bf6659, 79919a3, 320f1d7, 98923e5, 66d0d18, a2d63bb |
| 12-23 | b82698a, b5e5e77, f20a0cc, d5fa623, b35bbba, 60ab024, 756deb1, 96266d6, 1f1d740 |
| 12-24 | 7569649, 64b239a, 9ec404f, c7a1716, 39e4d0e, a934b2d, 065e0b4, b2bfbc8 |
| 12-25 | 2834cd5 (служба+TAP lifecycle), fcd1af5 (NLA profile hygiene), 698b73a (KEY_WOW64_64KEY), <docs> |

XP-ветка `C:\yggdrasil-c` повторяет ту же историю до `1f1d740` включительно,
затем собственные вершины: `e6fa367`, `78bc989`, `7dce016`, `3b08e28`,
`30a6bcb`, `bc21e41` (wintun, текст латиницей), `af25161` (yggdrasilctl-c).
При работе сверять обе ветки (`git log --oneline`).

## Что осталось (см. rag/05-status.md)

Единственный незакрытый пункт контракта — **A12 signed** (не используется в
yggdrasil, опционально). Девиации B4/C1/E3 — осознанные, задокументированы.
