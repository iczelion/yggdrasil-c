# 05. Текущий статус портирования (сводка)

Обновлено: 2026-12-24. Источник: docs/porting-todo.md (итог), git log, WORKLOG.md.

Итог по porting-todo.md: **[x] 31, [~] 3, [ ] 1**.

## Закрыто [x] — основные вехи

- **ironwood A1–A11** — типы, PacketConn, дефолты (сверено с Go 7/7), wire,
  peers+peerMonitor, router, pathfinder, bloomfilter, packetqueue, traffic,
  encrypted-сессии (NaCl box, ratchet, GroupPassword).
- **yggdrasil core B1–B13** — Core API, admin (11 команд + 3 debug_*), конфиг
  (JSON/HJSON, фикстуры), TCP+URI, **TLS 1.3 и все транспорты** (tcp/tls/unix/
  socks/sockstls/ws/wss; B7 закрыт 2026-12-23), handshake (123 байта), address/
  ipv6rwc, multicast ([ff02::114]:9001), **TUN** (B12: TAP-Windows 2026-12-23;
  wintun.dll для Win7+ 2026-12-24), CLI демона.
- **yggstack C2–C6** — маппинги, резолвер (pk.ygg/AAAA), прокси, CLI/UDPSession,
  multi-hop SOCKS5 (C6 закрыт 2026-12-24, live 10/10 на XP через публичных пиров).
- **D1–D3** — негативные кейсы handshake (49), URI-тесты (57/57), HJSON-конформность
  (105/105 против hjson-go v4.7.1).
- **F1–F7** — апгрейд порта yggdrasil 0.5.15 → **0.5.16** (2026-12-23, `96266d6`).
- **QUIC-транспорт** — quic:// dial/listen, RFC 9000/9001, совместимость с
  quic-go v0.66.0, XP-верифицирован (2026-12-24, `64b239a`+`c7a1716`).
- **wintun для Win7+** — TUN через wintun.dll 0.14.1, живой прогон на DEV-PC
  зелёный (2026-12-24, `065e0b4` зеркало / `bc21e41` XP).
- **Я-2.11 / B14 — yggdrasilctl-c (админ-клиент)** — ЗАКРЫТ 2026-12-24
  (`b2bfbc8` зеркало / `af25161` XP): полный CLI-контракт 0.5.16, юнит 95/94,
  live-сверка с релизом 0.5.16 — 51/0 байт-в-байт, прогоны Linux/XP/Win7.
- **Сближение с оригиналом: yggstack без TUN + IfBackend (B12a)** — ВЫПОЛНЕНО
  2026-12-24 (XP `d03e54a`): yggstack-c не создаёт TUN никогда (паритет
  yggstack-go 1.0.7; Termux/Android-совместимость), yggdrasil-c — конфиг-
  переключатель `IfBackend: auto|wintun|tap` (C-расширение ради XP,
  input-only; вывод genconf байт-совместим с Go). Живая матрица на XP зелёная,
  test_ygg_config 73/0 (+13).
- **Служба Windows + жизненный цикл TAP (B15)** — ВЫПОЛНЕНО 2026-12-25
  (XP, живые прогоны зелёные): yggdrasil-c работает службой Windows
  (StartServiceCtrlDispatcherA, Stop/Shutdown → корректная остановка, паритет
  minwinsvc/yggdrasil-go 0.5.16), `-logto FILE|stdout`, установка службы —
  `tools/windows/install-service.bat` (зеркало ServiceInstall MSI), TAP-адаптер
  создаётся при старте и удаляется из диспетчера устройств при завершении
  (паритет wintun CreateAdapter/CloseAdapter). См. docs/windows-service.md.

## Девиации [~] (осознанные, задокументированы)

1. **B4** — фиксированная таблица `admin_commands[]` вместо динамической
   регистрации обработчиков (на wire не влияет).
2. **C1** — свой userland TCP (`tcp_stack.c`/`tcp_wire.c`) вместо gVisor netstack
   (осознанная, постоянная; эхо ICMPv6 из gVisor портировано).
3. **E3** — наблюдение за флаком `test_admin` (getNodeInfo гонка под нагрузкой
   гейта; одиночно стабильно 51/51).

## Не сделано [ ]

- **A12. signed** (И-1.4) — в yggdrasil не используется, опционально, низкий
  приоритет. Единственный открытый пункт.

## Недавние задачи пользователя (выполнены, отчёты отправлены)

1. wintun.dll для Win7+ — ВЫПОЛНЕНО 2026-12-24, отчёт отправлен
   (`/home/user/wintun-devpc/ОТЧЁТ-wintun-DEV-PC.md`).
2. «Портируй yggdrasilctl go в yggdrasilctl-c» — ВЫПОЛНЕНО 2026-12-24, отчёт
   отправлен. Зафиксировано в контракте: официальный Go `yggdrasilctl.exe`
   0.5.16 для Windows НЕ запускается на WinXP/Win7 (Go 1.27.5, PE OSver=10.0);
   наш `yggdrasilctl-c.exe` работает на обоих.

## Известные остатки инфраструктуры (не блокеры)

- DEV-PC: firewall-правила SSH-XP-LAN/YGG-TEST-*, задача schtasks yggwtest2,
  файл STOP_NOW — от wintun-прогонов (вопрос пользователю задан, ответа нет).
- XP: зомби-cygrunsrv, Schedule-служба иногда лежит (`sc start Schedule`).
- `/tmp` песочницы может очищаться между сессиями — референсы восстановимы
  (см. 09-references.md).
