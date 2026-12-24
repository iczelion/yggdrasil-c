# 01. Обзор проекта

Обновлено: 2026-12-24. Источники: README.md, go-porting-contract.md, WORKLOG.md.

## Цель

Портирование сетевого оверлея **Yggdrasil** (Go) на чистый C23 с опорой на
контракт поведения Go-реализации. Эталоны:

- **yggdrasil-go v0.5.16** (тег `acedffb`; до 2026-12-23 референсом был 0.5.15 —
  выполнен апгрейд F1–F7, коммит `96266d6`);
- **ironwood** (github.com/Arceliar/ironwood, версия из go.mod yggdrasil-go:
  v0.0.0-20261023231900-0712eccbb962) — маршрутизация (DHT/rouта);
- **yggstack-go 1.0.7** (github.com/yggdrasil-network/yggstack) — гейтвей
  TCP/UDP/SOCKS поверх оверлея.

Контракт фиксирует ПОВЕДЕНИЕ официального релиза `yggdrasil` 0.5.16
(дефолты релиза задаются ldflags и отличаются от дефолтов исходников —
релиз важнее исходников).

## Бинари C-порта

| Бинарь | Назначение |
|---|---|
| `yggdrasil-c` | ядро ноды (пиры, сессии, роутинг, admin API, TUN/TAP/wintun), CLI демона `-genconf/-json/-c/--config/-host-udp` |
| `yggstack-c` | гейтвей: ядро + собственный userland IPv6/TCP-стек + SOCKS5 + DNS + TCP/UDP-форварды (замена gVisor netstack из yggstack-go) |
| `yggdrasilctl-c` | админ-клиент админ-сокета, полный CLI-контракт Go `yggdrasilctl` 0.5.16 (закрыт 2026-12-24) |

## Платформы

- **Linux** (песочница сборки/тестирования, gcc);
- **Windows XP** (MinGW w64devkit, `-D_WIN32_WINNT=0x0501 -m32`) — целевая
  минимальная платформа, обязана работать;
- **Windows 7+** (DEV-PC x64): TUN через **wintun.dll** (реализовано 2026-12-24),
  TAP-Windows (OpenVPN NDIS5) как альтернатива на XP.

## Ключевые свойства порта

- Компактный переносимый C23, минимум зависимостей; платформенный код за
  OS-guard'ами (`_WIN32`).
- Совместимость на wire-уровне: ironwood wire, Yggdrasil handshake/сессии
  (NaCl box + ratchet), admin JSON, конфиг NodeConfig (JSON/HJSON) — сверенные
  байт-в-байт с Go.
- Свой TLS 1.3 (RFC 8446), свой QUIC v1 (совместим с quic-go v0.66.0).
- Каждый пункт контракта закрывается ТЕСТОМ + КОММИТОМ (см. `04-contracts.md`).

## Инфраструктура разработки (кратко, детали — 07-environments.md)

- Linux-песочница Arena: зеркало репо `/home/user/yggrepo`, живой стенд
  (C-нода, yggstack), референсы в `/tmp`.
- XP-VM (Windows XP SP3 x86) — `C:\yggdrasil-c`, свой git, служба `yggstackd`,
  SSH через оверлей/форварды.
- DEV-PC (Windows 7 SP1 x64, 192.168.3.180) — `C:\yggtest`, Go-служба Yggdrasil
  (поднята из MSI 0.5.15; сам Go-релиз 0.5.16 на Win7 не запускается — PE
  OSver=10.0), живые интеграционные прогоны.
