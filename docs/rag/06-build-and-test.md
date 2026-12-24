# 06. Сборка и тесты

Обновлено: 2026-12-24. Источники: Makefile, прогоны гейта 2026-12-24.

## Linux-песочница (основной гейт)

Каталог: `/home/user/yggrepo`. Компилятор `gcc` (mingw32-make в песочнице НЕТ —
собирать напрямую gcc). **Важно: у собранных бинарей слетает бит +x** — лечить
`chmod +x test_* yggdrasilctl-c yggdrasil-c` перед запуском.

```bash
cd /home/user/yggrepo
# юнит-тесты (ожидаемый результат после двоеточия):
./test_ygg_hjson        # hjson_checks=55 hjson_fails=0
./test_ygg_addr         # checks=94 fails=0
./test_ygg_admin        # test_admin: 51 checks, 0 failures
./test_ygg_multicast    # 59 checks passed
./test_ygg_quic         # ~100 checks, 0 failures (число плавает от условий)
./test_ygg_yggdrasilctl # all checks passed (95)
# прочие юниты (test_config, test_dns, test_event_loop, test_icmp6, test_ip6,
# test_keyseed, test_link_*, test_netif, test_peer_*, test_session_crypto,
# test_socks5*, test_tcp_*, test_tuntap, test_wintun, ironwood/test_*)
make yggdrasil-c yggstack-c yggdrasilctl-c   # сборка бинарей
```

Примечания по сборке в песочнице:
- `node.c` чистым `-std=c23` не собирается — использовать `-std=gnu23` для
  ядра (Makefile это учитывает); для yggdrasilctl достаточно c23.
- glob `src/ygg/*.c` захватывает чужой untracked `src/ygg/yggheapwrap.c`
  (тянет windows.h) — собирать по спискам Makefile, не glob'ом.

## Живые скрипты (нужен работающий стенд, см. 07-environments.md)

```bash
# байтовая сверка yggdrasilctl-c с релизным Go yggdrasilctl 0.5.16:
tests/yggdrasilctl_live.sh ./yggdrasilctl-c \
    /tmp/ygg0516ext/usr/bin/yggdrasilctl tcp://127.0.0.1:19500
# ожидание: "yggdrasilctl_live: 51 passed, 0 failed" (коды выхода и потоки раздельные)
```

Интероп-скрипты (tests/interop_*.py) — C↔Go сессии, форварды, socks5; XP-батники
(tests/interop_xp_*.bat) — service-forward, socks5-multihop (см. porting-todo.md
C6). Запускать по сценарию из соответствующего пункта todo.

## Сборка на XP (MinGW w64devkit, cmd.exe)

```bat
cd C:\yggdrasil-c
set TEMP=C:\yggtemp
set TMP=C:\yggtemp
mingw32-make yggdrasilctl-c.exe test_ygg_yggdrasilctl.exe
```
- **TEMP обязателен** (иначе «Cannot create temporary file in C:\Documents and
  Settings\Admin\»).
- MinGW-нюансы: свой `ctl_inet_ntop` (в ws2tcpip.h при `_WIN32_WINNT=0x0501` нет
  inet_ntop); `InitializeUnicastIpAddressEntry` в XP нет → memset; yggdrasilctl-c
  ~200 КБ, PE32.
- Проверка на XP: `test_ygg_yggdrasilctl.exe` (94 проверки; работает БЕЗ TEMP —
  Win32-ветка стаба использует обычные файлы, не tmpfile()).

## Что считается «гейт зелёным» (ритуал закрытия пункта)

1. Юнит-тесты пункта зелёные на Linux.
2. Живая/байтовая сверка с Go-эталоном (если пункт про поведение).
3. Сборка и прогон на XP (для платформенных пунктов).
4. Коммит в зеркало + на XP; обновление go-porting-contract.md/porting-todo.md
   (см. 04-contracts.md).
