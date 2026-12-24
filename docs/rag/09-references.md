# 09. Референсы и эталоны (где лежат, как восстановить)

Обновлено: 2026-12-24. Источники: /tmp песочницы, контракт, релизы.

## Эталонные Go-исходники

| Путь | Что это | Как восстановить |
|---|---|---|
| `/tmp/yggfull` | yggdrasil-go v0.5.16-1-g4c43033; `cmd/yggdrasilctl/{main.go,cmd_line_env.go}` — эталонный исходник админ-клиента | клон github.com/yggdrasil-network/yggdrasil-go, тег v0.5.16 |
| `/tmp/ironwood-go` | ironwood (референс маршрутизации) | клон github.com/Arceliar/ironwood (0712eccb) |
| `/tmp/hjson-go` | hjson-go v4.7.1 (эталон HJSON-парсера, фикстуры D3) | клон github.com/hjson/hjson-go/v4 |
| `/tmp/msquic-ref` | **эталон QUIC — msquic** (прямое указание пользователя) | клон github.com/microsoft/msquic |
| `/tmp/gonode*` | собранные Go-ноды (интероп-стенды) | сборка из /tmp/yggfull |

## Релизные бинари-эталоны 0.5.16

- `/tmp/ygg0516ext/usr/bin/{yggdrasil,yggdrasilctl}` — релизные Linux amd64 из
  `yggdrasil-0.5.16-amd64.deb`. Восстановление: `curl -sL -o /tmp/ygg.deb
  https://github.com/yggdrasil-network/yggdrasil-go/releases/download/v0.5.16/yggdrasil-0.5.16-amd64.deb`
  + `dpkg-deb -x /tmp/ygg.deb /tmp/ygg0516ext`.
- `/tmp/ctlref/` — снятые байтовые эталоны вывода релизного yggdrasilctl 0.5.16
  (list, getself, gettun, gettree, getpaths, getsessions, getmulticastinterfaces,
  getnodeinfo, -json и -borders=false варианты, version, help_stdout 457 Б,
  help_stderr 359 Б, err_*.txt). Это ЭТАЛОН для сверки форматтеров/таблиц/ошибок.
- `/tmp/ctlmy/` — мои (C) выводы при сверках.
- Windows-эталон: MSI `yggdrasil-0.5.16-x64.msi` (sha256 ed3f2cbf…, 7 835 648 Б,
  скачивался в /tmp) — в релизе 0.5.16 Windows-ассеты ТОЛЬКО .msi. Уже
  распакован на DEV-PC в `C:\yggtest\ygg0516ext\PFiles\Yggdrasil\` (msiexec /a);
  **но exe 0.5.16 на Win7 не запускается (см. 08-quirks.md)** — для Windows-сверок
  используется `C:\Program Files\Yggdrasil\yggdrasilctl.exe` 0.5.15.
- Go-типы ответов admin API v0.5.16: json-теги `#Key Results` контракта; в
  admin.go: `if !req.KeepAlive { break }` — сервер закрывает соединение после
  ответа.

## Стендовые конфиги

- `/tmp/cnode/cnode.conf` — конфиг живой C-ноды стенда, admin 127.0.0.1:19500.
- `/tmp/yggstack/` — arena.conf общего транспорта, devpc-ctl (ControlMaster),
  yggstack.log.
- `C:\yggstack\node.conf` — конфиг службы yggstackd на XP.

## Исторические отчёты (в /home/user)

- `ИТОГИ-проекта.md` — протокол 16–17.12.2026 (краш кучи, инфраструктура XP,
  правила работы).
- `wintun-devpc/ОТЧЁТ-wintun-DEV-PC.md` — закрытие задачи wintun 24.12.2026 +
  логи прогонов (`wtest_run2.log`, `node_out_run2.log`).
- `README-win7.md` — патченная Go-сборка 0.5.15 для Win7 (XTLS/go-win7).
- `.arena/session-memory.md` — слепок памяти арены (устаревший, от 16.12).
