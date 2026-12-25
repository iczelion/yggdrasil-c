# AGENTS.md — вход в курс дела для ИИ-агента (проект yggdrasil-c)

Этот файл — точка входа для любого нового ИИ-агента (или человека), который
начинает работу с проектом в этом рабочем пространстве. Прочитай его целиком,
затем действуй по разделу «Быстрый старт».

Обновлено: 2026-12-24 (после закрытия Я-2.11/B14).

## 1. Что за проект

**yggdrasil-c** — перенос сетевого оверлея Yggdrasil (Go 0.5.16) на чистый C23
с полной совместимостью на wire-уровне. Состав: ядро ноды `yggdrasil-c`,
гейтвей `yggstack-c` (свой userland TCP/SOCKS5/DNS вместо gVisor), админ-клиент
`yggdrasilctl-c`. Целевые платформы: Linux, **Windows XP** (обязательная
минимальная), Windows 7+ (TUN через wintun.dll). Подробно:
`docs/rag/01-project-overview.md`.

## 2. Где что лежит (карта рабочего пространства)

| Путь | Что |
|---|---|
| `/home/user/AGENTS.md` | этот файл (корень песочницы — место старта агента) |
| `/home/user/yggrepo/` | git-зеркало репозитория (master); внутри `AGENTS.md`-копия, `docs/rag/` — RAG-база, `docs/WORKLOG.md` — хронология |
| `/home/user/yggrepo/docs/go-porting-contract.md` | **контракт портирования** (И-*/Я-*/С-*) |
| `/home/user/yggrepo/docs/porting-todo.md` | TODO-чек-лист портирования (A…F) |
| `/home/user/go-porting-contract.md`, `/home/user/porting-todo.md` | рабочие копии контрактов (могут быть новее репозиторных — сверять diff, см. §4) |
| `/home/user/*.sh` | скрипты связи: `xp-connect.sh`, `devpc-connect.sh`, `yggdrasil-connect.sh`, `xp2228.sh`, `xp2288.sh` |
| `/home/user/ИТОГИ-проекта.md`, `/home/user/wintun-devpc/ОТЧЁТ-wintun-DEV-PC.md`, `/home/user/README-win7.md` | исторические отчёты |
| `~/.ssh/` | ключи: `id_rsa_xp` (XP), `id_rsa_2288` (freeSSHd XP), `id_ed25519_ygg` (DEV-PC) |
| `/tmp/` | живые референсы и стенд: `/tmp/yggfull` (Go-исходники 0.5.16), `/tmp/ygg0516ext` (релизные бинари), `/tmp/ctlref` (байтовые эталоны), `/tmp/cnode` (стенд, admin :19500), `/tmp/msquic-ref` (эталон QUIC) — /tmp может очищаться, восстановление описано в `docs/rag/09-references.md` |
| DEV-PC `C:\yggdrasil-c` | главное рабочее дерево (с 2026-12-25; XP выведена и выключена): git `C:\Git\bin\git.exe`, x64-кит `C:\w64devkit-x64`, 64-битная сборка — `tools\windows\build64.bat` |
| DEV-PC `C:\yggtest` | живые прогоны на Win7, Go-служба Yggdrasil :9001, 64-битный C-демон |

## 3. RAG-база и Work-Log

- **RAG-база проекта: `yggrepo/docs/rag/`** (11 файлов, начинай с
  `00-INDEX.md`). Это сжатая выжимка всех знаний: обзор, архитектура, карта
  репо, контракты, статус, сборка/тесты, окружения, грабли, референсы, admin API.
  Каждый файл самодостаточен и пригоден для RAG-индексации.
- **Work-Log: `yggrepo/docs/WORKLOG.md`** — восстановленная хронология проекта
  по git-коммитам (зеркало + XP), логам и батникам: от старта 08–09.12.2026
  (Go-референс для Win7, ironwood milestone 1) до закрытия yggdrasilctl-c
  24.12.2026. Читай его, чтобы понять, как проект пришёл к текущему состоянию
  и какие решения/уроки были приняты.

## 4. Контракты — главный закон проекта

Проект живёт по двум документам-контрактам (лежат в `yggrepo/docs/`, рабочие
копии в `/home/user/`):

1. **`go-porting-contract.md`** — что именно C-реализация обязана повторять из
   Go (нумерация пунктов И-*, Я-*, С-*; статусы [OK]/[Ч]/[Н]; в конце —
   сводный чек-лист из 11 пунктов).
2. **`porting-todo.md`** — чек-лист закрытия пунктов (секции A…F; статусы
   [x]/[~]/[ ]; итог **[x] 31, [~] 3, [ ] 1** на 2026-12-24).

**Стоящие правила процесса (прямые указания пользователя, нарушать НЕЛЬЗЯ):**

- Каждый пункт контракта закрывается **тестом + коммитом на XP**. Не закрывать
  пункты без фактического выполнения.
- **Сверять план с реальным кодом**, а не с памятью и доками.
- Эталон QUIC — **msquic** (`/tmp/msquic-ref`); эталон поведения yggdrasilctl —
  официальный релиз `yggdrasilctl` 0.5.16.
- Формат конфига = NodeConfig yggdrasil (JSON/HJSON) — это контракт
  совместимости; имена admin-обработчиков и полей JSON неизменяемы.
- Любое отклонение от Go-поведения — только с пометкой в `docs/*-compatibility.md`.
- Правки CRLF-файлов (.c/.h/.md контрактов) — только python `newline=''`;
  regex-очистка многострочного C-кода ЗАПРЕЩЕНА.
- После правки контрактов синхронизировать копии: `/home/user/*.md` ↔
  `yggrepo/docs/*.md` (cp) + коммит в зеркало и на XP.

Полный разбор: `docs/rag/04-contracts.md`. Текущий статус и остатки:
`docs/rag/05-status.md` (открыт только A12 signed — опционально; девиации
B4/C1/E3 задокументированы).

## 5. Быстрый старт нового агента

1. Прочитай `docs/rag/00-INDEX.md` → `04-contracts.md` → `05-status.md` →
   `08-quirks.md` (грабли — до первой команды!).
2. Проверь состояние: `cd /home/user/yggrepo && git log --oneline -3 &&
   git status --short` и сравни с `docs/WORKLOG.md` (если git впереди доков —
   допиши Work-Log).
3. Прогони гейт (ритуал из `docs/rag/06-build-and-test.md`):
   `./test_ygg_yggdrasilctl` (95/95), `tests/yggdrasilctl_live.sh …` (51/0),
   плюс hjson/addr/admin/multicast/quic юниты. Не забудь `chmod +x` бинарям.
4. Дальше действуй по запросу пользователя, соблюдая §4. Инфраструктура связи —
   `docs/rag/07-environments.md`; референсы и эталоны — `docs/rag/09-references.md`.

## 6. Ключевые факты, которые чаще всего нужны

- Стенд песочницы: C-нода admin `127.0.0.1:19500` (живая, конфиг
  `/tmp/cnode/cnode.conf`); `/tmp/cnode.sock` — ПИРИНГОВЫЙ, не admin.
- XP: ssh `-p 2227 -i ~/.ssh/id_rsa_xp -o HostKeyAlgorithms=+ssh-rsa
  -o PubkeyAcceptedAlgorithms=+ssh-rsa -o IdentitiesOnly=yes -o ControlPath=none
  Admin@127.0.0.1 < file.bat` (bat строго CRLF; TEMP=`C:\yggtemp` для сборок).
- DEV-PC: `./devpc-connect.sh --run 'cmd'`; долгие bat — через schtasks;
  **не делать `taskkill /im cmd.exe`** — убьёт собственный ssh-сеанс.
- Go `yggdrasilctl.exe` 0.5.16 (PE OSver=10.0) на WinXP/Win7 не запускается —
  для Windows-сверок брать установленный 0.5.15 или Linux-эталон.
- Untracked-мусор в репо НЕ коммитить (probe_admin_*, yggheapwrap.c, бинари).
- Общение с пользователем — по-русски; отчёты писать по существу, с фактами
  прогонов (кто/где/сколько passed/failed).
