# 08. Грабли и уроки (прочитать ДО первой команды)

Обновлено: 2026-12-24. Источники: ИТОГИ-проекта.md §4, ОТЧЁТ-wintun-DEV-PC.md,
накопленный опыт сессий 2026-12-09…24.

## Код и сборка

- **CRLF в .c/.h/.md контракта** — файлы в CRLF; патчить ТОЛЬКО python с
  `newline=''`, иначе ломаются окончания. `tests/*.sh` — LF.
- **Regex-очистка многострочных C-выражений ЗАПРЕЩЕНА** (уничтожала код):
  точечные байтовые замены по сверенному repr, всегда assert count.
- Сборка на XP падает без TEMP → всегда `set TEMP=C:\yggtemp` + `set TMP=…`.
- MinGW/WinXP (`_WIN32_WINNT=0x0501`): нет inet_ntop (написан свой
  ctl_inet_ntop), нет InitializeUnicastIpAddressEntry (→memset), MSVCRT qsort
  UB виснет, у тестов нельзя полагаться на tmpfile() без TEMP (использовать
  обычные файлы в cwd).
- Сборка в песочнице: mingw32-make нет — напрямую gcc; `-std=gnu23` для ядра
  (node.c), чистый c23 для yggdrasilctl; без `_POSIX_C_SOURCE 200809L` не
  объявлены addrinfo/open_memstream; glob `src/ygg/*.c` затягивает чужой
  yggheapwrap.c — собирать по спискам Makefile.
- У собранных в песочнице бинарей слетает +x → chmod +x.
- open_memstream — только с локальными size_t (не `&(size_t){0}`); setvbuf
  _IONBF только для реальных stdout/stderr (open_memstream в тестах не трогать).
- В MSVCRT fprintf(NULL) падает — проверять возврат fopen/tmpfile.
- Makefile-подстроки матчатся внутри других целей — править полной строкой.

## Ошибки поведения Go (сверено с релизом 0.5.16)

- Go os.Stdout/Stderr НЕбуферизованы; flag.Usage чередует Fprintf(stderr) и
  Println(stdout) в своём порядке — для байтового совпадения 2>&1 нужны
  небуферизованные потоки и точный порядок в Usage.
- `-h/-help/--h/--help` → Usage БЕЗ строки ошибки, RC=0; неизвестный флаг →
  `flag provided but not defined: -foo` + Usage + RC=2; `-endpoint` без
  значения → `flag needs an argument: -endpoint`; невалидный bool →
  `invalid boolean value "X" for -json: parse error` (именно `parse error`,
  НЕ strconv.ParseBool-обёртка!). Пустой запуск → Usage + RC=0.
- Правило схемы URL Go: начало [a-zA-Z], далее [a-zA-Z0-9+.-]*, затем ':'
  БЕЗ `//` (lowercased). `localhost:19500`, `foo`, `//host/x` → `Unknown
  protocol or malformed address - check your endpoint` + `Fatal error:
  protocol not supported` RC=1. `tcp:19500`/`tcp://` → `Connecting to TCP
  socket ` + `Fatal error: dial tcp: missing address` RC=1. Nil-pointer
  panic ТОЛЬКО без схемы И с ':' в первом сегменте (`127.0.0.1:19500`) —
  строка контракта «не-URL → TCP-адрес» НЕВЕРНА, воспроизводить релиз.
- Go url.Parse ПАРСИТ host из `//authority` без схемы — воспроизведено.
- Справка yggdrasilctl разделена между stdout (Options…Examples, 457 Б) и
  stderr (ошибка+Usage+defaults, 359 Б) — при сверке снимать потоки раздельно.
- `$?` после `| head` меряет RC head — RC мерить без конвейера.

## Связь и инструменты

- **ssh к XP (:2227/:2228) — cmd.exe, кавычки съедаются двойным шеллом** —
  рабочий приём: `ssh … Admin@127.0.0.1 < file.bat` (printf с \r\n!,
  CP866→iconv). bat с LF молча не выполниться — писать printf с \r\n.
- **Долгие ssh рвутся** — bat + лог в файл; на DEV-PC долгие bat — только
  schtasks /create+/run.
- **taskkill /im cmd.exe на DEV-PC убивает собственный ssh-сеанс!** (оболочка
  ssh — cmd.exe). Не делать.
- Сборка Go-бинарей в песочнице OOM (2GB) — не пытаться.
- JuiceFS (файловая система песочницы) может кратковременно «не видеть»
  существующий файл (python FileNotFoundError и ls «No such file», при этом
  gcc файл компилирует) — лечение: повтор, абсолютные пути. Дважды ловил
  «пропажу» tests/test_ygg_yggdrasilctl.c (один раз файл реально существовал
  под старым 19-символьным именем test_yggdrasilctl.c — переименовывать!).
- `$?`, переменные bash, nohup/& — не переживают вызов bash-инструмента;
  фоновые сервисы — через start_process; long-running bat — не через ssh.
- fetch_page raw.githubusercontent.com падает — curl -sL работает.
- grep-фильтр git log на XP по "master" ничего не ловит — findstr по хешу.
- unix2dos/PowerShell/python/inet_pton/ping6 на XP нет — admin JSON;
  sh.exe msysgit не парсит `()` в echo — весь текст в двойные кавычки.
- `/tmp/cnode.sock` — пиринговый адрес, НЕ admin; отвечает мусором — ценен как
  негативный эталон JSON-декодера.

## Go-релиз yggdrasilctl 0.5.16 и старые Windows

- Официальный `yggdrasilctl.exe` 0.5.16 собран Go 1.27.5, PE OSver=10.0 —
  на WinXP/Win7 НЕ запускается (висит/отвергается). Go 1.21+ официально
  требует Windows 10+.
- 0.5.15 на DEV-PC работает (PE OSver=6.0) — годится как Windows-эталон с
  поправкой на строку версии.
- Наш yggdrasilctl-c.exe (MinGW, _WIN32_WINNT=0x0501) работает на XP и Win7 —
  зафиксировать это в отчётах как преимущество.

## Тестовые ловушки

- Ожидания геометрии таблиц «на глаз» были неверны дважды — брать из
  фактического эталонного вывода.
- Дедлок стаб-теста (pipe-захват): parent делал read(pfd[0]) ДО
  run_client_capture → переставить порядок.
- Тестовые узлы на XP конкурируют с админ-сокетом демона на :9001
  (SO_REUSEADDR) — проверки вести на свободных портах.
- В getPeers поле "remote"; в gettree — живая колонка Sequence (нормализовать
  при сравнении); в getsessions — живые RX/TX/Uptime.
- ironwood test_pmon падает под нагрузкой гейта и на HEAD — флак, не регрессия.
- Количество проверок test_ygg_quic плавает (99–120) от условий — важно 0 fails.

## Окончания строк в зеркале /home/user/yggrepo (важно!)

- Окончания НЕОДНОРОДНЫ: `config.h`, `config.c`, `test_config.c` — **LF**;
  `node.h`, `node.c`, `yggstack.c`, `go-porting-contract.md`, `porting-todo.md`
  — **CRLF**; rag/* и большинство docs/*.md — LF. Правило: патчить python
  `newline=''`, НЕ меняя существующие окончания (сверять `git show HEAD:<f> | file -`).
  Массовая конвертация ломает весь git diff (урок 2026-12-24).
- На XP: цель mingw32-make для стека — `yggstack-c` БЕЗ `.exe` (итоговый файл
  `yggstack-c.exe` создаётся суффиксным правилом), а демон — `yggdrasil-c.exe`
  С `.exe`. `mingw32-make yggstack-c.exe` отвечает «Nothing to be done» и
  НИЧЕГО не пересобирает — проверять дату/размер exe.
- scp на XP может «недолить» часть файлов без ошибки (баннер USAGE WARNING
  маскирует) — после заливки проверять содержимое (`findstr`) и git status.
- **Создание TAP-адаптера на XP — только через явный INF-путь** (урок
  2026-12-25): в XP newdev.dll НЕТ `DiInstallDevice` (появилась в Vista), а
  `UpdateDriverForPlugAndPlayDevices(NULL, hwid, NULL, …)` падает с ошибкой
  87 (ERROR_INVALID_PARAMETER) — путь к INF обязателен. Рабочая
  последовательность: найти INF с аппаратным ID в `%windir%\INF\oem*.inf`
  (на этой машине это `oem5.inf`, TAP-Windows 9.00.00.9, hwid `tap0901`) и
  вызвать `UpdateDriverForPlugAndPlayDevicesA(NULL, "tap0901", <inf>,
  INSTALLFLAG_FORCE, &reboot)`. `SetupDiBuildDriverInfoList(SPDIT_CLASSDRIVER)`
  на XP совместимый TAP-драйвер первым НЕ ставит — не полагаться.
- **Свежесозданный TAP-адаптер получает имя соединения не сразу** — ключ
  `Control\Network\{…}\<GUID>\Connection\Name` появляется через несколько
  секунд после привязки драйвера; до этого netsh-переименование и настройка
  IPv6 падают. Решение: ждать имя с повторами до 30 с
  (`tap_wait_connection_name`).
- **После удаления TAP-устройства** (DIF_REMOVE) `netsh interface show
  interface` на XP может ещё долго показывать имя интерфейса — косметика
  IPv4-списка; истина — ipconfig/all, маршруты и реестр (диспетчер
  устройств). Проверять удаление по ним, а не по netsh.
- **Консольные Ctrl+C/Ctrl+Break в ssh-сессии на XP ОПАСНЫ** (урок
  2026-12-25): все процессы сессии 0 делят консоль, событие убивало
  OpenSSHd (служба «работает», но :22 не слушает — лечится `sc stop/start
  OpenSSHd`; доступ при этом — freeSSHd :2288 по LAN через DEV-PC) и
  подвешивало машину на минуты. Демона для консольных ctrl-тестов
  запускать в СОБСТВЕННОЙ консоли (`start "имя" cmd /c …` без /b), но
  надёжнее проверять остановку через службу (sc stop) — тот же код.
- **Открытие TAP-Windows на XP занимает ~60 секунд** (после закрытия
  предыдущим процессом — дольше). «Виснущий» TAP-кейс в тестах — это
  недостающее ожидание, не баг. Состояние «Соединение прервано» в netsh для
  свободного адаптера — норма.
- yggstackd на XP запускает копию `C:\yggstack\yggstack-c.exe` — после
  сборки в `C:\yggdrasil-c` копировать туда и рестартовать службу
  (копировать ПОСЛЕ `sc stop`, иначе «file is being used»).

## Windows 7 + wintun: нумерация сетевых профилей «Yggdrasil N» (2026-12-25)

- **Симптом**: каждый перезапуск службы Yggdrasil на DEV-PC (Win7 SP1 x64) создавал
  в `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles` новый
  профиль «Yggdrasil 2/3/…» (33 штуки накопилось) с категорией «Общедоступная» и
  запросом размещения сети. Нумеруется НАЗВАНИЕ СЕТИ (NLA-профиль), не интерфейс.
- **Причина**: wintun.dll на Win7 игнорирует запрошенный GUID адаптера (измерено:
  три разных NetCfgInstanceId на один запрошенный GUID {8f59971a-…}) → каждый старт
  = новая «сеть» = новый профиль. wintun 0.14+ удаляет адаптер при останове и сам
  чистит «осиротевшие» — переиспользовать адаптер между перезапусками на Win7 нельзя.
  Известный баг, официально не чинится (Mullvad: «bug in Wintun adapter … decided
  not to fix it for Win7»; yggdrasil-go PR #618 — «Yggrasil 8» на Win7, 2019 г.).
  НЕ следствие обновлений Windows 7 (поведение NLA описано с 2009–2011; «стало» —
  после обновления самого wintun/DLL: новые версии стали удалять адаптер).
- **NLA НЕ восстанавливает профиль, удалённый у работающей сети** (проверено:
  удалили активный профиль → NLM GetNetwork() → E_UNEXPECTED, профиль не появляется
  сам). Поэтому активный профиль надо не удалять, а ПЕРЕИМЕНОВЫВАТЬ (ProfileName в
  реестре) + возвращать категорию (значение Category, или NLM INetwork::SetCategory —
  COM CLSID {DCB00C01-570F-4A9B-8D69-199FDBA5723B}, работает и из PowerShell 2.0).
- **Категория новой сети** — 0 («Общедоступная») по умолчанию; выбор пользователя
  («Частная»=1) надо восстанавливать вручную. Умолчание NLA — НЕ выбор пользователя,
  не сохранять его как «предпочтение».
- **WOW64**: наш демон 32-битный (ради XP) — на x64 Windows вызовы реестра без
  KEY_WOW64_64KEY уходят в пустую копию Wow6432Node, и «профили не находятся».
  Добавить KEY_WOW64_64KEY во все RegOpenKeyExW/RegCreateKeyExW.
- **Решение**: демон чистит устаревшие «Yggdrasil N»+сигнатуры до создания адаптера и
  чинит категорию после (src/ygg/wintun.c); для Go-службы — cleanup-yggdrasil-
  profiles.ps1 + задание планировщика на событие SCM 7036 (param1 = ОТОБРАЖАЕМОЕ имя
  службы, «Yggdrasil Service», не «Yggdrasil»!). См. docs/windows-service.md §5.
- **Ловушка канала**: перезапуск службы Yggdrasil на DEV-PC убивает ssh-доступ по
  оверлею (он идёт через эту службу). Рабочий канал на время экспериментов: проброс
  `ssh -p 2227 -L 127.0.0.1:2299:192.168.3.180:22` через XP (LAN), не зависит от
  yggdrasil на DEV-PC. ControlPersist проброса истекает — пересоздавать по необходимости.
