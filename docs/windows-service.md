# Служба Windows и жизненный цикл TAP-адаптера

Обновлено: 2026-12-25. Статус: реализовано и проверено живыми прогонами на
Windows XP SP3 (см. «Протокол проверок» ниже).

Этот документ описывает, как наш C-порт `yggdrasil-c` работает как служба
Windows и как он обращается с TAP-адаптером в системе. Поведение повторено
с оригинала — `yggdrasil-go` 0.5.16 (Windows).

## 1. Как это устроено в оригинале (yggdrasil-go 0.5.16)

### 1.1. Регистрация службы

Сам бинарник `yggdrasil.exe` **не умеет** регистрировать себя службой —
это делает только установщик MSI (`contrib/msi/build-msi.sh`, WiX):

| Параметр службы | Значение оригинала |
|---|---|
| Имя службы | `Yggdrasil` |
| Отображаемое имя | `Yggdrasil Service` |
| Описание | `Yggdrasil Network router process` |
| Учётная запись | `LocalSystem` |
| Тип запуска | автоматический (auto) |
| Тип службы | собственный процесс (own process) |
| Группа загрузки | `NetworkProvider` |
| Реакция на ошибки | обычная (normal) |
| Аргументы запуска | `-useconffile "%ALLUSERSPROFILE%\Yggdrasil\yggdrasil.conf" -logto "%ALLUSERSPROFILE%\Yggdrasil\yggdrasil.log"` |
| Управление установщиком | установка → старт; удаление → остановка + удаление службы |

Команд `install`/`uninstall` в самом бинаре оригинала **нет**.

### 1.2. Реакция на команды Service Manager (SCM)

Оригинал использует библиотеку `kardianos/minwinsvc` (встроена в
`cmd/yggdrasil/main.go`). Поведение дословно:

1. При старте процесс спрашивает систему: «меня запустил Service Manager?»
2. Если да — подключается к SCM как служба (имя пустое, SCM подставляет сам)
   и сразу сообщает состояние **RUNNING**.
3. Служба принимает команды **Stop** и **Shutdown** (и Interrogate).
4. По команде Stop/Shutdown: сообщает **STOP_PENDING** и корректно
   останавливает узел (admin → multicast → **tun.Stop** → core) —
   после чего процесс завершается с кодом 0.
5. При запуске из консоли (не службой) работа идёт как обычно, Ctrl+C
   останавливает узел так же корректно.

### 1.3. Судьба TUN-адаптера в оригинале

В `yggdrasil-go` 0.5.16 на Windows используется **wintun**: при старте
демон создаёт адаптер (`WintunCreateAdapter`), а при остановке `tun.Stop`
вызывает `WintunCloseAdapter`, который **удаляет интерфейс из системы**.
Адаптер живёт только пока работает процесс.

## 2. Как это сделано у нас (yggdrasil-c)

### 2.1. Служба Windows

`yggdrasil-c.exe` при запуске сам определяет, кто его запустил:

- **Запущен Service Manager'ом** — работает как служба: регистрирует
  обработчик SCM (`RegisterServiceCtrlHandlerExA`), сообщает
  START_PENDING → RUNNING, принимает **Stop** и **Shutdown**
  (паритет minwinsvc/yggdrasil-go: STOP_PENDING → корректная остановка
  узла → код выхода → STOPPED). Команда Interrogate поддерживается.
- **Запущен из консоли** — обычный режим; Ctrl+C, Ctrl+Break, закрытие
  окна, выход из системы и завершение работы Windows
  (`SetConsoleCtrlHandler`) останавливают узел так же корректно.

Новый ключ **`-logto FILE|stdout`** — вывод демона (stdout и stderr)
дописывается в файл (по умолчанию — stdout). Службе Windows некуда писать
в консоль, поэтому служба работает с `-logto` — как в аргументах службы
оригинала. `-genconf` пишет конфиг в stdout и `-logto` не затрагивается.

### 2.2. Регистрация службы

Скрипт **`tools/windows/install-service.bat`** — зеркало параметров
ServiceInstall из MSI оригинала:

```
install-service.bat [install|remove|start|stop] [ИмяСлужбы] [ФайлКонфига]
```

По умолчанию имя службы `YggdrasilC` (оригинал использует имя `Yggdrasil`;
на машине, где уже стоит Go-служба Yggdrasil, имена не должны совпадать —
имя можно задать вторым параметром). Учётная запись LocalSystem, запуск
автоматический, тип own process, группа загрузки `NetworkProvider`,
реакция на ошибки normal — как в MSI оригинала. Конфиг по умолчанию:
`%ALLUSERSPROFILE%\Yggdrasil\yggdrasil.conf`, лог —
`%ALLUSERSPROFILE%\Yggdrasil\yggdrasil.log` (создаётся через `-logto`).

Пример (из папки с `yggdrasil-c.exe`, от имени администратора):

```
install-service.bat install YggdrasilC
install-service.bat start YggdrasilC
install-service.bat stop YggdrasilC
install-service.bat remove YggdrasilC
```

### 2.3. Жизненный цикл TAP-адаптера

Демон создаёт и удаляет **само устройство** TAP-Windows Adapter V9 —
программный эквивалент «Добавить устройство» и «Удалить» в диспетчере
устройств Windows (последовательность OpenVPN `tapctl`, SetupAPI):

**При старте** (`ygg_tuntap_create`, IfName не `none`):
1. Убирает «осиротевшие» узлы устройств TAP, оставшиеся от прерванного
   создания (без установленного драйвера).
2. Если адаптер с **точным** именем из конфига (например `Yggdrasil`) уже
   есть — это остаток прошлого запуска (например, после сбоя): он аккуратно
   удаляется, в лог пишется `tun: removing stale TAP-Windows adapter "…"`.
3. Создаётся **свежий** адаптер: регистрируется узел устройства
   (DIF_REGISTERDEVICE), к нему привязывается **уже установленный в системе**
   драйвер TAP-Windows (файлы драйвера мы не распространяем; на Windows XP
   используется классическая последовательность `tapinstall` — поиск INF в
   `%windir%\INF` и `UpdateDriverForPlugAndPlayDevices`), затем адаптер
   переименовывается в имя из конфига и открывается.
4. В лог пишется `tun: created TAP-Windows adapter "…"`, адрес IPv6
   настраивается через netsh.

**При завершении** (штадтном: Ctrl+C, Stop/Shutdown от SCM, конец работы):
закрывается описание устройства и **удаляется только наш адаптер** (по его
GUID — чужие адаптеры не трогаются), в лог пишется
`tun: removed TAP-Windows adapter "…"`. Адаптер исчезает из диспетчера
устройств и вместе с ним — сетевой интерфейс.

**При аварийном завершении** (снятие процесса, сбой, выключение питания):
адаптер остаётся в системе — но при следующем старте п. 2 удалит его и
создаст свежий. Система не засоряется.

Прямое следствие: **адаптер существует только пока работает демон** —
точно как wintun-адаптер в оригинале.

### 2.4. Требования

- Установленный драйвер TAP-Windows (OpenVPN, NDIS5, аппаратный ID
  `tap0901`) — демон пользуется драйвером, уже установленным в системе;
  свои файлы драйвера проект не распространяет.
- Права администратора (создание/удаление устройств) — у службы LocalSystem
  они есть; для консольного запуска нужны права администратора.
- Если адаптер создать не удалось, демон сообщает причину и продолжает
  работу без TUN (не оставляя мусора в системе).

## 3. Протокол проверок (Windows XP SP3, 2026-12-25)

Все прогоны выполнены на живой машине Windows XP SP3 x86
(C:\yggdrasil-c, конфиг C:\yggtemp\btap.conf, IfName "Yggdrasil",
AdminListen tcp://localhost:19001).

1. **Консольный запуск.** В логе: `tun: created TAP-Windows adapter
   "Yggdrasil"` → `tun: TAP interface "Yggdrasil" up, IPv6 address
   configured`; `gettun` → `TUN enabled: true, Interface name: Yggdrasil,
   Interface MTU: 1500`; в netsh/ipconfig адаптер присутствует, через него
   идут кадры IPv6.
2. **Аварийное завершение → повторный старт.** Процесс снят жёстко
   (имитация сбоя) — адаптер остался в системе. Повторный запуск:
   `tun: removing stale TAP-Windows adapter "Yggdrasil" left from a previous
   run` → `tun: created TAP-Windows adapter "Yggdrasil"` → gettun true.
3. **Служба: установка.** `install-service.bat install YggdrasilC
   C:\yggtemp\btap.conf` → `sc qc`: WIN32_OWN_PROCESS, AUTO_START,
   LocalSystem, LOAD_ORDER_GROUP NetworkProvider, BINARY_PATH с --config и
   -logto — точное зеркало ServiceInstall MSI оригинала.
4. **Служба: старт.** `sc start YggdrasilC` → STATE 4 RUNNING; адаптер
   создан (остаток от жёстко снятого демона удалён автоматически);
   gettun true; весь журнал — в файле `-logto`.
5. **Служба: остановка командой SCM.** `sc stop YggdrasilC` → в логе
   `Shutting down service ...` → `tun: removed TAP-Windows adapter
   "Yggdrasil"` → STATE 1 STOPPED. Проверки после остановки: ipconfig —
   интерфейса нет; реестр устройств (диспетчер устройств) — записи TAP нет
   (ветка Enum\Root\Net пуста, в классе сетевых карт tap0901 отсутствует).
6. **Повторный цикл службы** (чистое создание без остатка) — создан →
   работает → по `sc stop` удалён. Повторяемо.

Наблюдение: `netsh interface show interface` на XP может ещё некоторое
время показывать имя удалённого интерфейса (косметическая запись списка
IPv4), хотя ipconfig, таблица маршрутов и диспетчер устройств его уже не
видят; после перезагрузки исчезает.

## 4. Соответствие оригиналу (сводка)

| Поведение | yggdrasil-go 0.5.16 | yggdrasil-c |
|---|---|---|
| Регистрация службы | только MSI (ServiceInstall) | install-service.bat (те же параметры) |
| Запуск как службы | minwinsvc, пустое имя | StartServiceCtrlDispatcherA, пустое имя |
| Состояния SCM | START_PENDING→RUNNING, STOP_PENDING→STOPPED | так же |
| Команды SCM | Stop, Shutdown, Interrogate | так же |
| Остановка узла | admin→multicast→tun.Stop→core | так же |
| Вывод службы | -logto в файле (аргументы MSI) | -logto FILE|stdout |
| TUN при старте | wintun: CreateAdapter | TAP-Windows: создание устройства (tapctl) |
| TUN при остановке | CloseAdapter — интерфейс удаляется | удаление устройства (DIF_REMOVE) |
| Адаптер живёт | пока работает процесс | пока работает процесс |

## 5. Профили сети NLA на Windows 7 (нумерация «Yggdrasil N»)

**Симптом.** На Windows 7 каждый перезапуск службы Yggdrasil создавал в реестре
новый сетевой профиль с очередным номером: «Yggdrasil 2», «Yggdrasil 3», …, причём
с категорией «Общедоступная» и запросом «выберите сетевое размещение». Нумеруется
именно **название сети** (NLA-профиль в
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles`), а не имя
интерфейса — в «Сетевых подключениях» интерфейс всегда один «Yggdrasil».

**Причина (доказано на DEV-PC, Windows 7 SP1 x64).** Это известный баг wintun на
Windows 7: wintun.dll **игнорирует запрошенный GUID адаптера**. Измерено: три
создания адаптера с одним и тем же запрошенным GUID `{8f59971a-7872-4aa6-b2eb-
061fc4e9d0a7}` дали три разных `NetCfgInstanceId` (`{E221BBEF-…}` → `{6BC8B535-…}` →
`{B735F50C-…}`). Для NLA каждый такой адаптер — «новая сеть», и Windows создаёт
новый профиль; имя «Yggdrasil» уже занято старым профилем, поэтому новый получает
номер. Адаптер при каждом останове удаляется (`WintunCloseAdapter`) и/или wintun.dll
сам удаляет «осиротевший» адаптер при следующем `CreateAdapter`. Однако эксперименты
на DEV-PC показали лазейку: если свойству `DEVPKEY_Wintun_OwningProcess` адаптера
присвоить PID 4 (System) с временем его создания, сборщик мусора wintun такой
адаптер осиротевшим не считает, адаптер переживает остановку демона и переоткрывается
со стабильным `NetCfgInstanceId` — на этом построено исправление ниже. Ни одно
реестровое значение (`NetSetupAnticipatedInstanceId`, `SuggestedInstanceId`,
предзаписанный `NetCfgInstanceId`) на Win7 стабильный GUID не даёт: первые два
игнорируются, третий регистрирует GUID, но устройство не стартует
(`CM_PROB_FAILED_START`, код 31).

Это **не следствие обновлений Windows 7**: поведение NLA описано с 2009–2011 гг.
(новая идентичность адаптера = новый профиль), а «началось после обновления» — после
обновления самого wintun/DLL: новые версии wintun (0.14+) удаляют адаптер при каждом
отключении, старые держали его. Официально баг не исправляется:

- Mullvad (2021): «This is due to a bug in Wintun adapter and the developers for
  Wintun have decided not to fix it for Win7 since it's no longer supported by
  Microsoft»; workaround из той же ветки — удалять профили в `NetworkList\Profiles`;
- в самом проекте yggdrasil (yggdrasil-go PR #618, ноябрь 2019) тестер на Windows 7
  сообщил дословно наш случай: «Windows 7 still asks for new network location with
  each service restart. Right now it is named as "Yggrasil 8"»; автор yggdrasil
  ответил, что его фикс переиспользования GUID «only tested this on Windows 10 and
  Windows Server 2016» и что профили лежат в `NetworkList\Profiles`, «it might be
  possible to clean them up there».

**Как исправлено у нас (2026-12-25).**

1. **Наш демон (`yggdrasil-c.exe`, wintun-бэкенд) на Windows 7** сначала закрепляет
   уже существующий адаптер «Yggdrasil» за System (пин `OwningProcess` → {pid 4,
   FILETIME создания System}) и переоткрывает его через `WintunOpenAdapter`: тот же
   `NetCfgInstanceId` — тот же профиль NLA, нумерованные профили не рождаются вовсе.
   Инстанс адаптера демон находит чтением реестра (Enum → класс → имя
   подключения). Свойство ставит 64-битный демон напрямую через SetupDi — на
   родной битности это работает. 32-битному демону SetupDi-свойства недоступны
   (под WOW64 на x64-Win7 `SetupDiGetClassDevsExW` падает с ошибкой 13,
   `ERROR_INVALID_DATA`), поэтому он запускает нативный 64-битный helper
   `wintunpin64.exe` (исходник `tools/windows/wintunpin64.c`, собирается только
   x64-компилятором: `x86_64-w64-mingw32-gcc -O2 -static-libgcc -o wintunpin64.exe
   tools\windows\wintunpin64.c -lsetupapi`; кладётся рядом с `yggdrasil-c.exe`)
   прямым запуском exe (rundll32 mingw-DLL на этой машине молча не вызывает).
   Без helper'а (32-битный демон) или на 32-битной Windows пин деградирует
   к фолбэку ниже. После перезагрузки время создания PID 4 меняется и пин устаревает: первый
   старт после reboot идёт фолбэком, затем адаптер снова запинен. Если переоткрыть
   адаптер не удалось, демон создаёт свежий. **Фолбэк:** при старте, до создания
   адаптера, удаляет устаревшие профили «Yggdrasil»/«Yggdrasil N» и их сигнатуры
   `Signatures\Unmanaged` (NLA создаст свежий профиль со свободным именем ровно
   «Yggdrasil»), а после подъёма адаптера восстанавливает категорию сети — «Частная»
   (Windows по умолчанию даёт новой сети «Общедоступная» и спрашивает размещение).
   Реализация: `src/ygg/wintun.c` (`wintun_pin_adapter`,
   `wintun_find_adapter_instance`, `wintun_cleanup_network_profiles`,
   `wintun_fixup_network_profile`, чистая функция
   `ygg_wintun_profile_name_matches` — покрыта юнит-тестами на всех платформах).
   Важная деталь: демон 32-битный (ради Windows XP), поэтому реестр на x64 открывается
   с `KEY_WOW64_64KEY`, иначе WOW64 уводит в пустую копию `Wow6432Node`.
2. **Для службы Go-оригинала** (её бинарь не изменить): `tools/windows\cleanup-
   yggdrasil-profiles.ps1` — той же логики (активный профиль не удаляется — NLA не
   восстанавливает удалённый профиль у работающей сети, проверено, — а
   переименовывается в «Yggdrasil» с возвратом категории через официальный COM API
   Network List Manager), и `tools/windows\install-cleanup-task.bat` — задание
   планировщика, запускающее скрипт при каждом событии SCM 7036 службы «Yggdrasil».
   Установлено на DEV-PC.

**Проверено на DEV-PC (2026-12-25):** три запуска нашего демона подряд — в реестре
всегда один профиль «Yggdrasil» с категорией «Частная» (NLM: `name=[Yggdrasil]
cat=1`), узел работает (адрес `200:a7f4:…:4163`, admin API :9001, трафик); перезапуски
Go-службы с заданием планировщика — тот же результат. Отдельно, с включённым пином:
три запуска подряд — `adapter pinned for persistent reuse (owner pid 4)` и
`reusing persistent adapter "Yggdrasil"` без чистки профилей; после `taskkill` демона
адаптер и соединение `{2F596D14-690A-4D7C-85A0-562C39590EA5}` остаются в системе,
профиль один, `Yggdrasil cat=1`. До исправления на машине
накопилось 33 профиля «Yggdrasil …» (включая «Yggdrasil 33»).

**Отклонение от yggdrasil-go 0.5.16 (осознанное, минимальное):** оригинал оставляет
нумерованные профили в реестре и при каждом старте заново спрашивает размещение сети;
на Win7 мы сначала пиним и переиспользуем один и тот же адаптер (чистка профилей
осталась фолбэком), а категорию возвращаем в обоих путях. Мотивация — прямая директива
пользователя «чтобы всегда был один и тот же интерфейс/профиль».

**Подтверждено исходниками wintun (2026-12-25, по директиве пользователя).**
Официальные исходники (git.zx2c4.com/wintun, зеркало github.com/WireGuard/wintun;
копии сохранены в `wintun-devpc/wintun-src/`): `api/adapter.c:577` принимает
`RequestedGUID`, но на Windows 7 (`if (IsWindows7)`, строки 595–603) вызывается
`CreateAdapterWin7(Adapter, Name, TunnelTypeName)` — **без GUID** — и управление
перепрыгивает через весь код, где GUID применяется (`pszInstanceId =
InstanceIdStr`, ветки Windows 8/10+). В `api/adapter_win7.h:66` у
`CreateAdapterWin7` вообще нет параметра GUID, устройство создаётся с
`DICD_GENERATE_ID` («сгенерировать идентификатор») — на Windows 7 адаптер всегда
получает случайный идентификатор. Комментарий в шапке adapter.c: «We pretend
we're Windows 8, and then hack around the limitation in Windows 7 below». Код
тега 0.14.1 (версия на DEV-PC) идентичен. Т.е. проблема GUID на Win7 — не сбой, а
отсутствующая возможность в исходниках wintun; недокументированный API nci.h умеет
только переименовывать подключение.


## 6. Разработка и сборка на DEV-PC (с 2026-12-25)

Основное рабочее дерево переехало с Windows XP на DEV-PC (Windows 7 SP1 x64):
репозиторий — `C:\yggdrasil-c`, Git — `C:\Git\bin\git.exe`, компилятор —
`C:\w64devkit-x64` (w64devkit 2.12.1, multilib: x64 по умолчанию, i686 через
`i686-w64-mingw32-gcc`). XP после переноса выключена; 32-битная сборка с базой
Windows XP по-прежнему собирается этим же китом (`-m32`).

64-битная сборка (PE32+, `_WIN32_WINNT=0x0601`):

```
cd C:\yggdrasil-c
tools\windows\build64.bat
REM вручную:
set PATH=C:\w64devkit-x64\bin;C:\Git\bin;%PATH%
mingw32-make WIN64=1 CC=gcc yggdrasil-c.exe yggdrasilctl-c.exe
```

Без `WIN64=1` Makefile собирает прежнюю 32-битную версию
(`_WIN32_WINNT=0x0501 -m32`). 64-битному демону helper `wintunpin64.exe` не
нужен: пин `OwningProcess` он ставит напрямую через SetupDi (см. п. 1 выше);
helper остаётся для 32-битной сборки на x64-Windows.
