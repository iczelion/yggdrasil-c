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
