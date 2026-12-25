# 07. Окружения, стенды и доступ

Обновлено: 2026-12-24. Источники: скрипты /home/user/*.sh, ИТОГИ-проекта.md,
ОТЧЁТ-wintun-DEV-PC.md, рабочие прогоны 2026-12-24.

## Топология

```
[песочница Arena]                      [XP-VM WinXP SP3 x86]        [DEV-PC Win7 SP1 x64]
 yggrepo (зеркало git)  ──ssh :2227──► C:\yggdrasil-c, C:\yggstack   C:\yggtest\
 стенд: cnode :19500,                  служба yggstackd :9001       Go-служба Yggdrasil :9001
 yggstack :1080/:2223/:2227/:2228       freeSSHd :2288               (yggdrasil.exe 0.5.15, PID 2872)
 транспорт /tmp/yggstack/yggstack      msysgit C:\Git               Win32-OpenSSH :22
                                       служба YggdrasilC (наш демон, install-service.bat;
                                       конфиг C:\yggtemp\btap.conf, admin :19001;
                                       лог %ALLUSERSPROFILE%\Yggdrasil\yggdrasil.log)
```

## Песочница (/home/user)

- Скрипты связи: `xp-connect.sh` (XP: --run/--ssh/--admin), `xp2228.sh`, `xp2288.sh`
  (freeSSHd 2288), `devpc-connect.sh` (DEV-PC --run 'cmd'), `yggdrasil-connect.sh`
  (поднимает общий yggstack-транспорт: SOCKS 127.0.0.1:1080,
  -local-tcp 2223→DEV-PC:22, 2227→XP:2222, 2228→XP:2288).
- **yggstackd на XP — БЕЗ TUN (с 2026-12-24)**: yggstack-c не создаёт TUN
  никогда (паритет yggstack-go), `IfName: "Yggdrasil"` в `C:\yggstack\node.conf`
  игнорируется, TAP-адаптер свободен («Соединение прервано»). Следствие:
  freeSSHd :2288 слушал ygg-адрес ОС XP через TAP и через оверлей более
  недоступен — рабочий канал к XP `:2227` (remote-tcp внутри демона) его
  заменяет. Для возврата ОС XP в оверлей — отдельная нода yggdrasil-c с
  `IfName: "Yggdrasil"` (+ `IfBackend: "tap"`/`auto`; открытие TAP на XP
  ~60 с).
- SSH-ключи: `~/.ssh/id_rsa_xp` (XP, RSA), `~/.ssh/id_rsa_2288` (freeSSHd XP),
  `~/.ssh/id_ed25519_ygg` (DEV-PC).
- Живой стенд (подымается по необходимости): C-нода `yggdrasil-c` с конфигом
  `/tmp/cnode/cnode.conf`, admin **127.0.0.1:19500** (используется
  yggdrasilctl_live.sh); `yggstack-c` :19514; общий yggstack :1080/-local-tcp
  :2223/:2227/:2228. unix-сокет `/tmp/cnode.sock` — ПИРИНГОВЫЙ адрес, НЕ admin
  (отвечает мусором — годится как негативный эталон JSON-декодера).
- Правило URL Go: `localhost:19500`/`foo`/`//host/x` → `Unknown protocol or
  malformed address - check your endpoint` + `Fatal error: protocol not
  supported` RC=1; `127.0.0.1:19500` (без схемы) → nil-pointer panic. Воспроизводить
  поведение релиза, а не «чинить».

## XP-VM (Windows XP SP3 x86, 192.168.3.181)

- Доступ: `ssh -p 2227 -i ~/.ssh/id_rsa_xp -o HostKeyAlgorithms=+ssh-rsa
  -o PubkeyAcceptedAlgorithms=+ssh-rsa -o IdentitiesOnly=yes -o ControlPath=none
  Admin@127.0.0.1 < file.bat` (bat с CRLF!, вывод CP866 → iconv).
  **Долгие ssh рвутся — писать bat с логом в файл.** scp-пути только
  `/cygdrive/c/…`; USAGE WARNING баннер freeSSHd глушит вывод.
  Шелл на :2227 — cmd.exe (msysgit sh на :2222/inline-командах кавычки съедаются).
- Каталоги: `C:\yggdrasil-c` (репо, git `C:\Git\bin\git.exe`, msysgit),
  `C:\yggstack` (служба yggstackd = cygrunsrv + watchdog.bat,
  admin 127.0.0.1:9001, -remote-tcp 2222→22 и 2288→2288, адрес ноды
  200:122f:5d33:15ac:8b84:d392:edf9:3522, ключ f6e85166…789d),
  `C:\yggtemp` (TEMP для gcc/распаковки), `C:\w64devkit` + `C:\mingw32\bin`
  (тулчейн).
- freeSSHd :2288: pubkey-файл `C:\Program Files\freeSSHd\Admin` (имя = username
  без расширения), SSHRun=1 обязателен, exec через `cmd.exe /c`, stdout НЕ
  релеится — вывод файлом + scp (относительные пути, chroot $HOME).
- Управление службами: только `sc start/stop yggstackd`; schtasks удалён;
  `taskkill /fi` без /im|/pid молча не работает; busybox ping без `-n` —
  использовать `C:\WINDOWS\system32\ping.exe`; netsh ipv6 add address на TAP
  «Yggdrasil» молча не работает; unzip/make — в `C:\w64devkit\bin`.
- Сборка: см. 06-build-and-test.md (TEMP=C:\yggtemp!).

## DEV-PC (Windows 7 SP1 x64, 192.168.3.180)

- Доступ: `./devpc-connect.sh --run '<cmd>'` (через yggstack-туннель :2223,
  cmd.exe, stdin форвардится — работают heredoc в powershell).
  Долгие bat — через `schtasks /create /f /tn ИМЯ /tr bat /sc once /st 23:59
  /ru SYSTEM` + `/run` (ssh-сеанс не должен висеть).
  PowerShell 2.0 без Get-Content -Tail (писать ps1-файлы); powershell -Command
  через ssh ломается — только -File; bat может не увидеть STOP_NOW —
  завершать `taskkill yggdrasil-c.exe /f` + `net start Yggdrasil`.
- Каталоги: `C:\yggtest` (наши бинари и прогоны: yggdrasil-c.exe 612998B,
  wintun.dll, test_ygg_wintun.exe, yggdrasilctl-c.exe 200381B,
  test_ygg_yggdrasilctl.exe, admin_query.ps1), `C:\Program Files\Yggdrasil\`
  (Go-служба из MSI: yggdrasil.exe + yggdrasilctl.exe 0.5.15, PE OSver=6.0).
- Go-служба Yggdrasil работает (PID 2872), конфиг
  `C:\ProgramData\Yggdrasil\yggdrasil.conf`, admin 127.0.0.1:9001,
  адрес ноды 200:a7f4:a3c8:31c2:3401:63e9:6ffb:4163.
  **ВНИМАНИЕ:** Go `yggdrasilctl.exe` 0.5.16 (PE OSver=10.0) на этой машине
  НЕ запускается (висит/отвергается) — для сверок использовать установленный
  0.5.15 или Linux-эталон.
- Firewall-правила (остатки): SSH-XP-LAN, YGG-TEST-LAN, YGG-TEST-PING,
  yggtest-node, yggtest-wintun; schtasks yggwtest2; STOP_NOW-файл.
  LAN: 192.168.3.179/180, SQL Server :1433 sa/Nts123 (из конфига скрипта).

## Правила доставки файлов

- На XP: тар `tar czf` в /tmp → scp :2227 в `C:\yggtemp\` → bat распаковки в
  `C:\yggdrasil-c` (и/или куда нужно) с TEMP=C:\yggtemp. Проверять наличие после
  scp («lost connection» = файл не залит).
- На DEV-PC: scp -P 2223 … `Admin@127.0.0.1:C:/yggtest/…` (7+ МБ файлы могут не
  доливаться с первого раза — повторять, ServerAliveInterval=15).
- Получение файлов с XP/DEV-PC: scp с теми же ключами, пути
  `/cygdrive/c/…` или `C:/…` соответственно.
