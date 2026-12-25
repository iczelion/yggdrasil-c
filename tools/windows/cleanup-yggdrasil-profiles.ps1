# cleanup-yggdrasil-profiles.ps1 — стабилизация сетевого профиля "Yggdrasil" на Windows 7.
#
# Проблема: wintun на Windows 7 игнорирует запрошенный GUID адаптера, поэтому каждый
# запуск службы Yggdrasil создаёт "новую сеть" -> новый профиль с номером
# (Yggdrasil 2, 3, ...), причём с категорией "Общедоступная" и запросом размещения.
#
# Что делает скрипт:
#   1. Находит АКТИВНУЮ сеть Yggdrasil через официальный COM API Network List Manager.
#   2. Запоминает пользовательскую категорию ("Частная") из старых профилей.
#   3. Удаляет УСТАРЕВШИЕ нумерованные профили "Yggdrasil N" и их сигнатуры
#      (активный профиль НЕ удаляется — NLA не восстанавливает удалённый профиль
#      у работающей сети, проверено).
#   4. Активному профилю возвращает имя "Yggdrasil" (без номера) и пользовательскую
#      категорию (и в реестре, и через NLM SetCategory) — запрос "выберите
#      сетевое размещение" исчезает.
#
# Запуск вручную:   powershell -NoProfile -ExecutionPolicy Bypass -File cleanup-yggdrasil-profiles.ps1
# Из планировщика:  то же с ключом -AfterServiceStart (пауза, пока служба поднимет адаптер)
param(
    [switch]$AfterServiceStart,
    [int]$TimeoutSec = 40
)
$ErrorActionPreference = 'Stop'
if ($AfterServiceStart) { Start-Sleep -Seconds 8 }

$profiles = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles'
$sigs     = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Unmanaged'
$rx       = '^Yggdrasil( +\d+)?$'
$ourKey   = 'HKLM:\SOFTWARE\YggdrasilC'

function Get-ProfileCreated([byte[]]$b) {
    # SYSTEMTIME: WORD wYear(0), wMonth(2), wDayOfWeek(4), wDay(6), wHour(8), ...
    if ($b -is [byte[]] -and $b.Length -ge 16) {
        try {
            return New-Object DateTime ([BitConverter]::ToUInt16($b, 0)),
                                      ([BitConverter]::ToUInt16($b, 2)),
                                      ([BitConverter]::ToUInt16($b, 6)),
                                      ([BitConverter]::ToUInt16($b, 8)),
                                      ([BitConverter]::ToUInt16($b, 10)),
                                      ([BitConverter]::ToUInt16($b, 12))
        } catch { return [DateTime]::MinValue }
    }
    return [DateTime]::MinValue
}

# --- Найти активную сеть Yggdrasil через NLM (COM, есть на Vista+) ---
$nlm = $null; $activeName = $null; $activeNet = $null; $activeCat = $null
try {
    $nlm = [Activator]::CreateInstance([Type]::GetTypeFromCLSID('DCB00C01-570F-4A9B-8D69-199FDBA5723B'))
    foreach ($c in $nlm.GetNetworkConnections()) {
        try {
            $n = $c.GetNetwork()
            if ($n -ne $null -and $n.GetName() -match $rx) {
                $activeName = $n.GetName(); $activeNet = $n; $activeCat = $n.GetCategory()
            }
        } catch { }
    }
} catch { $nlm = $null }

# --- Найти активный профиль в реестре (по имени из NLM, иначе самый свежий) ---
$activeKey = $null; $activeGuid = $null
$all = @()
Get-ChildItem $profiles | ForEach-Object {
    $v = Get-ItemProperty $_.PSPath
    if ($v.ProfileName -match $rx) {
        $all += [pscustomobject]@{ Key = $_; Name = $v.ProfileName; Cat = $v.Category; Created = (Get-ProfileCreated $v.DateCreated); Guid = $_.PSChildName }
    }
}
if ($activeName -ne $null) {
    $a = $all | Where-Object { $_.Name -eq $activeName } | Select-Object -First 1
    if ($a -ne $null) { $activeKey = $a.Key; $activeGuid = $a.Guid }
}
if ($activeKey -eq $null -and $all.Count -gt 0 -and $activeName -eq $null) {
    # NLM недоступен/сеть не активна: самый свежий профиль считаем активным
    $a = $all | Sort-Object Created -Descending | Select-Object -First 1
    $activeKey = $a.Key; $activeGuid = $a.Guid
}

# --- Запомнить пользовательскую категорию ---
# Категория 0 ("Общедоступная") — это умолчание NLA для новых сетей, а НЕ выбор
# пользователя, поэтому явным выбором считаем только ненулевые значения; если их
# нет — восстанавливаем "Частная" (1), как было настроено на этой машине.
$savedCat = $null
$exact = $all | Where-Object { $_.Name -eq 'Yggdrasil' } | Select-Object -First 1
if ($exact -ne $null -and $exact.Cat -ne 0) { $savedCat = $exact.Cat }
if ($savedCat -eq $null) {
    $u = $all | Where-Object { $_.Cat -ne 0 } | Sort-Object Created -Descending | Select-Object -First 1
    if ($u -ne $null) { $savedCat = $u.Cat }
}
if ($savedCat -eq $null -and $activeCat -ne $null -and $activeCat -ne 0) { $savedCat = $activeCat }
if ($savedCat -eq $null) {
    try {
        $v = (Get-ItemProperty -Path $ourKey -Name ProfileCategory -ErrorAction Stop).ProfileCategory
        if ($v -ne 0) { $savedCat = $v }
    } catch { }
}
if ($savedCat -eq $null) { $savedCat = 1 }   # Частная — как настраивал пользователь
if (-not (Test-Path $ourKey)) { New-Item -Path $ourKey -Force | Out-Null }
New-ItemProperty -Path $ourKey -Name ProfileCategory -PropertyType DWord -Value $savedCat -Force | Out-Null

# --- Удалить устаревшие профили (кроме активного) и их сигнатуры ---
$deleted = 0
foreach ($p in $all) {
    if ($activeKey -ne $null -and $p.Guid -eq $activeGuid) { continue }
    Remove-Item $p.Key.PSPath -Recurse -Force; $deleted++
}
Get-ChildItem $sigs | ForEach-Object {
    $v = Get-ItemProperty $_.PSPath
    if (($v.Description -match $rx) -or ($v.FirstNetwork -match $rx)) {
        if ($activeGuid -ne $null -and $v.ProfileGuid -eq $activeGuid) { return }
        Remove-Item $_.PSPath -Recurse -Force; $deleted++
    }
}

# --- Активный профиль: имя "Yggdrasil" и пользовательская категория ---
if ($activeKey -ne $null) {
    Set-ItemProperty -Path $activeKey.PSPath -Name ProfileName -Value 'Yggdrasil'
    Set-ItemProperty -Path $activeKey.PSPath -Name Category -Value $savedCat
    # Сигнатуру активной сети тоже переименовать (из неё NLA берёт Description)
    Get-ChildItem $sigs | ForEach-Object {
        $v = Get-ItemProperty $_.PSPath
        if ($activeGuid -ne $null -and $v.ProfileGuid -eq $activeGuid) {
            Set-ItemProperty -Path $_.PSPath -Name Description -Value 'Yggdrasil'
            Set-ItemProperty -Path $_.PSPath -Name FirstNetwork -Value 'Yggdrasil'
        }
    }
    # Официальный API: категория сети сразу (NLM: 1 = Private)
    $nlmNote = ''
    if ($activeNet -ne $null) {
        try {
            $activeNet.SetCategory([int]$savedCat)
            $nlmNote = '; NLM now: name=[' + $activeNet.GetName() + '] cat=' + $activeNet.GetCategory()
        } catch { $nlmNote = '; NLM SetCategory failed: ' + $_.Exception.Message }
    }
    Write-Output ("OK: profile 'Yggdrasil' active, category={0} ({1}), removed {2} stale keys{3}" -f $savedCat, $(if ($savedCat -eq 1) { 'Private' } else { 'Public' }), $deleted, $nlmNote)
} else {
    Write-Output ("no active Yggdrasil network: removed {0} stale keys; next start will create profile 'Yggdrasil', category will be set to {1}" -f $deleted, $savedCat)
}

# --- 4. Страховка от гонки с NLA: профиль мог появиться уже после чистки.
#         Повторный проход через несколько секунд (скрипт идемпотентен). ---
if ($AfterServiceStart) {
    Start-Sleep -Seconds 6
    $stray = 0
    Get-ChildItem $profiles | ForEach-Object {
        $v = Get-ItemProperty $_.PSPath
        if ($v.ProfileName -match '^Yggdrasil +\d+$') {
            Remove-Item $_.PSPath -Recurse -Force; $stray++
        }
    }
    Get-ChildItem $sigs | ForEach-Object {
        $v = Get-ItemProperty $_.PSPath
        if (($v.Description -match '^Yggdrasil +\d+$') -or ($v.FirstNetwork -match '^Yggdrasil +\d+$')) {
            Remove-Item $_.PSPath -Recurse -Force; $stray++
        }
    }
    if ($stray -gt 0) { Write-Output ("second pass: removed {0} late stale keys" -f $stray) }
}
