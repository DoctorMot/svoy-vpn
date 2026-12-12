# Обновление существующей установки «Свой VPN». Новые профили сохраняются локально.
param(
    [string]$Server = '',
    [ValidateRange(1,65535)][int]$Port = 22,
    [switch]$Download,
    [switch]$Verify
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$Utf8 = [Text.UTF8Encoding]::new($false,$true)
$version = '2.2.1'
$expected = @{
    'vpn'='d31b0c663aca9a21d29eef73e8b9d1461e6e4275f4db5a78ef1514d4d457fb50'
    'transports.py'='2d04e11ea5361dbd6e9f187aed8609d41e61356b195c09ddcafd63abb718c284'
    'profiles.py'='5cbac149796e9eb56aa978d42320dd223a284621a888843d70c556abad3c1bc4'
    'awg.py'='3b3e6363020f72566adadc631898b9900b46c4aab5eedbeddfa04551c32b57b4'
    'upgrade.py'='7051e39973199febb343d97121bd95398e12ee383e09558aaaf563a43d596314'
}

function Read-Bundle {
    $files = @{}
    foreach ($name in $expected.Keys) {
        $path = Join-Path $PSScriptRoot "server\$name"
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Не найден файл server\$name. Распакуй ZIP целиком в новую папку." }
        $bytes = $Utf8.GetBytes(([IO.File]::ReadAllText($path,$Utf8) -replace '\r\n',([string][char]10)))
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hex = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
        finally { $sha.Dispose() }
        if ($hex -ne $expected[$name]) { throw "Контрольная сумма $name не совпала. Распакуй заново весь архив." }
        $files[$name] = [Convert]::ToBase64String($bytes)
    }
    return $files
}

function New-Payload([hashtable]$Files, [string]$Action, [string]$Key, [string]$Address) {
    # Wire format is ASCII. No user input is interpolated in the remote command.
    $envelope = @{ files=$Files; action=$Action; user=$Key; server=$Address } | ConvertTo-Json -Compress
    $entry = 'packet = ' + $envelope
    $runner = @'
import base64, os, pathlib, signal, subprocess, sys, tempfile
signal.signal(signal.SIGHUP,signal.SIG_IGN)
os.umask(0o077)
with tempfile.TemporaryDirectory() as folder:
    for name in ("upgrade.py","vpn","transports.py","profiles.py","awg.py"):
        (pathlib.Path(folder)/name).write_bytes(base64.b64decode(packet["files"][name],validate=True))
    result = subprocess.run([sys.executable, "-IB", folder+"/upgrade.py", "--return-files",
        packet["action"], packet["user"], packet["server"]])
sys.exit(result.returncode)
'@
    return $entry + [char]10 + $runner
}

function Read-ProfileNumber([string]$Packet) {
    # Only the project's ASCII key names are safe to print in a console.
    try {
        if ($Packet.Length -gt 524288) { throw 'size' }
        $json = [Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String($Packet))
        if ($json -cnotmatch '\A\s*\[\s*"[A-Za-z0-9_-]{1,32}"(?:\s*,\s*"[A-Za-z0-9_-]{1,32}")*\s*\]\s*\z') {
            throw 'format'
        }
        [string[]]$names = $json | ConvertFrom-Json -ErrorAction Stop
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($name in $names) {
            if (-not $seen.Add($name)) { throw 'duplicate' }
        }
    } catch { throw 'Сервер прислал некорректный список ключей.' }

    Write-Host ''
    Write-Host 'Какому устройству нужен профиль?' -ForegroundColor Cyan
    Write-Host 'Выбери номер из списка в течение 3 минут. Имя печатать не нужно.'
    for ($i = 0; $i -lt $names.Count; $i++) {
        Write-Host ('  {0}  {1}' -f ($i + 1), $names[$i])
    }
    while ($true) {
        $answer = Read-Host 'Введи номер и нажми Enter. Для отмены введи 0'
        if ($null -eq $answer) { return 0 }
        $answer = $answer.Trim()
        if ($answer -ceq '0') { return 0 }
        if ($answer -cmatch '\A[1-9][0-9]{0,7}\z' -and [int]$answer -le $names.Count) {
            return [int]$answer
        }
        Write-Host "Введи число от 1 до $($names.Count)." -ForegroundColor Yellow
    }
}

function New-ProfileSessionInfo([string]$Address, [int]$Port) {
    if ($Port -lt 1 -or $Port -gt 65535 -or $Address -cnotmatch '\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}\z' -or
        -not ($Address -as [ipaddress]) -or ([ipaddress]$Address).ToString() -cne $Address) {
        throw 'Проверь IPv4 и порт SSH.'
    }
    # .NET Framework can prepend the console's UTF-8 BOM when opening the pipe.
    # Read just one line so stdin is still usable for the subsequent selection.
    $remote = "python3 -IBu -c 'import sys,base64;s=sys.stdin.buffer.readline().lstrip(bytes((239,187,191)));exec(base64.b64decode(s.rstrip(),validate=True))'"
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = "$env:SystemRoot\System32\OpenSSH\ssh.exe"
    $info.Arguments = "-F none -T -a -x -p $Port -o StrictHostKeyChecking=yes -o UpdateHostKeys=no " +
        '-o ClearAllForwardings=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 ' +
        "-o ServerAliveCountMax=5 -o NumberOfPasswordPrompts=2 root@$Address `"$remote`""
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.StandardOutputEncoding = [Text.Encoding]::ASCII
    # Keep the console and stderr attached so OpenSSH handles the password directly.
    return $info
}

function Invoke-SessionExchange([Diagnostics.ProcessStartInfo]$Info, [string]$Payload) {
    $packet = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Payload))
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $Info
    $started = $false
    $selected = $false
    $cancelled = $false
    $reply = $null
    $connectionError = @'
SSH недоступен или связь прервалась. Сравни ошибку выше с подсказками.
  Permission denied   Проверь пароль root, раскладку и Caps Lock.
  timed out / refused   Проверь адрес и состояние сервера в панели хостера.
  Host key verification failed   Сверь отпечаток ключа SSH в консоли хостера.
Если соединение оборвалось во время обновления, проверь состояние командой
vpn extra status в консоли сервера. Для скачивания готового комплекта есть пункт 2.
'@
    try {
        try { $started = $process.Start() } catch { throw 'Не удалось запустить OpenSSH.' }
        if (-not $started) { throw 'Не удалось запустить OpenSSH.' }
        $pipe = $process.StandardInput.BaseStream
        try {
            # The two wire messages are ASCII in every console code page.
            $bytes = [Text.Encoding]::ASCII.GetBytes($packet + [char]10)
            $pipe.Write($bytes, 0, $bytes.Length)
            $pipe.Flush()
            while ($null -ne ($line = $process.StandardOutput.ReadLine())) {
                if ($line.StartsWith('SV2_KEYS:', [StringComparison]::Ordinal)) {
                    if ($selected -or $null -ne $reply) { throw 'Сервер повторно запросил выбор ключа.' }
                    $choiceTime = [Diagnostics.Stopwatch]::StartNew()
                    $number = Read-ProfileNumber $line.Substring(9)
                    if ($choiceTime.Elapsed.TotalSeconds -ge 180) {
                        throw 'На выбор устройства было 3 минуты. Запусти мастер ещё раз и выбери номер из списка.'
                    }
                    if ($number) { Write-Host 'Номер выбран. Дождись ответа сервера.' }
                    $selected = $true
                    $cancelled = $number -eq 0
                    $bytes = [Text.Encoding]::ASCII.GetBytes([string]$number + [char]10)
                    $pipe.Write($bytes, 0, $bytes.Length)
                    $pipe.Close()
                } elseif ($line.StartsWith('SV2:', [StringComparison]::Ordinal)) {
                    if ($null -ne $reply -or $cancelled -or $line.Length -gt 8000004) {
                        throw 'Неожиданный ответ сервера. Проверь vpn extra status.'
                    }
                    $reply = $line.Substring(4)
                    if (-not $selected) { $pipe.Close() }
                }
            }
            $process.WaitForExit()
        } catch [IO.IOException] { throw $connectionError }
        if ($process.ExitCode -eq 255) { throw $connectionError }
        if ($cancelled) { Write-Host 'Выбор отменён.'; return $null }
        if ($process.ExitCode -ne 0 -or -not $reply -or $reply.Length % 4 -ne 0 -or
            $reply -cnotmatch '\A[A-Za-z0-9+/]+={0,2}\z') {
            throw 'Не получен ответ об успехе. Посмотри сообщение сервера выше.'
        }
        return $reply
    } finally {
        if ($started) {
            try { $process.StandardInput.BaseStream.Close() } catch {}
            try { if (-not $process.WaitForExit(2000)) { $process.Kill() } } catch {}
        }
        $process.Dispose()
    }
}

function Invoke-ProfileSession([string]$Address, [int]$Port, [string]$Payload) {
    $info = New-ProfileSessionInfo $Address $Port
    if (-not (Test-Path -LiteralPath $info.FileName -PathType Leaf)) {
        throw 'Установи клиент OpenSSH из компонентов Windows.'
    }
    Write-Host "Подключаюсь к root@$Address по SSH. Порт $Port."
    Write-Host 'Дождись строки со словом password. Только тогда введи пароль root' -ForegroundColor Yellow
    Write-Host 'в этом окне и нажми Enter. Буквы и звёздочки не появятся.'
    Write-Host 'Если вход по ключу, запроса пароля может не быть.'
    Write-Host 'После входа дождись сообщения сервера. Не закрывай окно.'
    return Invoke-SessionExchange $info $Payload
}

function Save-Profiles([string]$Packet) {
    try {
        if ($Packet.Length -gt 8000000) { throw 'size' }
        $collection = $Utf8.GetString([Convert]::FromBase64String($Packet)) | ConvertFrom-Json
        if (-not $collection.'ALL.yaml') { throw 'missing' }
        foreach ($pair in $collection.PSObject.Properties) {
            if ($pair.Name -cnotmatch '\A(?:(?:ALL|AWG-51820|(?:VLESS|XHTTP|GRPC|HY2|TUIC|ANYTLS|SS|BRIDGE)-[A-Za-z0-9_.-]+)\.yaml|links\.txt)\z' -or
                $pair.Value -isnot [string]) { throw 'filename' }
        }
    } catch { throw 'Ответ не содержит корректного комплекта. Выбери пункт 2 для повторного скачивания.' }
    $label = 'V2'
    if ($collection.'ALL.yaml' -cmatch '\A# Профиль Clash Verge — ключ «([A-Za-z0-9_-]{1,32})», сервер [0-9.]+\r?\n') {
        $label = 'V2-' + $Matches[1]
    }
    $dir = Join-Path $env:LOCALAPPDATA ('Svoy-VPN\Profiles\' + $label + '-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
    [void][IO.Directory]::CreateDirectory($dir)
    foreach ($pair in $collection.PSObject.Properties) {
        $path = Join-Path $dir $pair.Name
        $stream = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {
            $bytes = $Utf8.GetBytes($pair.Value)
            $stream.Write($bytes,0,$bytes.Length)
        } finally { $stream.Dispose() }
    }
    return $dir
}

function Write-Step([int]$Number, [int]$Total, [string]$Title) {
    Write-Host ''
    Write-Host "Шаг $Number из $Total. $Title" -ForegroundColor Cyan
}

function Read-Option([string]$Prompt, [string[]]$Allowed, [switch]$Confirmation) {
    while ($true) {
        $raw = Read-Host $Prompt
        if ($null -eq $raw) { return '0' }
        $choice = $raw.Trim()
        if ($choice -cin $Allowed) { return $choice }
        if ($Confirmation) {
            if ($choice -in 'да','д','yes','y') { return '1' }
            if ($choice -in 'нет','н','no','n') { return '0' }
            Write-Host 'Введи 1 и нажми Enter, чтобы продолжить. Для отмены введи 0 и нажми Enter.' -ForegroundColor Yellow
        } else {
            Write-Host "Введи один номер из списка ($($Allowed -join ', ')) и нажми Enter." -ForegroundColor Yellow
        }
    }
}

function Show-Menu {
    Write-Host 'Что хочешь сделать?'
    Write-Host '  1   Обновить VPN на сервере и сразу проверить его на этом ПК' -ForegroundColor Green
    Write-Host '  2   Скачать профили одного устройства без проверки'
    Write-Host '  3   Только проверить уже скачанный профиль без пароля'
    Write-Host ''
    Write-Host 'Управление устройствами'
    Write-Host '  4   Отключить дополнительные способы подключения у всех'
    Write-Host '  5   Добавить новый телефон или компьютер'
    Write-Host '  6   Включить дополнительные способы подключения одному устройству'
    Write-Host '  0   Выйти'
    Write-Host ''
    Write-Host 'Первый запуск? Введи 1 и нажми Enter. Сначала увидишь адрес сервера.' -ForegroundColor Cyan
    Write-Host 'Уже скачал профили и хочешь повторить тест? Введи 3 и нажми Enter.'
    return Read-Option 'Твой выбор' @('1','2','3','4','5','6','0')
}

function Test-Address([string]$Address) {
    return ($Address -cmatch '\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}\z' -and
            ($Address -as [ipaddress]) -and ([ipaddress]$Address).ToString() -ceq $Address)
}

function Get-SavedAddress {
    if ($Server) {
        if (-not (Test-Address $Server)) { throw 'Проверь IPv4, указанный в параметре -Server.' }
        return $Server
    }
    $file = Join-Path $PSScriptRoot 'server.txt'
    if (Test-Path -LiteralPath $file -PathType Leaf) {
        $address = [IO.File]::ReadAllText($file).Trim()
        if (-not (Test-Address $address)) {
            throw 'Проверь server.txt. В файле должна быть одна строка с IPv4 сервера без порта и пробелов.'
        }
        return $address
    }
    return ''
}

function Read-AddressForUpdate {
    $address = Get-SavedAddress
    if ($address) { return $address }
    Write-Host 'Скопируй IPv4 из личного кабинета хостера. Например, 203.0.113.10.'
    while ($true) {
        $value = Read-Host 'Вставь адрес и нажми Enter. Для отмены введи 0'
        if ($null -eq $value -or $value.Trim() -eq '0') { return '' }
        if (Test-Address $value.Trim()) { return $value.Trim() }
        Write-Host 'Нужны четыре числа с точками. Убери ssh, root@ и номер порта.' -ForegroundColor Yellow
    }
}

function Show-TestPreparation {
    Write-Host 'Перед проверкой отключи другие VPN и выйди из Clash Verge.'
    Write-Host 'Нажми правой кнопкой на значок Clash рядом с часами и выбери «Выход».'
    if (Get-Process -Name 'clash-verge','verge-mihomo','verge-mihomo-alpha','mihomo' -ErrorAction SilentlyContinue) {
        Write-Host 'Сейчас Clash или его ядро ещё запущено. Проверь, что TUN выключен.' -ForegroundColor Yellow
    }
}

function Find-RecentProfile([string]$Address) {
    # Only look at our own exports and read the header, never arbitrary profile contents.
    $parent = Join-Path $env:LOCALAPPDATA 'Svoy-VPN\Profiles'
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { return }
    $dirs = Get-ChildItem -LiteralPath $parent -Directory -Filter 'V2-*' -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -cmatch '^V2-(?:[A-Za-z0-9_-]{1,32}-)?[0-9]{8}-[0-9]{6}-[0-9]{3}$' -and
                       -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
        Sort-Object { $_.Name.Substring($_.Name.Length - 19) } -Descending
    foreach ($dir in $dirs) {
        $item = Get-Item -LiteralPath (Join-Path $dir.FullName 'ALL.yaml') -ErrorAction SilentlyContinue
        if (-not $item -or $item.PSIsContainer -or $item.Length -gt 1048576 -or
            ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        $header = Get-Content -LiteralPath $item.FullName -Encoding UTF8 -TotalCount 1 -ErrorAction SilentlyContinue
        if ($header -cmatch '\A# Профиль Clash Verge — ключ «([A-Za-z0-9_-]{1,32})», сервер ([0-9.]+)\z') {
            $name = $Matches[1]
            $ip = $Matches[2]
            if ((Test-Address $ip) -and (-not $Address -or $ip -ceq $Address)) {
                return [pscustomobject]@{ File=$item.FullName; Key=$name; Address=$ip; Date=$item.LastWriteTime.ToString('dd.MM.yyyy HH:mm') }
            }
        }
    }
}

function Show-File([string]$File) {
    Write-Host $File
    try { Start-Process -FilePath "$env:SystemRoot\explorer.exe" -ArgumentList ('/select,"' + $File + '"') }
    catch { Write-Host 'Проводник не открылся. Скопируй путь выше и открой папку вручную.' -ForegroundColor Yellow }
}

function Show-Import([string]$Path, [string]$Node) {
    $leaf = Split-Path -Leaf $Path
    Write-Host "Файл для Clash Verge     $leaf" -ForegroundColor Green
    Show-File $Path
    Write-Host ''
    Write-Host '1. Открой Clash Verge и перейди в «Профили».'
    Write-Host "2. Перетащи выделенный файл $leaf из Проводника и нажми на новый профиль."
    Write-Host '3. В разделе «Прокси» выбери «Правила».'
    if ($Node) { Write-Host "   В группе PROXY выбери $Node." }
    Write-Host '4. Включи режим TUN и открой нужный сайт или приложение.'
    if ($Node -eq 'SS-8388') { Write-Host 'Этот профиль подходит для TCP. Для приложений с UDP нужен другой профиль.' }
    Write-Host 'YAML и links.txt содержат ключи. Для диагностики их пересылать нельзя.'
}

function Invoke-GuidedCheck([string]$Path, [string]$Address, [switch]$AfterUpdate, [switch]$Bundle) {
    $total = if ($AfterUpdate) { 4 } else { 3 }
    Write-Step ($total - 1) $total 'Проверка соединения с этого ПК'
    if ($Path) { Write-Host "Проверяю $(Split-Path -Leaf $Path). Оставь Clash закрытым до конца проверки." }
    Write-Host 'Проверка займёт несколько минут. В конце увидишь имя профиля или отчёт.'
    $selected = $null
    $outcome = $null
    & "$PSScriptRoot\check.ps1" -Guided -ProfilePath $Path -ExpectedServer $Address -Suggested ([ref]$selected) -Outcome ([ref]$outcome)
    Write-Step $total $total 'Результат'
    if (-not $outcome) { throw 'Проверка не завершилась. Запусти start.cmd и выбери пункт 3.' }
    $hasReport = $outcome.Report -and (Test-Path -LiteralPath $outcome.Report -PathType Leaf)
    if ($outcome.Status -eq 'ok' -and $selected -and $outcome.Profile) {
        Write-Host $outcome.Message -ForegroundColor Green
        $chosen = $outcome.Profile
        if ($Bundle -and $selected -cmatch '\A(?:AWG-51820|(?:HY2|TUIC|SS|ANYTLS|XHTTP|VLESS|GRPC)-[0-9]+(-MLKEM)?)\z') {
            $single = Join-Path (Split-Path -Parent $chosen) "$selected.yaml"
            if (Test-Path -LiteralPath $single -PathType Leaf) { $chosen = $single }
        }
        Show-Import $chosen $selected
        if ($hasReport) { Write-Host "Отчёт сохранён в $($outcome.Report)" }
        return
    }
    if ($AfterUpdate) { Write-Host 'Обновление сервера завершено. Профили уже скачаны.' }
    Write-Host $outcome.Message -ForegroundColor Yellow
    if ($outcome.Status -eq 'cancel') {
        if ($AfterUpdate) { Write-Host 'Когда будешь готов, запусти start.cmd и выбери пункт 3.' }
        return
    }
    if ($hasReport) {
        Write-Host 'Для разбора отправь только этот TXT. Проводник выделит его в папке.'
        Show-File $outcome.Report
    }
    Write-Host 'Для повторной проверки запусти start.cmd и выбери 3. Обновлять сервер заново не нужно.'
    if ($outcome.Status -eq 'error') { throw 'Проверка остановлена. Подсказка выше.' }
}

function Invoke-LocalCheck {
    Write-Step 1 3 'Проверка без изменений на сервере'
    Show-TestPreparation
    $address = Get-SavedAddress
    $recent = Find-RecentProfile $address
    $path = ''
    if ($recent) {
        Write-Host ''
        Write-Host "Последний комплект     $($recent.Key)     $($recent.Address)     $($recent.Date)" -ForegroundColor Cyan
        Write-Host '  1   Проверить все варианты из этого комплекта (ALL.yaml)'
        Write-Host '  2   Выбрать другой файл YAML в Проводнике'
        $pick = Read-Option 'Введи 1 или 2 и нажми Enter. Для отмены введи 0' @('1','2','0')
        if ($pick -eq '0') { Write-Host 'Проверка отменена.'; return }
        if ($pick -eq '1') { $path=$recent.File; $address=$recent.Address }
    } else {
        Write-Host 'Готового комплекта здесь пока нет. Для первого обновления выбери пункт 1 в главном меню.'
        Write-Host 'Если у тебя уже есть YAML, открой его в следующем окне.'
        if ((Read-Option 'Введи 1 и нажми Enter для выбора файла или 0 для отмены' @('1','0')) -eq '0') {
            Write-Host 'Проверка отменена.'
            return
        }
    }
    Invoke-GuidedCheck $path $address -Bundle:([bool]$path)
}

function Invoke-V2 {
    if ($Verify) {
        $null = Read-Bundle
        Write-Host "Свой VPN $version. Контрольные суммы файлов совпали."
        return
    }
    Write-Host ''
    Write-Host "Свой VPN $version    |    Помощник для Windows" -ForegroundColor Cyan
    Write-Host ''
    $answer = if ($Download) { '2' } else { Show-Menu }
    switch ($answer) {
        '0' { return }
        '1' { $action='sync' }
        '2' { $action='profile' }
        '3' { Invoke-LocalCheck; return }
        '4' { $action='off' }
        '5' { $action='new' }
        '6' { $action='install' }
    }

    if ($action -eq 'sync' -and -not (Test-Path -LiteralPath "$PSScriptRoot\check.ps1" -PathType Leaf)) {
        throw 'Нет файла check.ps1. Распакуй ZIP целиком и запусти start.cmd из новой папки.'
    }
    $files = Read-Bundle
    $total = if ($action -eq 'sync') { 4 } else { 3 }
    Write-Step 1 $total 'Проверь адрес сервера'
    $address = Read-AddressForUpdate
    if (-not $address) { Write-Host 'Отменено. Подключения к серверу не было.'; return }
    Write-Host "Сервер     $address" -ForegroundColor Cyan
    Write-Host 'Сверь адрес с личным кабинетом хостера. Повторно вводить его не нужно.'
    Write-Host ''
    $key = ''
    switch ($action) {
        'sync' {
            Show-TestPreparation
            Write-Host ''
            Write-Host 'Мастер обновит сервер для всех действующих устройств и скачает один комплект.'
            Write-Host 'Ключи сохранятся. Доступ, отключённый в версии 2.1, останется закрытым.'
            Write-Host 'Если доступ нужен только одному устройству, отмени и выбери пункт 6.'
            Write-Host 'На этом ПК проверка начнётся сама. Выбирать файл заранее не нужно.'
            $verb = 'обновить и проверить'
        }
        'profile' {
            Write-Host 'Скачается один комплект. Службы продолжат работу. Проверки не будет.'
            $verb = 'скачать'
        }
        'new' {
            Write-Host 'У нового устройства будет свой ключ. Во время перезапуска связь ненадолго прервётся.'
            while ($true) {
                $inputName = Read-Host 'Нажми Enter для автоматического имени или введи своё, например phone'
                if ($null -eq $inputName) { return }
                $key = $inputName.Trim()
                if (-not $key -or $key -cmatch '\A[A-Za-z0-9_-]{1,32}\z') { break }
                Write-Host 'В имени можно использовать до 32 латинских букв, цифры, дефис и знак _.' -ForegroundColor Yellow
            }
            $verb = 'создать ключ и скачать профили'
        }
        'install' {
            Write-Host 'Включу дополнительные способы подключения для одного устройства.'
            Write-Host 'Если их отключали для этого ключа, доступ вернётся.'
            $verb = 'включить и скачать профили'
        }
        'off' {
            Write-Host 'Дополнительные способы подключения отключатся у ВСЕХ устройств.' -ForegroundColor Yellow
            Write-Host 'Их ключи будут удалены. Основной VLESS останется доступен.'
            $confirm = Read-Host 'Для отключения введи OFF заглавными буквами и нажми Enter. Для отмены введи 0'
            if ($null -eq $confirm -or $confirm.Trim() -cne 'OFF') { Write-Host 'Отключение отменено.'; return }
        }
    }
    if ($action -in 'sync','install','new') {
        Write-Host 'Мастер перезапустит дополнительные службы и разрешит их порты в активном UFW.'
    }
    if ($action -ne 'off') {
        Write-Host ''
        Write-Host "Чтобы $verb, введи 1 и нажми Enter." -ForegroundColor Yellow
        $confirm = Read-Option '1 = продолжить, 0 = отменить' @('1','0') -Confirmation
        if ($confirm -eq '0') { Write-Host 'Отменено. Подключения к серверу не было.'; return }
    }

    Write-Step 2 $total 'Вход на сервер'
    if ($action -eq 'sync') {
        Write-Host 'Мастер выберет ключ clash или единственный ключ. Если появится список,'
        Write-Host 'выбери номер этого компьютера. После скачивания тест начнётся сам.'
    }
    $payload = New-Payload $files $action $key $address
    $response = Invoke-ProfileSession $address $Port $payload
    if (-not $response) { return }
    if ($action -eq 'off') {
        Write-Step 3 $total 'Дополнительные подключения отключены'
        Write-Host 'Выбери прежний профиль VLESS в Clash Verge.'
        return
    }

    try { $dir = Save-Profiles $response }
    catch {
        throw 'Сервер ответил, но сохранить комплект не удалось. Проверь место на диске и выбери пункт 2 для скачивания. Повторно создавать ключ не нужно.'
    }
    $all = Join-Path $dir 'ALL.yaml'
    Write-Host ''
    Write-Host 'Профили скачаны.' -ForegroundColor Green
    Write-Host $dir
    if ($action -eq 'sync') {
        Invoke-GuidedCheck $all $address -AfterUpdate -Bundle
    } else {
        Write-Step 3 $total 'Комплект готов'
        Write-Host 'Проверка не запускалась. Для теста на этом ПК открой start.cmd и выбери 3.'
        Write-Host 'В ALL.yaml собраны все варианты. Передавай файл только владельцу устройства.'
        Show-File $all
    }
}

try { Invoke-V2 } catch { Write-Host $_.Exception.Message -ForegroundColor Red; exit 1 }
