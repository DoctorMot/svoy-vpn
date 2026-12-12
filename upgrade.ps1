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
$version = '2.1.1'
$expected = @{
    'vpn'='ea445652fd733fce229d5f1da9560a2da655f0a3b5f9fe9e725300c6da426b97'
    'transports.py'='2d04e11ea5361dbd6e9f187aed8609d41e61356b195c09ddcafd63abb718c284'
    'profiles.py'='ed3a7bdcee7eda3514ce5480329c4f5cbd8a08b948631d2aab5cea94a9ab926f'
    'upgrade.py'='53cd6cd80476b19cc474d5b7b88adc0ab6a9127dbfd388b3446bb803da42d95d'
}

function Read-Bundle {
    $files = @{}
    foreach ($name in $expected.Keys) {
        $path = Join-Path $PSScriptRoot "server\$name"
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
    for name in ("upgrade.py","vpn","transports.py","profiles.py"):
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

    Write-Host 'Выбери ключ для этого устройства. Скачаются только его профили.' -ForegroundColor Cyan
    for ($i = 0; $i -lt $names.Count; $i++) {
        Write-Host ('  {0}  {1}' -f ($i + 1), $names[$i])
    }
    while ($true) {
        $answer = ([string](Read-Host 'Номер ключа, Enter или 0 для отмены')).Trim()
        if (-not $answer -or $answer -ceq '0') { return 0 }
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
    $connectionError = 'SSH недоступен. При предупреждении о ключе хоста сверь его через панель хостера. Если связь прервалась, проверь vpn extra status.'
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
                    $number = Read-ProfileNumber $line.Substring(9)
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
    Write-Host 'Проверь адрес. Пароль при вводе в OpenSSH не отображается.'
    return Invoke-SessionExchange $info $Payload
}

function Save-Profiles([string]$Packet) {
    try {
        if ($Packet.Length -gt 8000000) { throw 'size' }
        $collection = $Utf8.GetString([Convert]::FromBase64String($Packet)) | ConvertFrom-Json
        if (-not $collection.'ALL.yaml') { throw 'missing' }
        foreach ($pair in $collection.PSObject.Properties) {
            if ($pair.Name -cnotmatch '^(ALL|(?:VLESS|XHTTP|GRPC|HY2|TUIC|ANYTLS|SS|BRIDGE)-[A-Za-z0-9_.-]+)\.yaml$|^links\.txt$' -or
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

function Invoke-V2 {
    $files = Read-Bundle
    if ($Verify) { Write-Host "Свой VPN $version. Контрольные суммы файлов совпали."; return }
    Write-Host "Свой VPN $version. Устройства и профили" -ForegroundColor Cyan
    if ($Download) { $answer = '2' }
    else {
        Write-Host '1  Обновить сервер для всех устройств и проверить VPN на этом ПК'
        Write-Host '2  Скачать профили одного устройства по номеру'
        Write-Host '3  Проверить локальный YAML без SSH'
        Write-Host '4  Отключить дополнительные входы у всех'
        Write-Host '5  Добавить новое устройство и скачать его профили'
        Write-Host '6  Включить дополнительные входы только для выбранного ключа'
        $answer = (Read-Host 'Номер пункта или Enter для выхода').Trim()
    }
    switch ($answer) {
        '1' { $action='sync' }
        '2' { $action='profile' }
        '3' { & "$PSScriptRoot\check.ps1"; return }
        '4' { $action='off' }
        '5' { $action='new' }
        '6' { $action='install' }
        ''  { return }
        default { throw 'Неизвестный пункт.' }
    }
    $address = $Server
    $file = Join-Path $PSScriptRoot 'server.txt'
    if (-not $address -and (Test-Path -LiteralPath $file -PathType Leaf)) { $address=[IO.File]::ReadAllText($file).Trim() }
    if (-not $address) { $address = (Read-Host 'IPv4 сервера').Trim() }
    if ($address -notmatch '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' -or -not ($address -as [ipaddress]) -or
        ([ipaddress]$address).ToString() -ne $address) { throw 'Нужен корректный IPv4.' }
    Write-Host "SSH root@$address, порт $Port" -ForegroundColor Cyan
    $key = ''
    if ($action -eq 'sync') {
        Write-Host 'Выйди из Clash Verge через трей и отключи другие VPN до конца проверки.'
        Write-Host 'Дополнительные входы получат все ключи Xray, кроме отозванных в 2.1. Старые ссылки сохранятся.'
        Write-Host 'Версия 2.0 не запоминала отзыв отдельных входов. Для выборочного доступа используй пункт 6.'
        Write-Host 'На ПК скачается один комплект. Импортируй новый YAML на каждом устройстве. Для скачивания без обновления выбери пункт 2.'
    } elseif ($action -eq 'new') {
        Write-Host 'Устройство получит отдельный ключ. Во время перезапуска Xray соединения кратко прервутся.'
        $key = (Read-Host 'Имя нового устройства латиницей или Enter для автоматического имени').Trim()
        if ($key -and $key -cnotmatch '\A[A-Za-z0-9_-]{1,32}\z') { throw 'Допускаются 1–32 символа, латиница, цифры, дефис и нижнее подчёркивание.' }
    } elseif ($action -eq 'install') {
        Write-Host 'Сервер покажет список ключей. Если ключ один, он будет выбран автоматически.'
        Write-Host 'У выбранного устройства включатся дополнительные входы, даже если ранее их отзывали.'
    } elseif ($action -eq 'profile') {
        Write-Host 'Загружу комплект одного устройства. Службы продолжат работу.'
    }
    if ($action -in 'sync','install','new') {
        Write-Host 'Обновятся помощник vpn и две дополнительные службы. Для них нужны UDP 443, 8443 и TCP 2053, 9443, 8388.'
        Write-Host 'Если UFW включён, скрипт добавит разрешения. При первой установке он скачает sing-box и проверит SHA-256.'
        if ((Read-Host 'Enter для продолжения, 0 для отмены').Trim() -ne '') { return }
    }
    if ($action -eq 'off') {
        Write-Host 'Удалятся ключи дополнительных входов у всех устройств. Основной Xray и ключи VLESS останутся.'
        if ((Read-Host 'Для отключения введи OFF').Trim() -cne 'OFF') { return }
    }
    $payload = New-Payload $files $action $key $address
    $response = Invoke-ProfileSession $address $Port $payload
    if (-not $response) { return }
    if ($action -eq 'off') { Write-Host 'Отключено. Вернись к прежнему профилю.'; return }
    $dir = Save-Profiles $response
    Write-Host "Профили сохранены в $dir" -ForegroundColor Green
    Write-Host 'YAML и links.txt содержат ключи. Передавай их только владельцу устройства.'
    $all = Join-Path $dir 'ALL.yaml'
    $selected = $null
    try {
        if ($action -eq 'sync') {
            Write-Host 'Проверяю каждый вход с этого ПК. Проверка может занять несколько минут.'
            & "$PSScriptRoot\check.ps1" -ProfilePath $all -Suggested ([ref]$selected)
        }
    } finally {
        if ($selected -and (Test-Path -LiteralPath (Join-Path $dir "$selected.yaml") -PathType Leaf)) {
            $chosen = Join-Path $dir "$selected.yaml"
            Write-Host "Для Clash выбери $selected.yaml. Обе короткие проверки прошли в каждом раунде, затем удалось скачать 64 КиБ." -ForegroundColor Green
        } else {
            $chosen = $all
            if ($action -eq 'sync') {
                Write-Host 'Пока нет рекомендации. Проверь результат в отчёте. ALL.yaml содержит все варианты для ручного выбора.' -ForegroundColor Yellow
            } else {
                Write-Host 'Для Clash открой ALL.yaml или нужный отдельный профиль. Проверить файл можно через пункт 3.' -ForegroundColor Green
            }
        }
        try { Start-Process -FilePath "$env:SystemRoot\explorer.exe" -ArgumentList ('/select,"' + $chosen + '"') }
        catch { Write-Host "Открой $dir" }
    }
}
try { Invoke-V2 } catch { Write-Host $_.Exception.Message -ForegroundColor Red; exit 1 }
