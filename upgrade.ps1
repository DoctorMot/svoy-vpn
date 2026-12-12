# Обновление существующей установки «Свой VPN». Новые профили сохраняются локально.
param(
    [string]$Server = '',
    [ValidateRange(1,65535)][int]$Port = 22,
    [switch]$Verify
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$Utf8 = [Text.UTF8Encoding]::new($false,$true)
$version = '2.0.0'
$expected = @{
    'vpn'='83c33d58b995e9cb5acc92b5325d38016f06f34d504e7089c6345ef91b48c338'
    'transports.py'='2d04e11ea5361dbd6e9f187aed8609d41e61356b195c09ddcafd63abb718c284'
    'profiles.py'='9f588ba562de2df9bcaff294cfa8c59eabf9afba12717d4e481b0de573233c8b'
    'upgrade.py'='b03f861743c6ba7d1ed3180cdf63fe6b3b9a6b60022ee6810576289102d50f4b'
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
        packet["action"], packet["user"], packet["server"]],stdin=subprocess.DEVNULL)
sys.exit(result.returncode)
'@
    return $entry + [char]10 + $runner
}

function Select-Key([string]$Address) {
    Write-Host 'Укажи имя существующего ключа этого ПК. Если забыл, нажми Enter и выбери старый YAML.'
    $key = (Read-Host 'Имя ключа или Enter').Trim()
    if (-not $key) {
        Add-Type -AssemblyName System.Windows.Forms
        $picker = New-Object System.Windows.Forms.OpenFileDialog
        try {
            $picker.Title = 'Исходный профиль из «Свой VPN»'
            $picker.Filter = 'Профиль|*.yaml;*.yml'
            $picker.InitialDirectory = [Environment]::GetFolderPath('Desktop')
            if ($picker.ShowDialog() -ne 'OK') { throw 'Отменено.' }
            $reader = [IO.File]::OpenText($picker.FileName)
            try { $header = $reader.ReadLine() } finally { $reader.Dispose() }
            if ($header -notmatch '^# Профиль Clash Verge — ключ «([a-zA-Z0-9_-]{1,32})», сервер ([0-9.]+)\s*$') {
                throw 'Не узнал заголовок YAML. Укажи имя ключа вручную. Список на сервере показывает vpn list.'
            }
            if ($Matches[2] -ne $Address) { throw 'Профиль от другого сервера. Проверь адрес.' }
            $key = $Matches[1]
        } finally { $picker.Dispose() }
    }
    if ($key -cnotmatch '^[A-Za-z0-9_-]{1,32}$') { throw 'Недопустимое имя ключа.' }
    return $key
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
    $dir = Join-Path $env:LOCALAPPDATA ('Svoy-VPN\Profiles\V2-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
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
    Write-Host "Свой VPN $version. Действующий сервер" -ForegroundColor Cyan
    Write-Host 'Перед началом выйди из Clash Verge через трей и отключи другие VPN.'
    Write-Host '1  Добавить или обновить входы для ключа, скачать и проверить все варианты'
    Write-Host '2  Только скачать и проверить уже установленные профили'
    Write-Host '3  Только проверить файл YAML с этого компьютера'
    Write-Host '4  Отключить дополнительные входы для всех пользователей'
    Write-Host 'Enter для выхода'
    $answer = (Read-Host 'Выбери пункт').Trim()
    switch ($answer) {
        '1' { $action='install' }
        '2' { $action='profile' }
        '3' { & "$PSScriptRoot\check.ps1"; return }
        '4' { $action='off' }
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
    if ($action -ne 'off') { $key = Select-Key $address }
    if ($action -eq 'install') {
        Write-Host "Ключ «$key». Обновятся помощник vpn и две дополнительные службы. Основной Xray продолжит работу."
        Write-Host 'Новые порты UDP 443 и 8443, TCP 2053, 9443 и 8388. В активный UFW добавятся разрешения.'
        Write-Host 'При первом запуске сервер скачает проверенную по SHA-256 сборку sing-box с GitHub.'
        if ((Read-Host 'Для установки введи 2.0').Trim() -ne '2.0') { return }
    }
    if ($action -eq 'off') {
        Write-Host 'Удалятся ключи дополнительных входов у всех устройств. Основной Xray и ключи VLESS останутся.'
        if ((Read-Host 'Для отключения введи OFF').Trim() -cne 'OFF') { return }
    }
    $ssh = "$env:SystemRoot\System32\OpenSSH\ssh.exe"
    if (-not (Test-Path -LiteralPath $ssh)) { throw 'Установи клиент OpenSSH из компонентов Windows.' }
    $payload = New-Payload $files $action $key $address
    $opts = @('-F','none','-T','-a','-x','-p',"$Port",'-o','StrictHostKeyChecking=yes',
              '-o','UpdateHostKeys=no','-o','ClearAllForwardings=yes','-o','ConnectTimeout=15',
              '-o','ServerAliveInterval=15','-o','ServerAliveCountMax=5','-o','NumberOfPasswordPrompts=2',
              "root@$address",'python3 -IB -')
    Write-Host 'Проверь адрес. Пароль при вводе в OpenSSH не отображается.'
    $response = @($payload | & $ssh @opts | Where-Object { $_ -clike 'SV2:*' })
    $code = $LASTEXITCODE
    if ($code -eq 255) { throw 'SSH недоступен. При предупреждении о ключе хоста сверь его через панель хостера. Если связь прервалась, проверь vpn extra status.' }
    if ($code -ne 0 -or $response.Count -ne 1) { throw 'Не получен ответ об успехе. Посмотри сообщение сервера выше.' }
    if ($action -eq 'off') { Write-Host 'Отключено. Вернись к прежнему профилю.'; return }
    $dir = Save-Profiles $response[0].Substring(4)
    Write-Host "Профили сохранены в $dir" -ForegroundColor Green
    Write-Host 'В YAML и links.txt находятся секреты доступа. Не отправляй их.'
    $all = Join-Path $dir 'ALL.yaml'
    Write-Host 'Проверяю каждый вход с этого ПК. Проверка может занять несколько минут.'
    $selected = $null
    try { & "$PSScriptRoot\check.ps1" -ProfilePath $all -Suggested ([ref]$selected) }
    finally {
        if ($selected -and (Test-Path -LiteralPath (Join-Path $dir "$selected.yaml") -PathType Leaf)) {
            $chosen = Join-Path $dir "$selected.yaml"
            Write-Host "Для Clash выбери $selected.yaml. Через этот вход обе проверки прошли в каждом раунде." -ForegroundColor Green
        } else {
            $chosen = $all
            Write-Host 'Пока нет рекомендации. Проверь результат в отчёте. ALL.yaml содержит все варианты для ручного выбора.' -ForegroundColor Yellow
        }
        try { Start-Process -FilePath "$env:SystemRoot\explorer.exe" -ArgumentList ('/select,"' + $chosen + '"') }
        catch { Write-Host "Открой $dir" }
    }
}
try { Invoke-V2 } catch { Write-Host $_.Exception.Message -ForegroundColor Red; exit 1 }
