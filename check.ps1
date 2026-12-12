# Проверка профиля «Свой VPN» под Windows PowerShell 5.1.
# Отдельное ядро Mihomo получает только узлы из профиля через stdin. Каждый
# локальный прокси закреплён за одним узлом, без TUN и системного прокси.
param([string]$ProfilePath, [string]$CorePath)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

function Select-LocalFile([string]$Title, [string]$Filter) {
    Add-Type -AssemblyName System.Windows.Forms
    $dialog = New-Object System.Windows.Forms.OpenFileDialog
    try {
        $dialog.Title = $Title
        $dialog.Filter = $Filter
        $dialog.InitialDirectory = [Environment]::GetFolderPath('Desktop')
        if ($dialog.ShowDialog() -ne 'OK') { throw 'Выбор файла отменён.' }
        return $dialog.FileName
    } finally { $dialog.Dispose() }
}

function Find-Mihomo {
    foreach ($folder in @($env:ProgramFiles, $env:LOCALAPPDATA, "$env:LOCALAPPDATA\Programs", ${env:ProgramFiles(x86)})) {
        if (-not $folder) { continue }
        foreach ($app in 'Clash Verge', 'Clash Verge Rev') {
            $binary = Join-Path $folder "$app\verge-mihomo.exe"
            if (Test-Path -LiteralPath $binary -PathType Leaf) { return $binary }
        }
    }
    return Select-LocalFile 'Выбери verge-mihomo.exe в папке установленного Clash Verge' 'Mihomo|verge-mihomo.exe;verge-mihomo-alpha.exe;mihomo.exe'
}

function Read-ProjectNodes([string]$Path) {
    # Читаем только формат, который создаёт vpn yaml. Настройки, правила и
    # команды из исходного YAML не выполняются и не передаются новому ядру.
    $inNodes = $false
    $entries = @()
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        if ($line -match '^proxies:\s*$') { $inNodes = $true; continue }
        if (-not $inNodes) { continue }
        if ($line -match '^[^\s#]') { break }
        if ($line -match '^  - name:\s*(\S+)\s*$') {
            $item = @{ name = $Matches[1] }
            $entries += $item
        } elseif ($entries.Count -and $line -match '^    (?:  )?([a-z-]+):\s*"?([a-zA-Z0-9._/-]*)"?\s*$') {
            $item[$Matches[1]] = $Matches[2]
        }
    }
    if (-not $entries.Count) { throw 'Выбери исходный YAML, полученный через install.cmd или vpn yaml.' }
    $number = 0
    foreach ($item in $entries) {
        $number++
        if ($item.type -ne 'vless' -or $item.network -notin 'tcp','grpc' -or $item.tls -ne 'true' -or
            $item.server -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or -not ($item.server -as [ipaddress]) -or
            $item.port -notmatch '^\d{1,5}$' -or [int]$item.port -lt 1 -or [int]$item.port -gt 65535 -or
            -not ($item.uuid -as [guid]) -or -not $item.servername -or -not $item['public-key'] -or
            -not $item.ContainsKey('short-id') -or -not $item['client-fingerprint']) {
            throw "Узел №$number не соответствует формату «Свой VPN». Выбери исходный файл vpn yaml."
        }
        $node = @{
            name = "node-$number"; type = 'vless'; server = $item.server; port = [int]$item.port
            uuid = $item.uuid; network = $item.network; tls = $true; servername = $item.servername
            'client-fingerprint' = $item['client-fingerprint']
            'reality-opts' = @{ 'public-key' = $item['public-key']; 'short-id' = $item['short-id'] }
        }
        if ($item.network -eq 'grpc') {
            if (-not $item['grpc-service-name']) { throw 'В узле gRPC отсутствует имя сервиса.' }
            $node['grpc-opts'] = @{ 'grpc-service-name' = $item['grpc-service-name'] }
            $label = "GRPC-$($item.port)"
        } else {
            $node.flow = $item.flow
            $label = "VLESS-$($item.port)"
        }
        $bridge = $item.name -like 'BRIDGE-*'
        if ($bridge) { $label = "Мост №$number / $label" }
        [pscustomobject]@{ Label = $label; Bridge = $bridge; Proxy = $node; LocalPort = 0; Group = $false }
    }
}

function Read-AutoGroup([string]$Path, $Nodes) {
    # В профилях проекта порядок AUTO совпадает с порядком узлов. Восстанавливаем
    # только известные схемы, без загрузки произвольных URL или провайдеров.
    $yaml = [IO.File]::ReadAllText($Path)
    $match = [regex]::Match($yaml, '(?m)^  - name: AUTO\r?\n    type: (select|url-test|fallback)\s*$')
    if (-not $match.Success) { return }
    $type = $match.Groups[1].Value
    $group = @{ name = 'AUTO'; type = $type; proxies = @($Nodes.Proxy.name) }
    if ($type -ne 'select') {
        $group.url = 'https://cp.cloudflare.com/generate_204'
        $group.interval = 60
        if ($type -eq 'url-test') { $group.interval = 300; $group.tolerance = 50 }
    }
    [pscustomobject]@{ Label = "AUTO ($type)"; Proxy = $group; LocalPort = 0; Group = $true }
}

function Test-Socket([string]$Address, [int]$Port, [int]$Milliseconds) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $connection = $client.BeginConnect($Address, $Port, $null, $null)
        if (-not $connection.AsyncWaitHandle.WaitOne($Milliseconds)) { return 'timeout' }
        $client.EndConnect($connection)
        return 'OK'
    } catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [Net.Sockets.SocketException]) { return [string]$cause.SocketErrorCode }
        return 'error'
    } finally { $client.Close() }
}

function New-TestConfig($Nodes) {
    $listeners = @()
    foreach ($node in $Nodes) {
        do {
            $socket = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            try { $socket.Start(); $port = $socket.LocalEndpoint.Port }
            finally { $socket.Stop() }
        } while ($port -in $Nodes.LocalPort)
        $node.LocalPort = $port
        $listeners += @{
            name = "test-$port"; type = 'http'; listen = '127.0.0.1'; port = $port
            proxy = $node.Proxy.name
        }
    }
    $config = @{
        mode = 'rule'; ipv6 = $false; 'log-level' = 'warning'; 'tcp-concurrent' = $true
        listeners = $listeners; proxies = @($Nodes | Where-Object { -not $_.Group } | ForEach-Object { $_.Proxy })
        rules = @('MATCH,REJECT')
    }
    $groups = @($Nodes | Where-Object { $_.Group } | ForEach-Object { $_.Proxy })
    if ($groups.Count) { $config['proxy-groups'] = $groups }
    return $config | ConvertTo-Json -Depth 8 -Compress
}

function Test-WebRequest([string]$Url, [int]$Port, [string]$ExpectedIP) {
    $options = @('-q','--silent','--max-time','12','--max-filesize','512','--write-out','|%{http_code}')
    if ($Port) { $options += @('--proxy',"http://127.0.0.1:$Port",'--noproxy','example.invalid') }
    else { $options += @('--noproxy','*') }
    $answer = & "$env:SystemRoot\System32\curl.exe" @options $Url
    $code = $LASTEXITCODE
    if ($code) {
        switch ($code) {
            6  { return 'DNS' }
            7  { return 'connect' }
            28 { return 'timeout' }
            35 { return 'TLS' }
            60 { return 'certificate' }
            default { return "curl-$code" }
        }
    }
    $body, $status = ([string]$answer).Trim() -split '\|', 2
    if ($Url -like '*/generate_204' -and $status -eq '204') { return 'OK' }
    if ($status -notmatch '^\d{3}$') { return 'invalid-response' }
    if ($status -ne '200') { return "HTTP-$status" }
    if (-not ($body -as [ipaddress])) { return 'invalid-response' }
    if ($body -eq $ExpectedIP) { return 'VPN-IP' }
    return 'other-IP'
}

function Write-Result([string]$Line) {
    Write-Host $Line
    Add-Content -LiteralPath $report -Value $Line -Encoding UTF8
}

function Write-CoreSummary([string]$Logs) {
    # Сами журналы содержат адреса. В файл для отправки идут только категории.
    $patterns = [ordered]@{
        'Тайм-аут' = 'deadline exceeded|timed? ?out'
        'Сброс соединения' = 'connection reset|forcibly closed'
        'В соединении отказано' = 'connection refused|actively refused'
        'Проверка REALITY' = 'authentication failed|validation criteria|reality verification'
        'Сертификат' = 'x509|certificate'
        'Закрытие потока' = '\bEOF\b'
    }
    foreach ($category in $patterns.Keys) {
        $count = @($Logs -split "`n" | Where-Object { $_ -match $patterns[$category] }).Count
        if ($count) { Write-Result "Mihomo / $category — строк в журнале: $count" }
    }
}

function Invoke-Checks($Nodes, [string]$Server) {
    $rounds = 4
    $ipUrl = 'https://api.ipify.org'
    $control = Test-WebRequest $ipUrl 0 $Server
    Write-Result "Контроль без прокси: $control (other-IP обычно означает обычный выход в интернет)."
    if ($control -eq 'VPN-IP') { Write-Result 'Уже виден IP сервера. Проверь, выключены ли другие VPN и TUN.' }
    foreach ($node in $Nodes) {
        $tcpOK = 0
        $webOK = 0
        $ipOK = 0
        Write-Result "Узел $($node.Label)"
        for ($round = 1; $round -le $rounds; $round++) {
            if ($core.HasExited) { throw 'Ядро Mihomo остановилось до завершения проверки.' }
            $tcpInfo = ''
            if (-not $node.Group) {
                $timer = [Diagnostics.Stopwatch]::StartNew()
                $tcp = Test-Socket $node.Proxy.server $node.Proxy.port 4000
                $tcpInfo = "TCP=$tcp ($($timer.ElapsedMilliseconds) мс)  "
                if ($tcp -eq 'OK') { $tcpOK++ }
            }
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $ip = Test-WebRequest $ipUrl $node.LocalPort $Server
            $ipMs = $timer.ElapsedMilliseconds
            $web = Test-WebRequest 'https://www.gstatic.com/generate_204' $node.LocalPort $Server
            Write-Result "  $(Get-Date -Format HH:mm:ss)  $round/$rounds  ${tcpInfo}ipify=$ip (${ipMs} мс)  gstatic=$web"
            if ($ip -eq 'VPN-IP') { $ipOK++ }
            if ($web -eq 'OK') { $webOK++ }
            if ($round -lt $rounds) { Start-Sleep -Seconds 5 }
        }
        $tcpSummary = if ($node.Group) { '' } else { "TCP $tcpOK/$rounds, " }
        Write-Result "  Итого: ${tcpSummary}ожидаемый IP $ipOK/$rounds, HTTPS 204 $webOK/$rounds."
        if ($ipOK -eq $rounds -and $webOK -eq $rounds) {
            Write-Result '  За время теста оба сайта отвечали через узел.'
        } elseif (($ipOK -gt 0 -and $ipOK -lt $rounds) -or ($webOK -gt 0 -and $webOK -lt $rounds)) {
            Write-Result '  Результат менялся между попытками. Возможен плавающий сбой.'
        } elseif ($ipOK -eq 0 -and $webOK -eq 0) {
            if ($node.Group) { Write-Result '  AUTO не прошёл проверку. Сравни с отдельными узлами ниже.' }
            elseif ($tcpOK) { Write-Result '  TCP открывался, но подтвердить работу туннеля не удалось.' }
            else { Write-Result '  Нет TCP-соединения. Проверь порт и повтори тест на другой сети.' }
        } else {
            Write-Result '  Проверки расходятся. Один сайт может быть недоступен или у сервера другой адрес выхода.'
        }
    }
}

$core = $null
$started = $false
$work = $null
try {
    Write-Host 'Свой VPN. Проверка соединения с компьютера' -ForegroundColor Cyan
    Write-Host 'Закрой Clash Verge через трей и выключи другие VPN. Выбери YAML своего сервера.'
    Write-Host 'Тестовые сайты: api.ipify.org, www.gstatic.com, cp.cloudflare.com. Отчёт остаётся на компьютере.'
    if (-not $ProfilePath) { $ProfilePath = Select-LocalFile 'Профиль «Свой VPN»' 'Профиль Clash|*.yaml;*.yml' }
    $ProfilePath = (Resolve-Path -LiteralPath $ProfilePath).Path
    $nodes = @(Read-ProjectNodes $ProfilePath)
    $direct = @($nodes | Where-Object { -not $_.Bridge })
    if (-not $direct.Count) { throw 'В профиле нет прямого узла.' }
    $server = $direct[0].Proxy.server
    $expectedFile = Join-Path $PSScriptRoot 'server.txt'
    if (@($direct | Where-Object { $_.Proxy.server -ne $server }).Count -or
        ((Test-Path -LiteralPath $expectedFile) -and [IO.File]::ReadAllText($expectedFile).Trim() -ne $server)) {
        throw 'Адрес в YAML отличается от ожидаемого. Выбери профиль нужного сервера.'
    }
    if (-not $CorePath) { $CorePath = Find-Mihomo }
    $CorePath = (Resolve-Path -LiteralPath $CorePath).Path
    $version = [regex]::Match((& $CorePath -v | Out-String), 'v\d+\.\d+\.\d+').Value
    if (-not (Test-Path -LiteralPath "$env:SystemRoot\System32\curl.exe")) { throw 'Не найден curl.exe из Windows 10/11.' }
    $auto = Read-AutoGroup $ProfilePath $nodes
    $tests = if ($auto) { @($auto) + $nodes } else { $nodes }
    $config = New-TestConfig @($tests)
    $work = Join-Path ([IO.Path]::GetTempPath()) ("svoy-check-" + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($work)
    $core = New-Object Diagnostics.Process
    $core.StartInfo.FileName = $CorePath
    $core.StartInfo.Arguments = "-d `"$work`" -f -"
    $core.StartInfo.WorkingDirectory = $work
    $core.StartInfo.UseShellExecute = $false
    $core.StartInfo.CreateNoWindow = $true
    $core.StartInfo.RedirectStandardInput = $true
    $core.StartInfo.RedirectStandardOutput = $true
    $core.StartInfo.RedirectStandardError = $true
    $started = $core.Start()
    $output = $core.StandardOutput.ReadToEndAsync()
    $errors = $core.StandardError.ReadToEndAsync()
    $core.StandardInput.Write($config)
    $core.StandardInput.Close()
    foreach ($node in $tests) {
        $ready = $false
        for ($attempt = 0; $attempt -lt 20 -and -not $core.HasExited; $attempt++) {
            if ((Test-Socket '127.0.0.1' $node.LocalPort 250) -eq 'OK') { $ready = $true; break }
            Start-Sleep -Milliseconds 200
        }
        if (-not $ready -or $core.HasExited) { throw 'Тестовое ядро не запустилось. Проверь версию Clash Verge и исходный YAML.' }
    }
    $report = Join-Path $PSScriptRoot ("VPN-check-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
    Write-Result "Свой VPN 1.3.0 | $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz') | Mihomo $version | узлов: $($nodes.Count)"
    Write-Result 'Отдельное ядро Mihomo. Системный прокси и TUN для проверки не требуются.'
    Invoke-Checks $tests $server
    if (-not $core.HasExited) { $core.Kill() }
    $core.WaitForExit()
    Write-CoreSummary ($output.Result + "`n" + $errors.Result)
    Write-Host "Готово. Отчёт для отправки: $report" -ForegroundColor Green
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
} finally {
    if ($core) {
        try { if ($started -and -not $core.HasExited) { $core.Kill(); $core.WaitForExit() } } finally { $core.Dispose() }
    }
    if ($work -and (Test-Path -LiteralPath $work)) {
        Remove-Item -LiteralPath $work -Force -Recurse -ErrorAction SilentlyContinue
    }
}
