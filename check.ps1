# Проверка профиля «Свой VPN» под Windows PowerShell 5.1.
# Отдельное ядро Mihomo получает только узлы из профиля через stdin. Каждый
# локальный прокси закреплён за одним узлом, без TUN и системного прокси.
param([string]$ProfilePath, [string]$CorePath, [switch]$OfferServerCheck,
      [ValidateRange(1,65535)][int]$SshPort = 22)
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
            -not ($item.uuid -as [guid]) -or -not $item['public-key'] -or
            $item.servername -notmatch '^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z][a-z0-9-]{0,62}$' -or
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
        mode = 'rule'; ipv6 = $false; 'log-level' = 'info'; 'tcp-concurrent' = $true
        listeners = $listeners; proxies = @($Nodes | Where-Object { -not $_.Group } | ForEach-Object { $_.Proxy })
        rules = @('MATCH,REJECT')
    }
    $groups = @($Nodes | Where-Object { $_.Group } | ForEach-Object { $_.Proxy })
    if ($groups.Count) { $config['proxy-groups'] = $groups }
    return $config | ConvertTo-Json -Depth 8 -Compress
}

function Test-WebRequest([string]$Url, [int]$Port, [string]$ExpectedIP, $TlsProbe = $null) {
    # Разрешаем в отчёте только проверенные числовые поля. Тело ответа и
    # локальный порт остаются в памяти, порт нужен для поиска строки Mihomo.
    $format = '\nSV:%{http_code}:%{http_connect}:%{local_port}:%{time_connect}:%{time_appconnect}:%{time_total}'
    $options = @('-q','--silent','--max-time','10','--write-out',$format)
    if ($Port) { $options += @('--proxy',"http://127.0.0.1:$Port",'--noproxy','example.invalid') }
    else { $options += @('--noproxy','*') }
    if ($TlsProbe) {
        # Обычный HTTPS с тем же SNI на входе REALITY, без VPN и без отключения проверки сертификата.
        $options += @('--connect-to',"::$($TlsProbe.server):$($TlsProbe.port)",'--head','--output','NUL')
    } else { $options += @('--max-filesize','512') }
    $answer = @(& "$env:SystemRoot\System32\curl.exe" @options $Url)
    $code = $LASTEXITCODE
    $localPort = 0
    $http = '000'
    $meta = "curl=$code"
    $tls = 0
    if ($answer.Count -and $answer[-1] -match '^SV:(\d{3}):(\d{3}):(-?\d{1,5}):(\d+\.\d+):(\d+\.\d+):(\d+\.\d+)$') {
        $http = $Matches[1]
        $localPort = [int]$Matches[3]
        $tcp = [math]::Round([double]$Matches[4] * 1000)
        $tls = [math]::Round([double]$Matches[5] * 1000)
        $total = [math]::Round([double]$Matches[6] * 1000)
        if ($Port) { $meta += " CONNECT=$($Matches[2])" }
        $meta += " HTTP=$http TCP=$tcp TLS=$tls всего=$total мс"
    }
    $result = if ($TlsProbe -and $code -and $tls -gt 0) {
        'TLS прошёл, HTTP не завершился'
    } elseif ($code) {
        switch ($code) {
            6  { 'DNS' }
            7  { 'connect' }
            28 { 'timeout' }
            35 { 'TLS' }
            60 { 'certificate' }
            default { "curl-$code" }
        }
    } elseif ($TlsProbe) {
        if ($http -ne '000') { 'OK' } else { 'unknown' }
    } elseif ($Url -like '*/generate_204') {
        if ($http -eq '204') { 'OK' } else { "HTTP-$http" }
    } elseif ($http -ne '200') { "HTTP-$http" }
    elseif (-not ($answer[0].Trim() -as [ipaddress])) { 'invalid-response' }
    elseif ($answer[0].Trim() -eq $ExpectedIP) { 'VPN-IP' }
    else { 'other-IP' }
    [pscustomobject]@{ Result = $result; Meta = $meta; Port = $localPort }
}

function Write-Result([string]$Line) {
    Write-Host $Line
    Add-Content -LiteralPath $report -Value $Line -Encoding UTF8
}

function Get-CoreResult([string[]]$Lines) {
    # У запроса может быть несколько повторов. Не публикуем исходные сообщения ядра.
    $tags = foreach ($line in $Lines) {
        switch -Regex ($line) {
            'deadline exceeded|timed? ?out|timeout' { 'timeout'; break }
            'connection reset|forcibly closed' { 'reset'; break }
            'connection refused|actively refused' { 'refused'; break }
            'authentication failed|validation criteria|reality verification' { 'auth'; break }
            'x509|certificate' { 'certificate'; break }
            'no such host|dns resolve' { 'DNS'; break }
            'unreachable|no route to host' { 'unreachable'; break }
            '\bEOF\b' { 'EOF'; break }
            ' using (?:AUTO\[)?node-(\d+)' {
                $idx = [int]$Matches[1] - 1
                if ($idx -ge 0 -and $idx -lt $nodes.Count) { "узел $($nodes[$idx].Label)" }
                break
            }
            'error:' { 'error'; break }
        }
    }
    if ($tags) { return ($tags | Select-Object -Unique) -join ',' }
    return 'нет совпадения'
}

function Write-Details([string]$Logs, $Requests) {
    $byPort = @{}
    foreach ($line in ($Logs -split '\r?\n')) {
        if ($line -match '127\.0\.0\.1:(\d+) --> ') { $byPort[[int]$Matches[1]] += @($line) }
    }
    Write-Result ''
    Write-Result 'Детали запросов. Время в мс от старта, ноль у TLS обычно означает, что обмен не завершился.'
    Write-Result 'В деталях TCP и CONNECT относятся к локальному прокси. TLS и HTTP относятся к тестовому сайту.'
    $timeouts = 0
    foreach ($row in $Requests) {
        $detail = Get-CoreResult $byPort[$row.Reply.Port]
        if ($detail -match '\btimeout\b' -and $row.Reply.Result -eq 'TLS') { $timeouts++ }
        Write-Result "$($row.Label)=$($row.Reply.Result) | $($row.Reply.Meta) | Mihomo=$detail"
    }
    if ($timeouts) { Write-Result "Ошибок TLS с тайм-аутом Mihomo в том же запросе — $timeouts. Причина тайм-аута по одной ошибке curl не видна." }
}

function Invoke-Checks($Tests, [string]$Server) {
    $rounds = 3
    $urls = [ordered]@{ipify='https://api.ipify.org'; gstatic='https://www.gstatic.com/generate_204'}
    foreach ($site in $urls.Keys) {
        $test = Test-WebRequest $urls[$site] 0 $Server
        Write-Result "Без прокси $site=$($test.Result) | $($test.Meta)"
        if ($test.Result -eq 'VPN-IP') { Write-Result 'Уже виден IP сервера. Проверь, выключены ли другие VPN и TUN.' }
    }
    if ($nodes.Count -eq 1 -and $auto) { Write-Result 'В AUTO только один узел. Сменить маршрут внутри группы нельзя.' }
    $stats = @{}
    foreach ($node in $Tests) {
        $stats[$node.LocalPort] = @{ TCP=0; ipify=0; gstatic=0 }
    }
    # Пробуем AUTO и отдельные входы в каждом раунде, меняя очерёдность.
    for ($round = 1; $round -le $rounds; $round++) {
        $order = @($Tests)
        if ($round % 2 -eq 0) { [array]::Reverse($order) }
        foreach ($node in $order) {
            if ($core.HasExited) { throw 'Ядро Mihomo остановилось до завершения проверки.' }
            $score = $stats[$node.LocalPort]
            $prefix = "$round/$rounds $($node.Label)"
            if (-not $node.Group) {
                $timer = [Diagnostics.Stopwatch]::StartNew()
                $tcp = Test-Socket $node.Proxy.server $node.Proxy.port 4000
                Write-Result "  $prefix TCP=$tcp ($($timer.ElapsedMilliseconds) мс)"
                if ($tcp -eq 'OK') { $score.TCP++ }
                if ($round -eq 1 -and $tcp -eq 'OK') {
                    $probe = Test-WebRequest "https://$($node.Proxy.servername)/" 0 $Server $node.Proxy
                    Write-Result "  Обычный HTTPS на порту узла с SNI из YAML=$($probe.Result) | $($probe.Meta)"
                }
            }
            foreach ($site in $urls.Keys) {
                $label = "$(Get-Date -Format HH:mm:ss) $prefix $site"
                $test = Test-WebRequest $urls[$site] $node.LocalPort $Server
                $requests.Add([pscustomobject]@{ Label=$label; Reply=$test })
                Write-Result "  $label=$($test.Result)"
                if ($test.Result -in 'VPN-IP','OK') { $score[$site]++ }
            }
        }
        if ($round -lt $rounds) { Start-Sleep -Seconds 2 }
    }
    Write-Result ''
    Write-Result 'Итоги'
    foreach ($node in $Tests) {
        $score = $stats[$node.LocalPort]
        $tcpSummary = if ($node.Group) { '' } else { "TCP $($score.TCP)/$rounds, " }
        Write-Result "$($node.Label) | $($tcpSummary)ожидаемый IP $($score.ipify)/$rounds, HTTPS 204 $($score.gstatic)/$rounds."
        if ($score.ipify -eq $rounds -and $score.gstatic -eq $rounds) {
            Write-Result '  Оба сайта ответили во всех попытках.'
        } elseif (($score.ipify -gt 0 -and $score.ipify -lt $rounds) -or ($score.gstatic -gt 0 -and $score.gstatic -lt $rounds)) {
            Write-Result '  Результат менялся между попытками.'
        } elseif ($score.ipify -eq 0 -and $score.gstatic -eq 0) {
            if ($node.Group) { Write-Result '  Группа AUTO не прошла проверку.' }
            elseif ($score.TCP) { Write-Result '  TCP открывался, но подтвердить работу туннеля не удалось.' }
            else { Write-Result '  Нет TCP-соединения с портом узла.' }
        } else {
            Write-Result '  Проверки расходятся. Один сайт может быть недоступен или у сервера другой адрес выхода.'
        }
    }
}

function Get-SaltedHash([string]$Salt, [string]$Value) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Salt + ':' + $Value))
        return [BitConverter]::ToString($digest).Replace('-','').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function New-ServerRequest($DirectNodes, [long]$Start, [long]$Stop) {
    $salt = [guid]::NewGuid().ToString('N')
    $items = foreach ($node in $DirectNodes) {
        $proxy = $node.Proxy
        $reality = $proxy['reality-opts']
        $service = if ($proxy.network -eq 'grpc') { $proxy['grpc-opts']['grpc-service-name'] } else { '' }
        # В текст программы попадают только числа, проверенный тип транспорта и хеши.
        $fields = @{
            id = ([guid]$proxy.uuid).ToString()
            sni = $proxy.servername.ToLowerInvariant()
            sid = ([string]$reality['short-id']).ToLowerInvariant()
            pub = $reality['public-key']
            flow = $proxy.flow
            service = $service
        }
        $entry = @{ port = $proxy.port; network = $proxy.network }
        foreach ($field in $fields.Keys) { $entry[$field] = Get-SaltedHash $salt $fields[$field] }
        $entry
    }
    $json = @{salt=$salt; start=$Start; stop=$Stop; nodes=@($items)} | ConvertTo-Json -Compress -Depth 5
    return 'request = ' + $json + [Environment]::NewLine + [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'tools\check_server.py'))
}

function Write-ServerResult($Lines, $DirectNodes) {
    $clockOK = $false
    $matched = 0
    $foundLog = $false
    $status = '(ok|mismatch|unknown)'
    $nodePattern = '^SV1 node=(\d{1,4}) port=' + $status + ' id=' + $status + ' sni=' + $status +
        ' sid=' + $status + ' pub=' + $status + ' flow=' + $status + ' service=' + $status + ' tls=(ok|fail|unknown)$'
    # Текст удалённой системы, включая приветствия и ошибки, не копируем в отчёт.
    foreach ($row in $Lines) {
        if ($row.Text -cmatch '^SV1 xray=(active|inactive|unknown) fresh=(yes|no|unknown) clock=(\d{1,11})$') {
            $delta = [long]$Matches[3] - $row.Received
            $clockOK = [math]::Abs($delta) -le 2
            Write-Result "Xray=$($Matches[1]), запуск после записи конфига=$($Matches[2]), часы сервера относительно ПК ≈ $delta с."
            if ($Matches[2] -eq 'no') { Write-Result 'Файл конфигурации изменён после запуска Xray. В памяти могут быть другие настройки.' }
            if (-not $clockOK) { Write-Result 'Время на ПК и сервере может расходиться. Сопоставление с журналом ненадёжно.' }
        } elseif ($row.Text -cmatch $nodePattern) {
            $idx = [int]$Matches[1] - 1
            if ($idx -lt 0 -or $idx -ge $DirectNodes.Count) { continue }
            $matched++
            $fields = @('порт/транспорт','UUID','SNI','short-id','public-key','flow','gRPC-service')
            $bad = @()
            $unknown = @()
            for ($i = 0; $i -lt $fields.Count; $i++) {
                if ($Matches[$i+2] -eq 'mismatch') { $bad += $fields[$i] }
                if ($Matches[$i+2] -eq 'unknown') { $unknown += $fields[$i] }
            }
            Write-Result "$($DirectNodes[$idx].Label) | обычный TLS через вход Xray с самого сервера=$($Matches[9])"
            if ($bad.Count) { Write-Result "  YAML отличается от конфига Xray. Проверь $($bad -join ', '). Сформируй свежий YAML для этого устройства." }
            if ($unknown.Count) { Write-Result "  Не удалось сверить $($unknown -join ', ')." }
            if (-not ($bad.Count + $unknown.Count)) { Write-Result '  Все проверенные параметры YAML совпали с конфигом Xray.' }
        } elseif ($row.Text -cmatch '^SV1 log=(ok|unknown|partial) accepted=(\d{1,8}) ipify=(\d{1,8}) gstatic=(\d{1,8})$') {
            $foundLog = $true
            if ($Matches[1] -eq 'unknown') { Write-Result 'Не удалось прочитать журнал или найти этот ключ в конфиге.'; continue }
            $period = if ($clockOK) { 'В интервале проверки (±2 с)' } else { 'В указанном ПК интервале, возможен сдвиг времени' }
            Write-Result "$period | принято Xray с этим ключом $($Matches[2]), из них ipify=$($Matches[3]), gstatic=$($Matches[4])."
            Write-Result 'Если этим ключом пользуются на нескольких устройствах, в счётчик могут попасть их запросы.'
            if ($Matches[1] -eq 'partial') { Write-Result 'Проверена только часть журнала. Счётчики могут быть занижены.' }
            if ($clockOK -and ([int]$Matches[3] + [int]$Matches[4]) -gt 0) {
                Write-Result 'В журнале есть обращения к тестовым сайтам. Xray принял их, но доставка ответов этим не подтверждается.'
            } elseif ($clockOK -and $Matches[1] -eq 'ok') {
                Write-Result 'Записей о приёме этих двух доменов нет. Это не показывает, дошли ли пакеты до сервера.'
            }
        }
    }
    if ($matched -ne $DirectNodes.Count -or -not $foundLog) { Write-Result 'Получены не все данные сервера.' }
}

function Invoke-ServerCheck($DirectNodes, [long]$Start, [long]$Stop) {
    $ssh = "$env:SystemRoot\System32\OpenSSH\ssh.exe"
    if (-not (Test-Path -LiteralPath $ssh)) { Write-Result 'Сверка пропущена. Не найден клиент OpenSSH из Windows.'; return }
    $ip = $DirectNodes[0].Proxy.server
    Write-Host ''
    Write-Host "Можно сверить профиль и журнал Xray через SSH root@$ip на порту $SshPort." -ForegroundColor Cyan
    Write-Host 'Сверь адрес со своим сервером. Это чтение настроек и проверка TLS, без перезапуска и изменения конфигурации.'
    Write-Host 'Пароль вводи только в запросе OpenSSH. При первом подключении или смене ключа хоста сверка не запустится.'
    $choice = Read-Host 'Для сверки введи 1 и нажми Enter. Чтобы пропустить, просто нажми Enter'
    if ($choice -ne '1') { Write-Result 'Сверка на сервере пропущена.'; return }
    $program = New-ServerRequest $DirectNodes $Start $Stop
    $options = @('-F','none','-T','-a','-x','-p',"$SshPort",'-o','StrictHostKeyChecking=yes','-o','ClearAllForwardings=yes',
        '-o','UpdateHostKeys=no','-o','ConnectTimeout=8','-o','NumberOfPasswordPrompts=1',
        '-o','ServerAliveInterval=10','-o','ServerAliveCountMax=3',"root@$ip",'timeout 35s python3 -IB -')
    $rows = @($program | & $ssh @options | ForEach-Object {
        if ($_ -clike 'SV1 *') { [pscustomobject]@{ Text=$_; Received=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds() } }
    })
    if ($LASTEXITCODE -ne 0 -or -not $rows.Count) { Write-Result 'Сверка через SSH не завершилась. Проверки с ПК сохранены.'; return }
    Write-Result ''
    Write-Result 'Сверка с сервером'
    Write-ServerResult $rows $DirectNodes
}

$core = $null
$started = $false
$work = $null
try {
    Write-Host 'Свой VPN. Проверка соединения с компьютера' -ForegroundColor Cyan
    Write-Host 'Закрой Clash Verge через трей и выключи другие VPN. Выбери YAML своего сервера.'
    Write-Host 'Тестовые сайты: api.ipify.org, www.gstatic.com, cp.cloudflare.com. Проверим также обычный HTTPS на порту узла с именем из профиля.'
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
    Write-Result "Свой VPN 1.3.0 | подробный отчёт | $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz') | Mihomo $version | узлов: $($nodes.Count)"
    Write-Result 'Отдельное ядро Mihomo. Системный прокси и TUN для проверки не требуются.'
    $requests = New-Object 'System.Collections.Generic.List[object]'
    $start = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Invoke-Checks @($tests) $server
    $stop = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if (-not $core.HasExited) { $core.Kill() }
    $core.WaitForExit()
    Write-Details ($output.Result + "`n" + $errors.Result) $requests
    if ($OfferServerCheck) {
        try { Invoke-ServerCheck $direct $start $stop }
        catch { Write-Result 'Сверка с сервером недоступна. Проверки с ПК сохранены.' }
    }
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
