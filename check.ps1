# Проверка профиля «Свой VPN» под Windows PowerShell 5.1.
# Отдельное ядро Mihomo получает только узлы из профиля через stdin. Каждый
# локальный прокси закреплён за одним узлом, без TUN и системного прокси.
param([string]$ProfilePath, [string]$CorePath, [switch]$OfferServerCheck,
      [ValidateRange(1,65535)][int]$SshPort = 22, [ref]$Suggested,
      [switch]$Guided, [ref]$Outcome, [string]$ExpectedServer)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

function Select-LocalFile([string]$Title, [string]$Filter) {
    Add-Type -AssemblyName System.Windows.Forms
    $dialog = New-Object System.Windows.Forms.OpenFileDialog
    try {
        $dialog.Title = $Title
        $dialog.Filter = $Filter
        $dialog.InitialDirectory = [Environment]::GetFolderPath('Desktop')
        if ($Guided -and $Filter -like '*yaml*' -and $env:LOCALAPPDATA) {
            $profiles = Join-Path $env:LOCALAPPDATA 'Svoy-VPN\Profiles'
            if (Test-Path -LiteralPath $profiles -PathType Container) { $dialog.InitialDirectory = $profiles }
        }
        if ($dialog.ShowDialog() -ne 'OK') { throw [OperationCanceledException]::new('Выбор файла отменён.') }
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
    if ($Guided) {
        Write-Host 'Для теста нужна программа из папки установленного Clash Verge.'
        Write-Host 'Выбери verge-mihomo.exe и нажми «Открыть». Если Clash Verge ещё не установлен, нажми «Отмена».'
    }
    return Select-LocalFile 'Выбери verge-mihomo.exe в папке установленного Clash Verge' 'Mihomo|verge-mihomo.exe;verge-mihomo-alpha.exe;mihomo.exe'
}

function Read-ProjectAwg($Record) {
    # Accept only this project's inline AWG schema. Rebuild the nested options
    # instead of passing arbitrary WireGuard fields from a profile to Mihomo.
    $keys = @('private-key','public-key','pre-shared-key')
    $allowed = $keys + @('name','type','port','server','ip','udp','mtu','dns','remote-dns-resolve','amnezia-wg-option')
    $fields = @{}
    foreach ($p in $Record.PSObject.Properties) {
        if ($p.Name -cnotin $allowed) { throw 'AWG field' }
        if ($p.Name -cin 'mtu','port') {
            if ($p.Value -isnot [int] -and $p.Value -isnot [long]) { throw 'AWG number' }
        } elseif ($p.Name -cin 'udp','remote-dns-resolve') {
            if ($p.Value -isnot [bool] -or -not $p.Value) { throw 'AWG boolean' }
        } elseif ($p.Name -ceq 'dns') {
            if ($p.Value -isnot [array] -or $p.Value.Count -ne 2 -or
                $p.Value[0] -isnot [string] -or $p.Value[0] -cne '1.1.1.1' -or
                $p.Value[1] -isnot [string] -or $p.Value[1] -cne '9.9.9.9') { throw 'AWG DNS' }
        } elseif ($p.Name -ceq 'amnezia-wg-option') {
            if ($p.Value -isnot [PSCustomObject]) { throw 'AWG options' }
            $opts = @{}
            $fixed = @{jc=4; jmin=40; jmax=70; s1=75; s2=93}
            $headers = @()
            foreach ($option in $p.Value.PSObject.Properties) {
                $n = $option.Name
                $v = $option.Value
                if ($v -isnot [int] -and $v -isnot [long]) { throw 'AWG option type' }
                if ($n -cin $fixed.Keys) {
                    if ($v -ne $fixed[$n]) { throw 'AWG option value' }
                } elseif ($n -cin 'h1','h2','h3','h4') {
                    if ($v -lt 10000 -or $v -gt 999999999 -or $v -in $headers) { throw 'AWG header' }
                    $headers += $v
                } else { throw 'AWG option name' }
                $opts[$n] = $v
            }
            if ($opts.Count -ne 9) { throw 'AWG option count' }
            $fields[$p.Name] = $opts
            continue
        } elseif ($p.Value -isnot [string]) { throw 'AWG string' }
        $fields[$p.Name] = $p.Value
    }
    if ($fields.Count -ne $allowed.Count -or $fields.name -cne 'AWG-51820' -or $fields.port -ne 51820 -or
        $fields.mtu -ne 1280 -or $fields.ip -cnotmatch '\A10\.77\.62\.(?:[2-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])\z') {
        throw 'AWG profile'
    }
    $seen = @()
    foreach ($key in $keys) {
        $raw = $fields[$key]
        if ($raw -cnotmatch '\A[A-Za-z0-9+/]{43}=\z' -or $raw -cin $seen -or $raw -ceq (('A' * 43) + '=') -or
            [Convert]::ToBase64String([Convert]::FromBase64String($raw)) -cne $raw) { throw 'AWG key' }
        $seen += $raw
    }
    return $fields
}

function Read-InlineProxy([string]$Json) {
    # В профиле 2.0 дополнительные узлы — однострочные JSON-объекты в списке YAML.
    # Не передаём ядру произвольные опции, имена, пути, провайдеры и правила.
    $record = $Json | ConvertFrom-Json
    if ($record -isnot [PSCustomObject]) { throw 'JSON' }
    if ($record.type -is [string] -and $record.type -ceq 'wireguard') { return Read-ProjectAwg $record }
    $fields = @{}
    $nested = @{
        'reality-opts' = @('public-key','short-id','support-x25519mlkem768')
        'grpc-opts' = @('grpc-service-name')
        'xhttp-opts' = @('path','mode')
    }
    foreach ($field in $record.PSObject.Properties) {
        $key = $field.Name
        $value = $field.Value
        if ($nested.ContainsKey($key)) {
            if ($value -isnot [PSCustomObject]) { throw 'options' }
            foreach ($part in $value.PSObject.Properties) {
                if ($part.Name -cnotin $nested[$key] -or
                    ($part.Value -isnot [string] -and $part.Value -isnot [bool])) { throw 'options' }
                $fields[$part.Name] = [string]$part.Value
            }
        } elseif ($key -eq 'alpn') {
            if ($value -isnot [array] -or $value.Count -ne 1 -or $value[0] -cne 'h3') { throw 'ALPN' }
            $fields.alpn = 'h3'
        } elseif ($key -cin 'type','name','server','network','servername','sni','client-fingerprint','fingerprint','uuid','password','flow','cipher') {
            if ($value -isnot [string]) { throw 'string' }
            $fields[$key] = $value
        } elseif ($key -eq 'port' -and ($value -is [int] -or $value -is [long])) {
            $fields.port = [string]$value
        } elseif ($key -cin 'tls','udp' -and $value -is [bool]) {
            $fields[$key] = [string]$value
        } else { throw 'field' }
    }
    return $fields
}

function Convert-ProjectNode($Item, [int]$Number) {
    if ($Item.server -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or -not ($Item.server -as [ipaddress]) -or
        ([ipaddress]$Item.server).ToString() -ne $Item.server -or
        $Item.port -notmatch '^\d{1,5}$' -or [int]$Item.port -lt 1 -or [int]$Item.port -gt 65535) { throw 'address' }
    $port = [int]$Item.port
    $node = @{ name = "node-$Number"; type = $Item.type; server = $Item.server; port = $port }
    $bridge = $Item.name -like 'BRIDGE-*'
    $hostname = '^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z][a-z0-9-]{0,62}$'
    if ($Item.type -ceq 'vless') {
        if ($Item.tls -ne 'true' -or -not ($Item.uuid -as [guid]) -or
            $Item['public-key'] -notmatch '^[a-zA-Z0-9_-]{43}$' -or
            $Item.servername -notmatch $hostname -or $Item['client-fingerprint'] -cne 'chrome' -or
            -not $Item.ContainsKey('short-id') -or $Item['short-id'] -notmatch '^(?:[0-9a-f]{2}){0,8}$') { throw 'REALITY' }
        $node.uuid = $Item.uuid
        $node.network = $Item.network
        $node.tls = $true
        $node.udp = $true
        $node.servername = $Item.servername
        $node['client-fingerprint'] = 'chrome'
        $node['reality-opts'] = @{ 'public-key' = $Item['public-key']; 'short-id' = $Item['short-id'] }
        if ($Item.ContainsKey('support-x25519mlkem768')) {
            if ($Item['support-x25519mlkem768'] -notin 'true','false') { throw 'ML-KEM' }
            $node['reality-opts']['support-x25519mlkem768'] = $Item['support-x25519mlkem768'] -eq 'true'
        }
        switch -CaseSensitive ($Item.network) {
            'grpc' {
                if ($Item['grpc-service-name'] -notmatch '^[a-z0-9._/-]{1,128}$') { throw 'gRPC' }
                $node['grpc-opts'] = @{ 'grpc-service-name' = $Item['grpc-service-name'] }
                $label = "GRPC-$port"
            }
            'xhttp' {
                if ($Item.mode -cne 'stream-one' -or $Item.path -notmatch '^/[a-z0-9_-]{1,128}/$') { throw 'XHTTP' }
                $node['xhttp-opts'] = @{ path = $Item.path; mode = 'stream-one' }
                $label = "XHTTP-$port"
            }
            'tcp' {
                if ($Item.flow -cne 'xtls-rprx-vision') { throw 'flow' }
                $node.flow = $Item.flow
                $label = "VLESS-$port"
                if ($Item.name -ceq "VLESS-$port-MLKEM") {
                    if (-not $node['reality-opts']['support-x25519mlkem768']) { throw 'ML-KEM' }
                    $label += '-MLKEM'
                }
            }
            default { throw 'network' }
        }
    } elseif ($Item.type -cin 'hysteria2','tuic','anytls') {
        if ($Item.sni -notmatch $hostname -or $Item.fingerprint -notmatch '^[0-9a-f]{64}$' -or
            $Item.password -notmatch '^[a-zA-Z0-9_+/=-]{12,256}$') { throw 'TLS' }
        $names = @{ hysteria2 = 'HY2'; tuic = 'TUIC'; anytls = 'ANYTLS' }
        $label = "$($names[$Item.type])-$port"
        $node.sni = $Item.sni
        $node.fingerprint = $Item.fingerprint
        $node.password = $Item.password
        $node.udp = $Item.udp -eq 'true'
        if ($Item.type -in 'hysteria2','tuic') {
            if ($Item.alpn -cne 'h3') { throw 'QUIC' }
            $node.alpn = @('h3')
        }
        if ($Item.type -eq 'tuic') {
            if (-not ($Item.uuid -as [guid])) { throw 'TUIC' }
            $node.uuid = $Item.uuid
        }
    } elseif ($Item.type -ceq 'ss') {
        if ($Item.cipher -cne '2022-blake3-aes-128-gcm' -or
            $Item.password -cnotmatch '^[A-Za-z0-9+/]{22}==:[A-Za-z0-9+/]{22}==$') { throw 'SS' }
        $node.cipher = $Item.cipher
        $node.password = $Item.password
        $node.udp = $false
        $label = "SS-$port"
    } elseif ($Item.type -ceq 'wireguard' -and $Item['amnezia-wg-option'] -is [hashtable]) {
        # Only Read-ProjectAwg creates structured options. Legacy YAML is flat.
        $node = $Item.Clone()
        $node.name = "node-$Number"
        $label = 'AWG-51820'
    } else { throw 'type' }
    if ($bridge) { $label = "Мост №$Number / $label" }
    [pscustomobject]@{
        Label = $label; Bridge = $bridge; Proxy = $node; LocalPort = 0; Group = $false
        Quic = $Item.type -in 'hysteria2','tuic'
        Awg = $Item.type -ceq 'wireguard'
    }
}

function Read-ProjectNodes([string]$Path) {
    if ((Get-Item -LiteralPath $Path).Length -gt 1048576) { throw 'Файл больше 1 МБ. Выбери исходный YAML «Свой VPN».' }
    $inNodes = $false
    $entries = @()
    $item = $null
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        if ($line -match '^proxies:\s*$') { $inNodes = $true; continue }
        if (-not $inNodes) { continue }
        if ($line -match '^[^\s#]') { break }
        if ($line -match '^  - (\{.*\})\s*$') {
            # Ошибки ConvertFrom-Json могут содержать исходную строку с паролем.
            try { $entries += Read-InlineProxy $Matches[1] }
            catch { throw "Не удалось прочитать узел №$($entries.Count+1). Выбери исходный YAML «Свой VPN»." }
            $item = $null
        } elseif ($line -match '^  - name:\s*(\S+)\s*$') {
            $item = @{ name = $Matches[1] }
            $entries += $item
        } elseif ($line -match '^\s*-\s') {
            throw 'Выбери исходный YAML «Свой VPN».'
        } elseif ($item -and $line -match '^    (?:  )?([a-z0-9-]+):\s*"?([a-zA-Z0-9._/-]*)"?\s*$') {
            $item[$Matches[1]] = $Matches[2]
        }
    }
    if (-not $entries.Count) { throw 'Выбери исходный YAML, полученный через install.cmd или vpn yaml.' }
    $number = 0
    foreach ($item in $entries) {
        $number++
        try { Convert-ProjectNode $item $number }
        catch { throw "Узел №$number не соответствует формату «Свой VPN». Выбери исходный файл vpn yaml." }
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

function Invoke-ProbeCurl([string[]]$Options, [string]$Url) {
    $lines = @(& "$env:SystemRoot\System32\curl.exe" @Options $Url)
    [pscustomobject]@{ Lines = $lines; Code = $LASTEXITCODE }
}

function Test-WebRequest([string]$Url, [int]$Port, [string]$ExpectedIP, $TlsProbe = $null, [switch]$MeasureSize) {
    # Разрешаем в отчёте только проверенные числовые поля. Тело ответа и
    # локальный порт остаются в памяти, порт нужен для поиска строки Mihomo.
    $format = '\nSV:%{http_code}:%{http_connect}:%{local_port}:%{time_connect}:%{time_appconnect}:%{time_total}'
    if ($MeasureSize) { $format += ':%{size_download}' }
    $options = @('-q','--silent','--max-time','10','--write-out',$format)
    if ($Port) { $options += @('--proxy',"http://127.0.0.1:$Port",'--noproxy','example.invalid') }
    else { $options += @('--noproxy','*') }
    if ($MeasureSize) {
        $options += @('--max-filesize','65536','--max-redirs','0','--output','NUL')
    } elseif ($TlsProbe) {
        # Обычный HTTPS с тем же SNI на входе REALITY, без VPN и без отключения проверки сертификата.
        $options += @('--connect-to',"::$($TlsProbe.server):$($TlsProbe.port)",'--head','--output','NUL')
    } else { $options += @('--max-filesize','512') }
    $response = Invoke-ProbeCurl $options $Url
    $answer = $response.Lines
    $code = $response.Code
    $localPort = 0
    $http = '000'
    $meta = "curl=$code"
    $tls = 0
    $size = $null
    if ($answer.Count -and $answer[-1] -match '^SV:(\d{3}):(\d{3}):(-?\d{1,5}):(\d+\.\d+):(\d+\.\d+):(\d+\.\d+)(?::([0-9]{1,15})(?:\.0+)?)?$') {
        $http = $Matches[1]
        $localPort = [int]$Matches[3]
        $tcp = [math]::Round([double]$Matches[4] * 1000)
        $tls = [math]::Round([double]$Matches[5] * 1000)
        $total = [math]::Round([double]$Matches[6] * 1000)
        if ($Port) { $meta += " CONNECT=$($Matches[2])" }
        $meta += " HTTP=$http TCP=$tcp TLS=$tls всего=$total мс"
        if ($MeasureSize -and $Matches[7]) {
            $size = [long]$Matches[7]
            $meta += " байт=$size/65536"
        }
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
    elseif ($MeasureSize) {
        if ($size -eq 65536) { 'OK' } else { 'неполная загрузка' }
    }
    elseif (-not ($answer[0].Trim() -as [ipaddress])) { 'invalid-response' }
    elseif ($answer[0].Trim() -eq $ExpectedIP) { 'VPN-IP' }
    else { 'other-IP' }
    [pscustomobject]@{ Result = $result; Meta = $meta; Port = $localPort }
}

function Write-Result([string]$Line) {
    if (-not $Guided) { Write-Host $Line }
    try { Add-Content -LiteralPath $report -Value $Line -Encoding UTF8 }
    catch { throw 'Не удалось записать отчёт. Распакуй архив в папку «Загрузки» и повтори проверку.' }
}

function Set-CheckOutcome([string]$Status, [string]$Message) {
    if ($null -eq $Outcome) { return }
    $saved = if ($report -and [IO.File]::Exists($report)) { $report } else { '' }
    $Outcome.Value = [pscustomobject]@{
        Status = $Status
        Report = $saved
        Profile = [string]$ProfilePath
        Message = $Message
    }
}

function Get-CoreResult([string[]]$Lines) {
    # У запроса может быть несколько повторов. Не публикуем исходные сообщения ядра.
    $tags = foreach ($line in $Lines) {
        switch -Regex ($line) {
            'deadline exceeded|timed? ?out|timeout' { 'timeout'; break }
            'connection reset|forcibly closed' { 'reset'; break }
            'connection refused|actively refused' { 'refused'; break }
            'authentication failed|validation criteria|reality verification' { 'auth'; break }
            'x509|certificate|fingerprint mismatch' { 'certificate'; break }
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
    $rounds = if ($nodes.Count -gt 2) { 2 } else { 3 }
    $urls = [ordered]@{ipify='https://api.ipify.org'; gstatic='https://www.gstatic.com/generate_204'}
    $downloadUrl = 'https://speed.cloudflare.com/__down?bytes=65536'
    $alreadyConnected = $false
    if ($null -ne $Suggested) { $Suggested.Value = $null }
    if ($Guided) {
        Write-Host 'Проверка идёт автоматически. Пока ничего не вводи.' -ForegroundColor Cyan
        Write-Host 'Сначала проверяю интернет без тестового VPN и скачиваю 64 КиБ.'
    }
    foreach ($site in $urls.Keys) {
        $test = Test-WebRequest $urls[$site] 0 $Server
        Write-Result "Без прокси $site=$($test.Result) | $($test.Meta)"
        if ($site -eq 'ipify' -and $test.Result -eq 'VPN-IP') {
            $alreadyConnected = $true
            Write-Result 'Без тестового прокси уже виден IP сервера. Выключи TUN и другие VPN, затем повтори проверку.'
        }
    }
    $control = Test-WebRequest $downloadUrl 0 $Server -MeasureSize
    Write-Result "Без прокси speed.cloudflare.com=$($control.Result) | $($control.Meta)"
    if ($nodes.Count -eq 1 -and $auto) { Write-Result 'В AUTO только один узел. Сменить маршрут внутри группы нельзя.' }
    if (@($nodes | Where-Object { $_.Quic }).Count) {
        Write-Result 'HY2 и TUIC используют QUIC по UDP. Проверяем HTTPS через туннель без пробного подключения TCP к их портам.'
    }
    if (@($nodes | Where-Object { $_.Awg }).Count) {
        Write-Result 'AmneziaWG использует UDP. Проверяем HTTPS через туннель без обращения к этому порту по TCP.'
    }
    $stats = @{}
    foreach ($node in $Tests) {
        $stats[$node.LocalPort] = @{ TCP=0; ipify=0; gstatic=0 }
    }
    # Пробуем AUTO и отдельные входы в каждом раунде, меняя очерёдность.
    for ($round = 1; $round -le $rounds; $round++) {
        $order = @($Tests)
        if ($round % 2 -eq 0) { [array]::Reverse($order) }
        if ($Guided) {
            Write-Host "Проверка подключений. Раунд $round из $rounds." -ForegroundColor Cyan
            $position = 0
        }
        foreach ($node in $order) {
            if ($core.HasExited) { throw 'Ядро Mihomo остановилось до завершения проверки.' }
            if ($Guided) {
                $position++
                Write-Host "  [$position/$($order.Count)]  $($node.Label)"
            }
            $score = $stats[$node.LocalPort]
            $prefix = "$round/$rounds $($node.Label)"
            if (-not $node.Group -and -not $node.Quic -and -not $node.Awg) {
                $timer = [Diagnostics.Stopwatch]::StartNew()
                $tcp = Test-Socket $node.Proxy.server $node.Proxy.port 4000
                Write-Result "  $prefix TCP=$tcp ($($timer.ElapsedMilliseconds) мс)"
                if ($tcp -eq 'OK') { $score.TCP++ }
                if ($round -eq 1 -and $tcp -eq 'OK' -and $node.Proxy.type -eq 'vless') {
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
    $full = @()
    $shortOnly = @()
    foreach ($node in $Tests) {
        $score = $stats[$node.LocalPort]
        $transport = if ($node.Group) { '' } elseif ($node.Quic) { 'QUIC/UDP, ' }
                     elseif ($node.Awg) { 'AmneziaWG/UDP, ' } else { "TCP $($score.TCP)/$rounds, " }
        Write-Result "$($node.Label) | $($transport)ожидаемый IP $($score.ipify)/$rounds, HTTPS 204 $($score.gstatic)/$rounds."
        if ($score.ipify -eq $rounds -and $score.gstatic -eq $rounds) {
            Write-Result '  Обе короткие проверки прошли во всех раундах.'
            if ($node.Group) { continue }
            if ($core.HasExited) { throw 'Ядро Mihomo остановилось до завершения проверки.' }
            if ($Guided) { Write-Host "Скачиваю 64 КиБ через $($node.Label)..." }
            $label = "$(Get-Date -Format HH:mm:ss) $($node.Label) speed.cloudflare.com"
            $probe = Test-WebRequest $downloadUrl $node.LocalPort $Server -MeasureSize
            $requests.Add([pscustomobject]@{ Label=$label; Reply=$probe })
            Write-Result "  $label=$($probe.Result) | $($probe.Meta)"
            if ($probe.Result -eq 'OK') { $full += $node.Label }
            else { $shortOnly += $node.Label }
        } elseif (($score.ipify -gt 0 -and $score.ipify -lt $rounds) -or ($score.gstatic -gt 0 -and $score.gstatic -lt $rounds)) {
            Write-Result '  Результат менялся между попытками.'
        } elseif ($score.ipify -eq 0 -and $score.gstatic -eq 0) {
            if ($node.Group) { Write-Result '  Группа AUTO не прошла проверку.' }
            elseif ($node.Quic) { Write-Result '  Нет подтверждённого ответа через QUIC. Доступность UDP отдельно не проверялась.' }
            elseif ($node.Awg) { Write-Result '  Нет подтверждённого ответа через AmneziaWG. Доступность UDP отдельно не проверялась.' }
            elseif ($score.TCP) { Write-Result '  TCP открывался, но подтвердить работу туннеля не удалось.' }
            else { Write-Result '  Нет TCP-соединения с портом узла.' }
        } else {
            Write-Result '  Проверки расходятся. Один сайт может быть недоступен или у сервера другой адрес выхода.'
        }
    }
    if ($shortOnly.Count) {
        Write-Result "Только короткие проверки прошли у $($shortOnly -join ', ')."
        Write-Result 'Если speed.cloudflare.com недоступен, по одному этому тесту нельзя судить о работе VPN.'
    }
    $pick = $null
    if ($full.Count) {
        Write-Result "Все короткие проверки и загрузку 64 КиБ прошли $($full -join ', ')."
        if (-not $alreadyConnected) {
            $pick = $full | Where-Object { $_ -cmatch '\A(?:AWG-51820|(?:HY2|TUIC|SS|ANYTLS|XHTTP|VLESS|GRPC)-[0-9]+(-MLKEM)?)\z' } | Select-Object -First 1
            if ($null -ne $Suggested) { $Suggested.Value = $pick }
        }
    } elseif (-not $shortOnly.Count) {
        Write-Result 'Ни один отдельный узел не прошёл обе короткие проверки во всех раундах.'
    }
    if ($alreadyConnected) {
        Write-Result 'Рекомендации нет. Выключи TUN и другие VPN, затем проверь профиль ещё раз.'
        Set-CheckOutcome 'tunnel' 'Компьютер уже выходит в интернет через этот сервер. Выйди из Clash Verge через значок у часов, отключи остальные VPN и повтори проверку.'
    } elseif ($pick) {
        Set-CheckOutcome 'ok' "Проверка прошла через $pick. Адрес сервера совпал, сайты ответили, все 64 КиБ получены."
    } elseif ($full.Count) {
        Set-CheckOutcome 'none' "Проверку прошёл только маршрут через мост. Для ручного выбора открой в Clash Verge проверенный профиль. Подробности есть в отчёте."
    } elseif ($shortOnly.Count) {
        Set-CheckOutcome 'none' 'Короткие запросы прошли, а загрузку 64 КиБ подтвердить не удалось. Возможен сбой сайта проверки.'
    } else {
        Set-CheckOutcome 'none' 'Ни один вариант не прошёл все проверки. Подробности есть в отчёте.'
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

function Get-ExpectedServer($DirectNodes) {
    $expectedFile = Join-Path $PSScriptRoot 'server.txt'
    if ($ExpectedServer) {
        $address = $ExpectedServer
    } elseif (Test-Path -LiteralPath $expectedFile) {
        $address = [IO.File]::ReadAllText($expectedFile).Trim()
    } elseif ($DirectNodes.Count) {
        $address = $DirectNodes[0].Proxy.server
    } else { throw 'В профиле только мост. Выбери общий YAML или укажи IPv4 сервера выхода в server.txt.' }
    if ($address -notmatch '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' -or -not ($address -as [ipaddress]) -or
        ([ipaddress]$address).ToString() -ne $address) { throw 'Проверь IPv4 сервера и содержимое server.txt.' }
    if (@($DirectNodes | Where-Object { $_.Proxy.server -ne $address }).Count) {
        throw 'Адрес в YAML отличается от ожидаемого. Выбери профиль нужного сервера.'
    }
    return $address
}

$core = $null
$started = $false
$work = $null
$report = ''
$failureHint = 'Не удалось прочитать профиль. Выбери исходный файл ALL.yaml или отдельный YAML из своего комплекта.'
if ($null -ne $Suggested) { $Suggested.Value = $null }
if ($null -ne $Outcome) { $Outcome.Value = $null }
try {
    if ($Guided) {
        if (-not $ProfilePath) {
            Write-Host 'В открывшемся окне выбери ALL.yaml для проверки всех подключений.'
            Write-Host 'Чтобы проверить одно подключение, выбери его YAML. Нажми «Открыть».'
        }
    } else {
        Write-Host 'Свой VPN. Проверка соединения с компьютера' -ForegroundColor Cyan
        if (-not $ProfilePath) { Write-Host 'Закрой Clash Verge через трей и выключи другие VPN. Выбери YAML своего сервера.' }
        Write-Host 'Для проверки нужны api.ipify.org, www.gstatic.com и cp.cloudflare.com. На входах REALITY также проверим обычный HTTPS с именем из профиля.'
        Write-Host 'С speed.cloudflare.com загрузим 64 КиБ без прокси и по одному разу через каждый узел, прошедший короткие проверки.'
    }
    if (-not $ProfilePath) { $ProfilePath = Select-LocalFile 'Профиль «Свой VPN»' 'Профиль Clash|*.yaml;*.yml' }
    $ProfilePath = (Resolve-Path -LiteralPath $ProfilePath).Path
    $nodes = @(Read-ProjectNodes $ProfilePath)
    $direct = @($nodes | Where-Object { -not $_.Bridge })
    $server = Get-ExpectedServer $direct
    $failureHint = 'Не удалось запустить проверку. Убедись, что Clash Verge установлен и закрыт через значок у часов.'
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
    # The local listeners can start before Mihomo finishes loading its providers.
    Start-Sleep -Milliseconds 400
    $report = Join-Path $PSScriptRoot ("VPN-check-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
    Write-Result "Свой VPN 2.2.1 | подробный отчёт | $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz') | Mihomo $version | узлов: $($nodes.Count)"
    $hybrid = @($nodes | Where-Object { $_.Proxy.type -eq 'vless' -and $_.Proxy['reality-opts']['support-x25519mlkem768'] })
    if ($hybrid.Count) { Write-Result "Поддержка X25519MLKEM768 в профиле включена для узлов: $($hybrid.Label -join ', ')." }
    Write-Result 'Отдельное ядро Mihomo. Системный прокси и TUN для проверки не требуются.'
    $requests = New-Object 'System.Collections.Generic.List[object]'
    $start = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $failureHint = 'Проверка прервалась. Закрой Clash Verge через значок у часов и повтори проверку профиля.'
    Invoke-Checks @($tests) $server
    $stop = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if (-not $core.HasExited) { $core.Kill() }
    $core.WaitForExit()
    Write-Details ($output.Result + "`n" + $errors.Result) $requests
    $xrayNodes = @($direct | Where-Object { $_.Proxy.type -eq 'vless' -and $_.Proxy.network -in 'tcp','grpc' })
    if ($OfferServerCheck -and $xrayNodes.Count) {
        Write-Result 'Сверка по SSH доступна для прямых входов VLESS по TCP и gRPC. Остальные входы проверены только с этого ПК.'
        try { Invoke-ServerCheck $xrayNodes $start $stop }
        catch { Write-Result 'Сверка с сервером недоступна. Проверки с ПК сохранены.' }
    }
    if (-not $Guided) {
        Write-Host "Готово. Отправляй только отчёт $report" -ForegroundColor Green
        Write-Host 'Профили YAML и файл links.txt содержат ключи доступа. Оставь их у себя.'
    }
} catch {
    if ($null -ne $Suggested) { $Suggested.Value = $null }
    $status = 'error'
    # Never echo third-party parser errors, process arguments or filenames into a guided message.
    if ($_.Exception -is [OperationCanceledException]) {
        $status = 'cancel'
        $failureHint = 'Выбор файла отменён. Проверка не запускалась.'
    } elseif ($_.Exception.Message -match '^(Адрес в YAML отличается|В профиле только мост\.|Проверь IPv4 сервера|Не найден curl\.exe|Не удалось записать отчёт\.|Тестовое ядро не запустилось\.)') {
        $failureHint = $_.Exception.Message
    }
    Set-CheckOutcome $status $failureHint
    if ($Guided) {
        if ($null -eq $Outcome) { Write-Host $failureHint -ForegroundColor Yellow }
        return
    }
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
