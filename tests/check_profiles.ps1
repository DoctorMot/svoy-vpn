# Offline tests for Windows PowerShell 5.1. No VPN connection, SSH or external requests.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$source = [IO.File]::ReadAllText((Join-Path $root 'check.ps1'))
$defs = $source.Substring($source.IndexOf('function Select-LocalFile'), $source.IndexOf('$core = $null') - $source.IndexOf('function Select-LocalFile'))
. ([scriptblock]::Create($defs))

function Assert-Check([bool]$Condition, [string]$Label) {
    if (-not $Condition) { throw "Check failed: $Label" }
}
$ip = '127.0.0.1'
$key = 'synthetic-secret-123456'
$uid = [guid]::NewGuid().ToString()
$pin = 'a' * 64
$pub = 'A' * 43
$ss = [Convert]::ToBase64String([byte[]]::new(16))
$awg = @{type='wireguard'; server=$ip; name='AWG-51820'; port=51820; ip='10.77.62.2'; udp=$true
         mtu=1280; 'remote-dns-resolve'=$true; dns=@('1.1.1.1','9.9.9.9')
         'private-key'=[Convert]::ToBase64String([byte[]](1..32))
         'public-key'=[Convert]::ToBase64String([byte[]](33..64))
         'pre-shared-key'=[Convert]::ToBase64String([byte[]](65..96))
         'amnezia-wg-option'=@{jc=4; jmin=40; jmax=70; s1=75; s2=93; h1=10000; h2=20000; h3=30000; h4=999999999}}
$pinned = @{server=$ip; sni='node.invalid'; password=$key; fingerprint=$pin; udp=$true}
$vless = @{server=$ip; type='vless'; uuid=$uid; tls=$true; servername='localhost'; udp=$true
           'client-fingerprint'='chrome'; 'reality-opts'=@{'public-key'=$pub; 'short-id'=''; 'support-x25519mlkem768'=$true}}
$items = @(
    ($pinned + @{type='hysteria2'; name='HY2-443'; port=443; alpn=@('h3')}),
    ($pinned + @{type='tuic'; name='TUIC-8443'; port=8443; uuid=$uid; alpn=@('h3')}),
    ($pinned + @{type='anytls'; name='ANYTLS-9443'; port=9443}),
    @{server=$ip; type='ss'; name='SS-8388'; port=8388; udp=$false; cipher='2022-blake3-aes-128-gcm'; password="${ss}:$ss"},
    ($vless + @{name='XHTTP-2053'; port=2053; network='xhttp'; 'xhttp-opts'=@{path='/synthetic/'; mode='stream-one'}}),
    ($vless + @{name='VLESS-443-MLKEM'; port=443; network='tcp'; flow='xtls-rprx-vision'}),
    $awg
)
$legacy = @"
  - name: VLESS-443
    type: vless
    server: $ip
    port: 443
    uuid: "$uid"
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: localhost
    client-fingerprint: chrome
    reality-opts:
      public-key: "$pub"
      short-id: ""
  - name: GRPC-8443
    type: vless
    server: $ip
    port: 8443
    uuid: "$uid"
    network: grpc
    tls: true
    servername: localhost
    client-fingerprint: chrome
    reality-opts:
      public-key: "$pub"
      short-id: "abcd"
      support-x25519mlkem768: true
    grpc-opts:
      grpc-service-name: "$key"
"@
$fixture = [IO.Path]::GetTempFileName()
try {
    function Write-Fixture([string[]]$Entries) {
        Set-Content -LiteralPath $fixture -Encoding UTF8 -Value (@('proxies:') + $Entries + @(
            'proxy-groups:', '  - name: AUTO', '    type: fallback', '    url: https://untrusted.invalid',
            'rules:', '  - MATCH,DIRECT'))
    }
    Write-Fixture $legacy
    $old = @(Read-ProjectNodes $fixture)
    Assert-Check ($old.Count -eq 2 -and $old[1].Proxy['reality-opts']['support-x25519mlkem768']) 'legacy + MLKEM'
    $entries = @($items | ForEach-Object { '  - ' + ($_ | ConvertTo-Json -Depth 8 -Compress) })
    foreach ($entry in $entries) {
        Write-Fixture $entry
        Assert-Check (@(Read-ProjectNodes $fixture).Count -eq 1) 'single node'
    }
    foreach ($bad in @($entries[0].Replace($pin,''), $entries[0].Replace('"name":','"skip-cert-verify":true,"name":'), $entries[0].Substring(0,$entries[0].Length-2))) {
        Write-Fixture $bad
        $rejected = $false
        try { $null = Read-ProjectNodes $fixture } catch { $rejected = -not $_.Exception.Message.Contains($key) }
        Assert-Check $rejected 'untrusted fields, malformed JSON, raw errors'
    }
    $awgEntry = $entries[-1]
    $awgKeys = @($awg.'private-key',$awg.'pre-shared-key',$awg.'public-key')
    foreach ($bad in @(
        $awgEntry.Replace($awg.'private-key', 'invalid'),
        $awgEntry.Replace($awg.'public-key', $awg.'private-key'),
        $awgEntry.Replace($awg.'pre-shared-key', ('A' * 43) + '='),
        $awgEntry.Replace('10.77.62.2', '10.77.62.255'),
        $awgEntry.Replace('1.1.1.1', '127.0.0.1'),
        $awgEntry.Replace('"jc":4','"jc":4,"i1":"unknown"'),
        $awgEntry.Replace('"mtu":1280','"mtu":1280,"allowed-ips":["0.0.0.0/0"]'),
        $awgEntry.Replace('"port":51820','"port":"51820"'),
        $awgEntry.Replace('"remote-dns-resolve":true','"remote-dns-resolve":false'),
        $awgEntry.Replace('"h2":20000','"h2":10000'),
        $awgEntry.Replace('"h2":20000','"h2":9999'),
        $awgEntry.Replace('"h2":20000','"h2":"20000"'),
        $awgEntry.Replace('"h2":20000','"h2":20000.5')
    )) {
        Write-Fixture $bad
        $rejected = $false
        try { $null = Read-ProjectNodes $fixture } catch {
            $rejected = $true
            foreach ($secret in $awgKeys) { Assert-Check (-not $_.Exception.Message.Contains($secret)) 'no AWG secrets in errors' }
        }
        Assert-Check $rejected 'AWG strict fields, keys, options, IP, DNS and port'
    }
    Write-Fixture ($entries + $legacy)
    $nodes = @(Read-ProjectNodes $fixture)
    $auto = Read-AutoGroup $fixture $nodes
    $tests = @($auto) + $nodes
    $json = New-TestConfig $tests
    $cfg = $json | ConvertFrom-Json
    Assert-Check ($cfg.proxies.Count -eq 9 -and $cfg.listeners.Count -eq 10) 'mixed profile'
    Assert-Check ($cfg.proxies[4].'xhttp-opts'.mode -eq 'stream-one') 'XHTTP'
    Assert-Check ($cfg.proxies[5].'reality-opts'.'support-x25519mlkem768' -eq $true) 'inline MLKEM'
    $wire = $cfg.proxies[6]
    Assert-Check ($wire.type -ceq 'wireguard' -and $wire.name -ceq 'node-7' -and $wire.'amnezia-wg-option'.h4 -eq 999999999 -and
        $wire.'private-key' -ceq $awg.'private-key' -and $wire.'pre-shared-key' -ceq $awg.'pre-shared-key' -and
        $wire.'public-key' -ceq $awg.'public-key' -and $wire.ip -ceq $awg.ip -and $wire.'remote-dns-resolve' -and
        $wire.dns.Count -eq 2 -and $wire.port -eq 51820 -and $wire.udp -and $wire.mtu -eq 1280) 'AWG config'
    Assert-Check ($cfg.proxies[0].fingerprint -eq $pin -and $cfg.proxies[1].alpn[0] -eq 'h3') 'pin and alpn'
    Assert-Check ($json -notmatch 'untrusted|MATCH,DIRECT|skip-cert-verify') 'test isolation'
    # Exercise the actual entry point. Even if validation regresses, no executable can be launched.
    $result = $null
    $chosen = 'stale'
    $missingExe = "$fixture.missing"
    & "$root\check.ps1" -Guided -ProfilePath $fixture -CorePath $missingExe -ExpectedServer '192.0.2.1' -Suggested ([ref]$chosen) -Outcome ([ref]$result)
    Assert-Check ($result.Status -eq 'error' -and -not $result.Report -and $null -eq $chosen -and
        $result.Message.Contains('Адрес в YAML') -and $result.Profile -ceq $fixture) 'guided mismatch and no stale recommendation'
    & "$root\check.ps1" -Guided -ProfilePath $fixture -CorePath $missingExe -ExpectedServer $ip -Outcome ([ref]$result)
    Assert-Check ($result.Status -eq 'error' -and $result.Message.Contains('Clash Verge') -and
        -not $result.Message.Contains($fixture)) 'guided missing executable without raw error'
    Write-Fixture @('  - {"password":"' + $key)
    & "$root\check.ps1" -Guided -ProfilePath $fixture -CorePath $missingExe -Outcome ([ref]$result)
    Assert-Check ($result.Status -eq 'error' -and -not $result.Report -and
        $result.Message.Contains('ALL.yaml') -and -not $result.Message.Contains($key)) 'guided parser privacy'

    # Replace the dialog in memory to keep cancellation deterministic on a headless machine.
    $cancelMock = $source.Replace("    Add-Type -AssemblyName System.Windows.Forms", "    throw [OperationCanceledException]::new()")
    Assert-Check ($cancelMock -cne $source) 'file dialog mocked'
    & ([scriptblock]::Create($cancelMock)) -Guided -CorePath $missingExe -Outcome ([ref]$result) 6>$null
    Assert-Check ($result.Status -eq 'cancel' -and -not $result.Report -and -not $result.Profile) 'guided cancel returns to caller'

    function Test-Socket($Address,$Port) { $session.tcp++; 'OK' }
    function Start-Sleep { }
    # Stub only curl so all request construction and response parsing runs as on Windows.
    function Invoke-ProbeCurl([string[]]$Options, [string]$Url) {
        $port = 0
        $connect = '000'
        if ($Options -contains '--proxy') {
            $endpoint = [uri]$Options[([array]::IndexOf($Options,'--proxy') + 1)]
            Assert-Check ($endpoint.Host -ceq '127.0.0.1' -and $endpoint.Scheme -ceq 'http') 'local proxy'
            $port = $endpoint.Port
            $connect = '200'
        } else {
            Assert-Check ($Options -contains '*') 'no external proxy on direct probes'
        }
        $body = $key
        $http = 200
        $code = 0
        $tail = ''
        if ($Url -ceq 'https://speed.cloudflare.com/__down?bytes=65536') {
            $session.downloads += $port
            $argsText = $Options -join ' '
            Assert-Check ($argsText.StartsWith('-q ') -and $argsText.Contains('--max-time 10 ') -and
                $argsText.Contains('--max-filesize 65536 ') -and $argsText.Contains('--output NUL') -and
                $argsText.Contains('%{size_download}') -and $argsText.Contains('--max-redirs 0 ') -and
                $argsText -cnotmatch '--insecure|--location| -[kL]\b') 'bounded HTTPS download'
            $tail = ':65536'
            switch ($session.failures[$port]) {
                'partial' { $tail = ':16384' }
                'redirect' { $http = 302 }
                'timeout' { $code = 28 }
                'invalid' { $tail = ':' + $key }
            }
        } elseif ($Options -contains '--connect-to') {
            $session.tls++
        } elseif ($Url -ceq 'https://api.ipify.org') {
            $body = if ($port -or $session.tunnel) { $ip } else { '192.0.2.123' }
        } elseif ($Url -ceq 'https://www.gstatic.com/generate_204') {
            $http = 204
            if ($session.miss -eq $port) { $http = 403; $session.miss = -1 }
        } else { throw 'Unexpected probe' }
        $line = "SV:${http}:${connect}:1234:0.010:0.020:0.030$tail"
        [pscustomobject]@{ Lines=@($body,$line); Code=$code }
    }
    function Invoke-Scenario([hashtable]$Failures=@{}, [int]$Miss=-1, [switch]$Tunnel, [switch]$Single, [switch]$Wire) {
        if ($Single -or $Wire) {
            $index = if ($Wire) { 6 } else { 0 }
            $nodes = @($nodes[$index])
            $tests = @($auto) + $nodes
        }
        $session = @{ screen=[Collections.Generic.List[string]]::new(); downloads=@(); tcp=0; tls=0
                      failures=$Failures; miss=$Miss; tunnel=$Tunnel }
        $core = @{HasExited=$false}
        $requests = [Collections.Generic.List[object]]::new()
        $chosen = 'previous'
        $Suggested = [ref]$chosen
        $Guided = $true
        $report = $fixture
        $ProfilePath = 'ALL.yaml'
        $result = $null
        $Outcome = [ref]$result
        function Write-Host([string]$Object,[string]$ForegroundColor) { $session.screen.Add($Object) }
        Set-Content -LiteralPath $fixture -Value '' -Encoding UTF8
        Invoke-Checks $tests $ip
        Write-Details "[TCP] 127.0.0.1:1234 --> $key using AUTO[node-1]" $requests
        $screen = $session.screen -join ' '
        Assert-Check ($screen -notmatch "ipify|gstatic|Mihomo=|CONNECT=|$key|$ip|$uid|$pin" -and
            $screen.Contains('64 КиБ') -and $screen.Contains('Раунд 1 из') -and
            $screen.Contains("[1/$($tests.Count)]")) 'short guided progress without diagnostics'
        Assert-Check ($result.Report -ceq $fixture -and $result.Profile -ceq 'ALL.yaml' -and
            $result.Message -and -not $result.Message.Contains($key)) 'guided outcome and saved report'
        $report = [IO.File]::ReadAllText($fixture)
        Assert-Check ($report -notmatch "$ip|192\.0\.2\.123|$pin|$uid|$key") 'summary privacy'
        foreach ($secret in $awgKeys) {
            Assert-Check (-not $report.Contains($secret) -and -not $screen.Contains($secret) -and
                -not $result.Message.Contains($secret)) 'AWG summary privacy'
        }
        if (-not $Wire) { Assert-Check ($report.Contains('HY2-443 | QUIC/UDP')) 'HY2 transport' }
        if (-not $Single) { Assert-Check ($report.Contains('AWG-51820 | AmneziaWG/UDP')) 'AWG transport' }
        if ($Single -or $Wire) {
            Assert-Check ($session.tcp -eq 0 -and $session.tls -eq 0) 'UDP only'
            $rounds = 3
        } else {
            Assert-Check ($session.tcp -eq 12 -and $session.tls -eq 4) 'TCP vs QUIC, TLS only for REALITY'
            $rounds = 2
        }
        $shortCount = $tests.Count * $rounds * 2
        Assert-Check ($requests.Count -eq $shortCount + ($session.downloads.Count - 1)) 'include all proxied requests'
        Assert-Check ($session.downloads -notcontains $auto.LocalPort -and
            @($session.downloads | Where-Object { $_ -eq 0 }).Count -eq 1) 'one control, no AUTO download'
        return [pscustomobject]@{ Suggested=$chosen; Log=$report; Downloads=$session.downloads; Result=$result }
    }

    $normal = Invoke-Scenario
    Assert-Check ($normal.Result.Status -ceq 'ok' -and $normal.Result.Message.Contains('HY2-443')) 'guided success'
    Assert-Check ($normal.Suggested -ceq 'HY2-443' -and $normal.Log.Contains('байт=65536/65536')) 'full result'
    Assert-Check (($normal.Downloads -join ',') -ceq ((@(0) + $nodes.LocalPort) -join ',')) 'one download per passing node'
    $single = Invoke-Scenario -Single
    Assert-Check ($single.Suggested -ceq 'HY2-443' -and $single.Downloads.Count -eq 2) 'one download after three rounds'
    $wireTest = Invoke-Scenario -Wire
    Assert-Check ($wireTest.Suggested -ceq 'AWG-51820' -and $wireTest.Downloads.Count -eq 2 -and
        -not $wireTest.Log.Contains('QUIC')) 'AWG only'
    $already = Invoke-Scenario -Tunnel
    Assert-Check ($already.Result.Status -ceq 'tunnel') 'guided tunnel'
    Assert-Check ($null -eq $already.Suggested -and $already.Log.Contains('Выключи TUN')) 'no suggestion with TUN'
    $first = $nodes[0].LocalPort
    $unstable = Invoke-Scenario -Miss $first
    Assert-Check ($unstable.Suggested -ceq 'TUIC-8443' -and $unstable.Downloads -notcontains $first) 'skip unstable node'
    $fail = @{}
    $fail[$first] = 'partial'
    $next = Invoke-Scenario -Failures $fail
    Assert-Check ($next.Suggested -ceq 'TUIC-8443' -and $next.Log.Contains('байт=16384/65536')) 'skip short-only first node'
    $fail.Clear()
    $fail[0] = 'timeout'
    Assert-Check ((Invoke-Scenario -Failures $fail).Suggested -ceq 'HY2-443') 'direct control can fail independently'
    foreach ($node in $nodes) { $fail[$node.LocalPort] = 'partial' }
    $fail[$first] = 'redirect'
    $fail[$nodes[1].LocalPort] = 'timeout'
    $fail[$nodes[2].LocalPort] = 'invalid'
    $short = Invoke-Scenario -Failures $fail
    Assert-Check ($short.Result.Status -ceq 'none' -and $short.Result.Message.Contains('64 КиБ')) 'guided no recommendation'
    Assert-Check ($null -eq $short.Suggested -and $short.Log.Contains('Только короткие проверки') -and
        $short.Log.Contains('HTTP-302') -and $short.Log.Contains('timeout')) 'no suggestion for incomplete probes'
    Write-Host 'OK: profile compatibility, node isolation, bounded downloads, selection and redacted summaries'
} finally {
    Remove-Item -LiteralPath $fixture -Force
}
