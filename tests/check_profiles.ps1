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
$pinned = @{server=$ip; sni='node.invalid'; password=$key; fingerprint=$pin; udp=$true}
$vless = @{server=$ip; type='vless'; uuid=$uid; tls=$true; servername='localhost'; udp=$true
           'client-fingerprint'='chrome'; 'reality-opts'=@{'public-key'=$pub; 'short-id'=''; 'support-x25519mlkem768'=$true}}
$items = @(
    ($pinned + @{type='hysteria2'; name='HY2-443'; port=443; alpn=@('h3')}),
    ($pinned + @{type='tuic'; name='TUIC-8443'; port=8443; uuid=$uid; alpn=@('h3')}),
    ($pinned + @{type='anytls'; name='ANYTLS-9443'; port=9443}),
    @{server=$ip; type='ss'; name='SS-8388'; port=8388; udp=$false; cipher='2022-blake3-aes-128-gcm'; password="${ss}:$ss"},
    ($vless + @{name='XHTTP-2053'; port=2053; network='xhttp'; 'xhttp-opts'=@{path='/synthetic/'; mode='stream-one'}}),
    ($vless + @{name='VLESS-443-MLKEM'; port=443; network='tcp'; flow='xtls-rprx-vision'})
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
    Write-Fixture ($entries + $legacy)
    $nodes = @(Read-ProjectNodes $fixture)
    $auto = Read-AutoGroup $fixture $nodes
    $tests = @($auto) + $nodes
    $json = New-TestConfig $tests
    $cfg = $json | ConvertFrom-Json
    Assert-Check ($cfg.proxies.Count -eq 8 -and $cfg.listeners.Count -eq 9) 'mixed profile'
    Assert-Check ($cfg.proxies[4].'xhttp-opts'.mode -eq 'stream-one') 'XHTTP'
    Assert-Check ($cfg.proxies[5].'reality-opts'.'support-x25519mlkem768' -eq $true) 'inline MLKEM'
    Assert-Check ($cfg.proxies[0].fingerprint -eq $pin -and $cfg.proxies[1].alpn[0] -eq 'h3') 'pin and alpn'
    Assert-Check ($json -notmatch 'untrusted|MATCH,DIRECT|skip-cert-verify') 'test isolation'
    $script:results = @()
    $script:tcpPorts = @()
    $script:tlsPorts = @()
    function Write-Result([string]$Line) { $script:results += $Line }
    function Test-Socket($Address,$Port) { $script:tcpPorts += $Port; 'OK' }
    function Start-Sleep { }
    function Test-WebRequest($Url,$Port,$ExpectedIP,$TlsProbe) {
        if ($TlsProbe) { $script:tlsPorts += $TlsProbe.port }
        $status = if ($Url -like '*ipify*') { 'VPN-IP' } else { 'OK' }
        [pscustomobject]@{Result=$status; Port=1234; Meta='test'}
    }
    $core = @{HasExited=$false}
    $requests = New-Object 'System.Collections.Generic.List[object]'
    $chosen = $null
    $Suggested = [ref]$chosen
    Invoke-Checks $tests $ip
    Assert-Check ($chosen -ceq 'HY2-443') 'recommend a passing node, not AUTO'
    Write-Details "[TCP] 127.0.0.1:1234 --> $key using AUTO[node-1]" $requests
    $report = $results -join ' '
    Assert-Check ($requests.Count -eq 36 -and $tcpPorts.Count -eq 12 -and $tlsPorts.Count -eq 4) 'TCP vs QUIC, TLS only for REALITY'
    Assert-Check ($report -notmatch "$ip|$pin|$uid|$key" -and $report.Contains('HY2-443 | QUIC/UDP')) 'summary privacy'
    Write-Host 'OK: Windows profile compatibility, node isolation, protocol tests and redacted summaries'
} finally {
    Remove-Item -LiteralPath $fixture -Force
}
