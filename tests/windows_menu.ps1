# Windows PowerShell 5.1. No network, SSH or Explorer. Use a copy with a stub check.ps1.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$oldLocal = $env:LOCALAPPDATA
$dirName = 'svoy-menu-' + [guid]::NewGuid().ToString('N')
$temp = Join-Path ([IO.Path]::GetTempPath()) $dirName
try {
    [void][IO.Directory]::CreateDirectory($temp)
    $env:LOCALAPPDATA = $temp
    Copy-Item -LiteralPath "$root\upgrade.ps1" -Destination $temp
    Copy-Item -LiteralPath "$root\server" -Destination $temp -Recurse
    $stub = @'
param($ProfilePath,[ref]$Suggested,[ref]$Outcome,[switch]$Guided,[string]$ExpectedServer)
if (-not $Guided -or $ExpectedServer -ne '192.0.2.1') { throw 'Wrong diagnostic args' }
$record.tests++
$record.file = $ProfilePath
if ($ProfilePath -and -not (Test-Path -LiteralPath $ProfilePath)) { throw 'Missing profile' }
$report = Join-Path $PSScriptRoot 'VPN-check-test.txt'
Set-Content -LiteralPath $report -Encoding UTF8 -Value 'test'
if ($record.state -eq 'ok') { $Suggested.Value = 'HY2-443' }
$Outcome.Value = [pscustomobject]@{ Status=$record.state; Profile=$ProfilePath; Report=$report; Message='test' }
'@
    Set-Content -LiteralPath "$temp\check.ps1" -Encoding ASCII -Value $stub
    . "$temp\upgrade.ps1" -Server '192.0.2.1' -Verify
    $Verify = $false
    $answers = [Collections.Generic.Queue[string]]::new()
    function Read-Host([string]$Prompt) {
        if (-not $answers.Count) { throw "Unexpected prompt $Prompt" }
        return $answers.Dequeue()
    }
    function Write-Host([string]$Object,[string]$ForegroundColor) { $record.text += $Object + [char]10 }
    function Get-Process {}
    function Start-Process($FilePath,$ArgumentList) { $record.opened = $ArgumentList }
    function Invoke-ProfileSession($Address,$Port,$Payload) {
        $record.calls++
        $command = $Payload.Split([char]10)[0].Substring(9) | ConvertFrom-Json
        $record.action = $command.action
        $record.user = $command.user
        if ($Address -ne '192.0.2.1' -or $Port -ne 22) { throw 'Address mismatch' }
        $collection = @{'ALL.yaml'="# Профиль Clash Verge — ключ «demo», сервер 192.0.2.1"+[char]10+'demo'; 'HY2-443.yaml'='example'}
        return [Convert]::ToBase64String($Utf8.GetBytes(($collection | ConvertTo-Json -Compress)))
    }

    function Expect-Menu([string[]]$Inputs, $Action, $User, $CheckCount, $Opened, [bool]$Shortcut=$false, [string]$State='ok', [string]$Configured='192.0.2.1') {
        $record = @{ calls=0; tests=0; action=''; user=''; opened=''; text=''; state=$State; file='' }
        $Server = $Configured
        $Download = $Shortcut
        foreach ($answer in $Inputs) { $answers.Enqueue($answer) }
        try { Invoke-V2 }
        catch {
            if ($State -ne 'error' -or $_.Exception.Message -notlike 'Проверка остановлена*') { throw }
            $record.failed = $true
        }
        if ($State -eq 'error' -and -not $record.failed) { throw 'Missing diagnostic error' }
        if ($answers.Count -or $record.action -cne $Action -or $record.user -cne $User -or
            $record.tests -ne $CheckCount -or $record.calls -ne [int][bool]$Action) {
            throw "Unexpected prompts, actions or calls for $Action"
        }
        if ($Opened -and ($record.opened -notlike "*$Opened*" -or ($Opened -like '*.yaml' -and $record.opened -notlike '*V2-demo-*'))) {
            throw "Wrong selection for $Action"
        }
        if (-not $Opened -and $record.opened) { throw 'Unexpected Explorer' }
        if ($CheckCount -and $State -eq 'ok' -and $record.text -notmatch 'режим TUN') {
            throw 'Missing import steps'
        }
        if ($State -ne 'ok' -and $record.text -match 'Файл для Clash Verge') { throw 'False positive' }
        if ($record.text.Contains('PRIVATE')) { throw 'Secret echoed' }
        if ($CheckCount -and $State -eq 'ok' -and $record.file -notlike '*\ALL.yaml') {
            throw 'Should have auto-selected ALL.yaml'
        }
        if ($State -eq 'cancel' -and $record.file) { throw 'Should have used file picker' }
    }

    Expect-Menu @('0') '' '' 0 ''
    Expect-Menu @('','x','0') '' '' 0 ''
    Expect-Menu @('3','0') '' '' 0 ''
    Expect-Menu @('3','1') '' '' 1 '' -State cancel
    Expect-Menu @('1','1') sync '' 1 'HY2-443.yaml'
    Expect-Menu @('1','','не понял','да') sync '' 1 'HY2-443.yaml'
    Expect-Menu @('1','0') '' '' 0 ''
    Expect-Menu @('1','нет') '' '' 0 ''
    Expect-Menu @('1','1') sync '' 1 'VPN-check-test.txt' -State none
    Expect-Menu @('1','1') sync '' 1 'VPN-check-test.txt' -State tunnel
    Expect-Menu @('1','1') sync '' 1 'VPN-check-test.txt' -State error
    Expect-Menu @('2','1') profile '' 0 'ALL.yaml'
    Expect-Menu @('1') profile '' 0 'ALL.yaml' -Shortcut $true
    Expect-Menu @('2','0') '' '' 0 ''
    # An export for a different server must not be suggested, even when newer.
    $other = Join-Path $temp 'Svoy-VPN\Profiles\V2-other-20991231-235959-999'
    [void][IO.Directory]::CreateDirectory($other)
    Set-Content -LiteralPath "$other\ALL.yaml" -Encoding UTF8 -Value '# Профиль Clash Verge — ключ «other», сервер 192.0.2.10'
    Expect-Menu @('3','1') '' '' 1 'HY2-443.yaml'
    Expect-Menu @('3','1') '' '' 1 'VPN-check-test.txt' -State none
    Expect-Menu @('3','2') '' '' 1 '' -State cancel
    Expect-Menu @('3','0') '' '' 0 ''
    Expect-Menu @('4','') '' '' 0 ''
    Expect-Menu @('4','1') '' '' 0 ''
    Expect-Menu @('4','OFF') off '' 0 ''
    Expect-Menu @('5','','1') new '' 0 'ALL.yaml'
    Expect-Menu @('5','?','myphone','1') new myphone 0 'ALL.yaml'
    Expect-Menu @('6','1') install '' 0 'ALL.yaml'
    Expect-Menu @('6','0') '' '' 0 ''
    Expect-Menu @('1','wrong','192.0.2.1','1') sync '' 1 'HY2-443.yaml' -Configured ''
    Set-Content -LiteralPath "$temp\server.txt" -Encoding ASCII -Value '192.0.2.1'
    Expect-Menu @('1','1') sync '' 1 'HY2-443.yaml' -Configured ''
    Expect-Menu @('3','1') '' '' 1 'HY2-443.yaml' -Configured ''
    Write-Output 'OK: wizard, retries, confirmation, auto-selection by server, fresh TXT, no SSH on retest, shortcut, cancellation'
} finally {
    $env:LOCALAPPDATA = $oldLocal
    $full = [IO.Path]::GetFullPath($temp)
    if ($full -eq (Join-Path ([IO.Path]::GetTempPath()) $dirName) -and $dirName -cmatch '^svoy-menu-[a-f0-9]{32}$' -and (Test-Path -LiteralPath $full)) {
        Remove-Item -LiteralPath $full -Recurse -Force
    }
}
