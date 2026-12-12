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
    Set-Content -LiteralPath "$temp\check.ps1" -Encoding ASCII -Value 'param($ProfilePath,[ref]$Suggested) $record.tests++; if ($Suggested) { $Suggested.Value = "HY2-443" }'
    . "$temp\upgrade.ps1" -Server '192.0.2.1' -Verify
    $Verify = $false
    $answers = [Collections.Generic.Queue[string]]::new()
    function Read-Host([string]$Prompt) {
        if (-not $answers.Count) { throw "Unexpected prompt $Prompt" }
        return $answers.Dequeue()
    }
    function Write-Host([string]$Object,[string]$ForegroundColor) {}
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

    function Expect-Menu([string[]]$Inputs, $Action, $User, $CheckCount, $Opened, [bool]$Shortcut=$false) {
        $record = @{ calls=0; tests=0; action=''; user=''; opened='' }
        $Download = $Shortcut
        foreach ($answer in $Inputs) { $answers.Enqueue($answer) }
        Invoke-V2
        if ($answers.Count -or $record.action -cne $Action -or $record.user -cne $User -or
            $record.tests -ne $CheckCount -or $record.calls -ne [int][bool]$Action) {
            throw "Unexpected prompts, actions or calls for $Action"
        }
        if ($Opened -and ($record.opened -notlike "*$Opened*" -or $record.opened -notlike '*V2-demo-*')) {
            throw "Wrong selection for $Action"
        }
        if (-not $Opened -and $record.opened) { throw 'Unexpected Explorer' }
    }

    Expect-Menu @('1','') sync '' 1 'HY2-443.yaml'
    Expect-Menu @('2') profile '' 0 'ALL.yaml'
    Expect-Menu @() profile '' 0 'ALL.yaml' $true
    Expect-Menu @('3') '' '' 1 ''
    Expect-Menu @('4','') '' '' 0 ''
    Expect-Menu @('4','OFF') off '' 0 ''
    Expect-Menu @('5','','') new '' 0 'ALL.yaml'
    Expect-Menu @('5','myphone','') new myphone 0 'ALL.yaml'
    Expect-Menu @('6','') install '' 0 'ALL.yaml'
    Expect-Menu @('1','0') '' '' 0 ''
    Write-Output 'OK: menus, profile shortcut, test selection, automatic and named enrollment, cancellation'
} finally {
    $env:LOCALAPPDATA = $oldLocal
    $full = [IO.Path]::GetFullPath($temp)
    if ($full -eq (Join-Path ([IO.Path]::GetTempPath()) $dirName) -and $dirName -cmatch '^svoy-menu-[a-f0-9]{32}$' -and (Test-Path -LiteralPath $full)) {
        Remove-Item -LiteralPath $full -Recurse -Force
    }
}
