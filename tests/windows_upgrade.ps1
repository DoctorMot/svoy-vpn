# Windows PowerShell 5.1, Python 3. No SSH, no credentials, no outside connections.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
. "$root\upgrade.ps1" -Verify
$bundle = Read-Bundle
$payload = New-Payload $bundle install demo 192.0.2.4
$parser = @"
import ast, base64, pathlib, sys
data = sys.stdin.buffer.read().decode('ascii')
tree = ast.parse(data)
packet = ast.literal_eval(tree.body[0].value)
assert packet['server'] == '192.0.2.4' and packet['action'] == 'install' and packet['user'] == 'demo'
assert set(packet['files']) == {'profiles.py','transports.py','upgrade.py','vpn'}
for name, text in packet['files'].items():
    content = (pathlib.Path('server') / name).read_bytes().replace(b'\r\n', b'\n')
    assert base64.b64decode(text, validate=True) == content
"@
Push-Location $root
try {
    $payload | python -IB -c $parser
    if ($LASTEXITCODE -ne 0) { throw 'Installer payload validation failed' }
} finally { Pop-Location }
function Packet($Files) { return [Convert]::ToBase64String($Utf8.GetBytes(($Files | ConvertTo-Json -Compress))) }
$old = $env:LOCALAPPDATA
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('svoy-test-' + [Guid]::NewGuid().ToString('N'))
try {
    $env:LOCALAPPDATA = $tmp
    $files = @{'ALL.yaml'='тест'; 'HY2-443.yaml'='ok'; 'VLESS-443-MLKEM.yaml'='ok'; 'links.txt'='synthetic'}
    $folder = Save-Profiles (Packet $files)
    foreach ($key in $files.Keys) {
        if ([IO.File]::ReadAllText((Join-Path $folder $key)) -cne $files[$key]) { throw 'File transfer failed' }
    }
    foreach ($bad in @(@{'ALL.yaml'='ok'; '../unsafe.yaml'='bad'}, @{'ALL.yaml'=42}, @{'missing'='ok'})) {
        $rejected = $false
        try { $null = Save-Profiles (Packet $bad) } catch { $rejected = $true }
        if (-not $rejected) { throw 'Invalid download accepted' }
    }
    Write-Host 'OK: upgrade manifest, SSH payload, UTF-8 export, unsafe names rejected'
} finally {
    $env:LOCALAPPDATA = $old
    if ((Test-Path -LiteralPath $tmp) -and ([IO.Path]::GetFullPath($tmp) -eq $tmp) -and
        ((Split-Path $tmp -Leaf) -cmatch '^svoy-test-[a-f0-9]{32}$')) {
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }
}
