# Offline Windows PowerShell 5.1 tests. The only child process is a local Python 3 interpreter.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
# Test the code actually shipped in the archive, including from an extraction without build templates.
$installer = [IO.File]::ReadAllText((Join-Path $root 'upgrade.ps1'))
$start = $installer.IndexOf('function Read-ProfileNumber(')
$end = $installer.IndexOf('function Save-Profiles(', $start)
$source = $installer.Substring($start,$end-$start)
$template = Join-Path $root 'tools\session.ps1.in'
if ((Test-Path -LiteralPath $template) -and
    ($source.Replace([string][char]13,'').TrimEnd() -cne [IO.File]::ReadAllText($template).Replace([string][char]13,'').TrimEnd())) {
    throw 'Embedded session differs from the template'
}
. ([scriptblock]::Create($source))
$python = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$answers = [Collections.Generic.Queue[string]]::new()
$screen = [Collections.Generic.List[string]]::new()

function Assert-Session([bool]$Ok, [string]$Message) {
    if (-not $Ok) { throw "Session test failed: $Message" }
}
function Read-Host([string]$Prompt) {
    if (-not $answers.Count) { throw 'Unexpected prompt' }
    return $answers.Dequeue()
}
function Write-Host([string]$Object,[string]$ForegroundColor) { $screen.Add($Object) }

function Invoke-MockSession([string]$Program) {
    $info = New-ProfileSessionInfo '192.0.2.15' 2202
    Assert-Session ($info.Arguments.Contains('-o StrictHostKeyChecking=yes')) 'host validation'
    Assert-Session ($info.Arguments.Contains('-p 2202 ')) 'SSH port'
    Assert-Session ($info.Arguments.Contains('-o ClearAllForwardings=yes')) 'no forwards'
    Assert-Session ($info.RedirectStandardInput -and $info.RedirectStandardOutput -and
        -not $info.RedirectStandardError -and -not $info.UseShellExecute -and -not $info.CreateNoWindow) 'console'
    if ($info.Arguments -cnotmatch 'root@192\.0\.2\.15 "python3 -IBu -c ''([^'']+)''"\z') {
        throw 'Unknown remote launcher'
    }
    $info.FileName = $python
    $info.Arguments = '-IBu -c "' + $Matches[1] + '"'
    return Invoke-SessionExchange $info $Program
}

function Assert-SessionFailure([string]$Program,[string]$Expected) {
    $message = ''
    try { $null = Invoke-MockSession $Program } catch { $message = $_.Exception.Message }
    Assert-Session ($message.Contains($Expected)) 'missing expected error'
    Assert-Session (-not $message.Contains('PRIVATE')) 'secret in error'
}

. "$root\upgrade.ps1" -Verify
$server = @'
import base64, json, sys
def send(tag, obj):
    payload = base64.b64encode(json.dumps(obj).encode()).decode()
    print(tag + ":" + payload, flush=True)
print("unrelated banner PRIVATE")
'@
$pick = $server + [char]10 + @'
send("SV2_KEYS", ["phone", "Phone", "pc-3"])
number = sys.stdin.buffer.readline()
assert sys.stdin.buffer.read() == b""
if number == b"0\n":
    sys.exit(0)
assert number == b"2\n"
send("SV2", {"ALL.yaml":"PRIVATE" * 30000})
'@
$answers.Enqueue('4')
$answers.Enqueue('abc')
$answers.Enqueue('2')
# Exercise the exact nested bootstrap used by the installer, including child stdin.
$bundle = Read-Bundle
$bundle['upgrade.py'] = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pick))
$wrapped = New-Payload $bundle profile '' '192.0.2.15'
# The bootstrap targets Linux, while this test's Python runs on Windows.
$first = Invoke-MockSession ($wrapped.Replace('signal.signal(signal.SIGHUP,signal.SIG_IGN)', 'pass'))
Assert-Session ($first.Length -gt 250000 -and $answers.Count -eq 0) 'profile choice through real runner'
$answers.Enqueue('2')
$large = '#' + ('x' * 220000) + [char]10 + '# Русский текст' + [char]10 + $pick
$output = @(Invoke-MockSession $large)
Assert-Session ($output.Count -eq 1 -and $answers.Count -eq 0) 'single result with retries'
$decoded = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($output[0])) | ConvertFrom-Json
Assert-Session ($decoded.'ALL.yaml' -ceq ('PRIVATE' * 30000)) 'large transfer'
Assert-Session (($screen -ccontains '  1  phone') -and ($screen -ccontains '  2  Phone')) 'case-sensitive keys'
foreach ($cancel in @('', '0')) {
    $answers.Enqueue($cancel)
    $output = Invoke-MockSession $pick
    Assert-Session ($null -eq $output -and $answers.Count -eq 0) 'cancel'
}
$one = $server + [char]10 + @'
send("SV2_KEYS", ["one"])
assert sys.stdin.buffer.readline() == b"1\n"
send("SV2", {})
'@
$answers.Enqueue('1')
Assert-Session ((Invoke-MockSession $one) -ceq 'e30=') 'single option'
Assert-Session ((Invoke-MockSession 'print("SV2:e30=")') -ceq 'e30=') 'no prompt'
foreach ($bad in @('[]', '"PRIVATE"', '["PRIVATE!"]', '["a","a"]', '["x",1]', '["x\ny"]')) {
    Assert-SessionFailure ($server + [char]10 + 'send("SV2_KEYS", ' + $bad + ')') 'список ключей'
}
Assert-SessionFailure 'print("SV2:e30="); print("SV2:e30=")' 'Неожиданный ответ'
Assert-SessionFailure 'print("SV2:PRIVATE!")' 'Не получен ответ'
Assert-SessionFailure 'print("SV2:e30="); sys.exit(1)' 'Не получен ответ'
Assert-SessionFailure 'sys.exit(255)' 'SSH недоступен'
Assert-Session (-not (($screen -join ' ') -cmatch 'PRIVATE')) 'secret in console'
foreach ($badAddress in @('192.0.2.15 -o Invalid','999.0.0.1')) {
    $rejected = $false
    try { $null = New-ProfileSessionInfo $badAddress 22 } catch { $rejected = $true }
    Assert-Session $rejected 'invalid address'
}
Write-Output 'OK: local bidirectional session, case-sensitive keys, selection, cancellation and errors.'
