param(
    [Parameter(Mandatory)]
    [string]$EvidenceDirectory
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path $EvidenceDirectory | Out-Null
$evidence = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
$base = @('-f', 'lab/compose.yaml')
$checks = @('-p', "capstone-final-checks-$PID") + $base + @('-f', 'lab/compose.checks.yaml')
$demo = @('-p', "capstone-final-demo-$PID") + $base + @('-f', 'lab/compose.protection.yaml')

function Invoke-LabCompose([string[]]$Compose, [string[]]$Command) {
    $oldPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & docker compose @Compose @Command
        if ($LASTEXITCODE -ne 0) { throw "Compose failed: $Command ($LASTEXITCODE)" }
    } finally {
        $ErrorActionPreference = $oldPreference
    }
}

if (Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue) {
    throw 'Port 8080 is already occupied'
}
try {
    Invoke-LabCompose $checks @('config', '--quiet')
    Invoke-LabCompose $checks @('run', '--rm', '-T', 'checks') |
        Set-Content -Encoding UTF8 (Join-Path $evidence 'defensive.json')
    $checked = Get-Content -Raw (Join-Path $evidence 'defensive.json') | ConvertFrom-Json
    if (-not $checked.passed -or $checked.proxy_blocking) { throw 'Defensive report failed' }
} finally {
    Invoke-LabCompose $checks @('down')
}

try {
    Invoke-LabCompose $demo @('build', 'demo')
    Invoke-LabCompose $demo @('up', '-d', '--wait', 'proxy')
    foreach ($step in 'exercise','acknowledge','investigate','document','close','verify') {
        Invoke-LabCompose $demo @('run', '--rm', '-T', 'demo', $step) |
            Set-Content -Encoding UTF8 (Join-Path $evidence "$step.json")
    }
    $proxy = Invoke-LabCompose $demo @('ps', '-q', 'proxy')
    $prior = [int](docker inspect --format '{{.RestartCount}}' $proxy)
    Invoke-LabCompose $demo @('exec', '-T', 'proxy', 'nginx', '-s', 'quit')
    $restarted = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        $count, $health = (docker inspect --format '{{.RestartCount}}|{{.State.Health.Status}}' $proxy) -split '\|'
        if ([int]$count -gt $prior -and $health -eq 'healthy') { $restarted = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $restarted) { throw 'Proxy failed to restart and recover' }
    "Automatic restart: $prior -> $count, $health"
    Invoke-LabCompose $demo @('stop', 'proxy')
    curl.exe --noproxy '*' --max-time 3 --silent --output NUL 'http://127.0.0.1:8080/'
    if ($LASTEXITCODE -eq 0) { throw 'Proxy available during deliberate outage' }
    "Stopped proxy unavailable: curl exit=$LASTEXITCODE"
    Invoke-LabCompose $demo @('up', '-d', '--wait', 'proxy')
    $http = curl.exe --noproxy '*' --max-time 5 --silent --output NUL --write-out '%{http_code}' 'http://127.0.0.1:8080/'
    if ($LASTEXITCODE -ne 0 -or $http -ne '200') { throw 'Proxy recovery failed' }
    $app = Invoke-LabCompose $demo @('ps', '-q', 'app')
    $address = docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $app
    foreach ($target in 'http://127.0.0.1:3000/', "http://${address}:3000/") {
        curl.exe --noproxy '*' --max-time 3 --silent --output NUL $target
        if ($LASTEXITCODE -eq 0) { throw 'Direct origin was reachable' }
        "Direct origin unreachable: curl exit=$LASTEXITCODE"
    }
    Invoke-LabCompose $demo @('run', '--rm', '-T', 'demo', 'verify') |
        Set-Content -Encoding UTF8 (Join-Path $evidence 'verify-restarted.json')
    $before = (Get-FileHash (Join-Path $evidence 'verify.json')).Hash
    $after = (Get-FileHash (Join-Path $evidence 'verify-restarted.json')).Hash
    if ($before -ne $after) { throw 'Finding or incident state changed after restart' }
    "Post-restart state matched: $after"
} finally {
    Invoke-LabCompose $demo @('down')
}
