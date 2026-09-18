param(
    [ValidateSet('start', 'stop', 'unload')]
    [string]$Action = 'start',
    [ValidateNotNullOrEmpty()]
    [string]$Model = 'qwen3.5:2b'
)

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$toolsRoot = Join-Path $projectRoot '.tools'
$ollamaExecutable = Join-Path $toolsRoot 'ollama/ollama.exe'

if ($Action -eq 'stop') {
    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop |
        Where-Object { $_.LocalPort -eq 11434 } |
        Select-Object -ExpandProperty OwningProcess -Unique)
    if ($listeners.Count -eq 0) {
        Write-Output 'Ollama server is already stopped (port 11434 is not listening).'
        exit 0
    }
    # Validate every owner before stopping anything; never kill an unrelated server.
    $owners = @($listeners | ForEach-Object { Get-Process -Id $_ -ErrorAction Stop })
    foreach ($owner in $owners) {
        if ($owner.ProcessName -ne 'ollama' -or $owner.Path -ne $ollamaExecutable) {
            throw "Port 11434 belongs to another process/install (PID $($owner.Id)); refusing to stop it."
        }
    }
    foreach ($owner in $owners) {
        Stop-Process -InputObject $owner -ErrorAction Stop
        if (-not $owner.WaitForExit(5000)) {
            throw "Ollama PID $($owner.Id) did not exit within 5 seconds."
        }
        Write-Output "Ollama server stopped (PID $($owner.Id)). Model files are preserved."
    }
    exit 0
}

if (-not (Test-Path -LiteralPath $ollamaExecutable)) {
    throw "Ollama executable missing: $ollamaExecutable. See docs/ai_integration.md."
}

try {
    $existing = Invoke-RestMethod 'http://127.0.0.1:11434/api/version' -TimeoutSec 2
} catch {
    $existing = $null
}

if ($Action -eq 'unload') {
    if (-not $existing.version) {
        throw 'Cannot reach Ollama on localhost:11434. There is no reachable server to unload from.'
    }
    $env:OLLAMA_HOST = '127.0.0.1:11434'
    & $ollamaExecutable stop $Model
    if ($LASTEXITCODE -ne 0) {
        throw "Ollama could not unload model '$Model' (exit $LASTEXITCODE)."
    }
    Write-Output "Model '$Model' unloaded. Ollama server remains running; model files are preserved."
    exit 0
}

if ($existing.version) {
    Write-Output "Ollama already running on localhost:11434 (version $($existing.version))."
    exit 0
}

$env:OLLAMA_HOST = '127.0.0.1:11434'
$env:OLLAMA_MODELS = Join-Path $toolsRoot 'ollama-models'
$env:OLLAMA_CONTEXT_LENGTH = '4096'
$env:OLLAMA_NUM_PARALLEL = '1'
$env:OLLAMA_MAX_LOADED_MODELS = '1'
New-Item -ItemType Directory -Path $env:OLLAMA_MODELS -Force | Out-Null
$server = Start-Process -FilePath $ollamaExecutable -ArgumentList 'serve' `
    -WorkingDirectory $projectRoot -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput (Join-Path $toolsRoot 'ollama-stdout.log') `
    -RedirectStandardError (Join-Path $toolsRoot 'ollama-stderr.log')

for ($attempt = 0; $attempt -lt 30; $attempt++) {
    if ($server.HasExited) {
        throw 'Ollama exited. Check .tools/ollama-stderr.log.'
    }
    try {
        $ready = Invoke-RestMethod 'http://127.0.0.1:11434/api/version' -TimeoutSec 1
        if ($ready.version) {
            Write-Output "Ollama ready: version $($ready.version), PID $($server.Id)."
            Write-Output "Model directory: $env:OLLAMA_MODELS"
            exit 0
        }
    } catch {
        Start-Sleep -Milliseconds 300
    }
}
throw 'Ollama did not become ready. Check .tools/ollama-stderr.log.'
