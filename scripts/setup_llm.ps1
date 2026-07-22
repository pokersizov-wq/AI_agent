param(
    [string]$Model = "qwen3:8b",
    [switch]$Install,
    [switch]$Pull
)

$ErrorActionPreference = "Stop"

function Find-Ollama {
    $cmd = Get-Command ollama -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    $candidates = @(
        "$env:LOCALAPPDATA\Programs\Ollama\ollama.exe",
        "$env:ProgramFiles\Ollama\ollama.exe",
        "$env:LOCALAPPDATA\Ollama\ollama.exe"
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            return $candidate
        }
    }
    return $null
}

function Show-ManualInstall {
    Write-Host "Ollama was not found."
    Write-Host "Install it from the official Ollama installer:"
    Write-Host "  irm https://ollama.com/install.ps1 | iex"
    Write-Host ""
    Write-Host "Or run this helper with installation enabled:"
    Write-Host "  powershell -ExecutionPolicy Bypass -File scripts\setup_llm.ps1 -Install -Pull"
}

$ollama = Find-Ollama
if (-not $ollama) {
    if (-not $Install) {
        Show-ManualInstall
        exit 1
    }

    Write-Host "Installing Ollama from the official Ollama installer..."
    Invoke-RestMethod https://ollama.com/install.ps1 | Invoke-Expression
    $ollama = Find-Ollama
    if (-not $ollama) {
        Write-Host "Ollama installer finished, but ollama.exe is still not visible in this PowerShell session."
        Write-Host "Open a new PowerShell window and run:"
        Write-Host "  ollama --version"
        exit 1
    }
}

Write-Host "Ollama executable: $ollama"
& $ollama --version

$serverOk = $false
try {
    Invoke-RestMethod http://127.0.0.1:11434/api/tags -TimeoutSec 5 | Out-Null
    $serverOk = $true
} catch {
    Write-Host "Ollama API is not responding yet. Trying to start 'ollama serve' in background..."
    Start-Process -FilePath $ollama -ArgumentList "serve" -WindowStyle Hidden
    Start-Sleep -Seconds 3
    try {
        Invoke-RestMethod http://127.0.0.1:11434/api/tags -TimeoutSec 10 | Out-Null
        $serverOk = $true
    } catch {
        Write-Host "Ollama is installed, but the local API is not responding at http://127.0.0.1:11434."
        Write-Host "Try opening a new PowerShell window and running:"
        Write-Host "  ollama serve"
        exit 1
    }
}

if ($serverOk) {
    Write-Host "Ollama API is reachable at http://127.0.0.1:11434."
}

if ($Pull) {
    Write-Host "Pulling model: $Model"
    & $ollama pull $Model
    Write-Host "Model is ready: $Model"
} else {
    Write-Host "Model pull skipped. To download the default model, run:"
    Write-Host "  ollama pull $Model"
}
