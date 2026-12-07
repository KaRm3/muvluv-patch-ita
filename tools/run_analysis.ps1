param(
    [string]$TargetPath = "C:\gamesfiles\Visual Novels\Muv-Luv",
    [string]$ReportName = "report_script_muvluv.txt"
)

$ErrorActionPreference = "Stop"

# Forza UTF-8 per visualizzare correttamente eventuali caratteri giapponesi/accentati
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PythonScript = Join-Path $ScriptDir "analyze_scripts.py"
$ReportPath = Join-Path $ScriptDir $ReportName

if (-not (Test-Path -LiteralPath $TargetPath -PathType Container)) {
    Write-Host "[ERRORE] La cartella target non esiste: $TargetPath" -ForegroundColor Red
    exit 1
}

if (-not (Test-Path -LiteralPath $PythonScript -PathType Leaf)) {
    Write-Host "[ERRORE] Script Python non trovato in: $PythonScript" -ForegroundColor Red
    exit 1
}

# Individua l'eseguibile Python disponibile
$PythonExe = $null
$PythonArgsPrefix = @()

if (Get-Command "python" -ErrorAction SilentlyContinue) {
    $PythonExe = "python"
} elseif (Get-Command "py" -ErrorAction SilentlyContinue) {
    $PythonExe = "py"
    $PythonArgsPrefix = @("-3")
} else {
    Write-Host "[ERRORE] Python non trovato nel PATH. Installa Python 3 e riprova." -ForegroundColor Red
    exit 1
}

Write-Host "Avvio analisi con $PythonExe su '$TargetPath'..." -ForegroundColor Cyan

& $PythonExe @PythonArgsPrefix $PythonScript --path $TargetPath --report $ReportPath

if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERRORE] Lo script Python e terminato con codice $LASTEXITCODE." -ForegroundColor Red
    exit $LASTEXITCODE
}

Write-Host "Analisi completata." -ForegroundColor Green