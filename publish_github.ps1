[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidatePattern('^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?$')]
    [string]$Repository = 'muvluv-patch-ita',
    [string]$ProjectPath
)

$ErrorActionPreference = 'Stop'

$requiredPaths = @(
    'README.md',
    '.gitignore',
    'publish_github.ps1',
    'docs',
    'tools',
    'translated/chapters',
    'translated/choices_ui.json'
)

if ($ProjectPath) {
    $projectCandidates = @($ProjectPath)
} else {
    $projectCandidates = @(
        $PSScriptRoot,
        (Get-Location).Path,
        'C:\ProgettiVNS\muvluv_patch_ita'
    ) | Select-Object -Unique
}

$projectRoot = $null
foreach ($candidate in $projectCandidates) {
    if (-not (Test-Path -LiteralPath $candidate -PathType Container)) { continue }
    $candidateRoot = (Resolve-Path -LiteralPath $candidate).Path
    $isProjectRoot = $true
    foreach ($path in $requiredPaths) {
        if (-not (Test-Path -LiteralPath (Join-Path $candidateRoot $path))) {
            $isProjectRoot = $false
            break
        }
    }
    if ($isProjectRoot) {
        $projectRoot = $candidateRoot
        break
    }
}

if (-not $projectRoot) {
    throw 'Cartella progetto non trovata. Passa -ProjectPath con il percorso che contiene docs, tools e translated.'
}
Set-Location -LiteralPath $projectRoot

foreach ($command in @('git', 'gh')) {
    if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
        throw "Comando richiesto non trovato: $command"
    }
}

& gh auth status *> $null
if ($LASTEXITCODE -ne 0) {
    throw 'Accedi prima a GitHub eseguendo: gh auth login -h github.com'
}

if (-not (Test-Path -LiteralPath '.git')) {
    & git init --initial-branch=main
    if ($LASTEXITCODE -ne 0) { throw 'Inizializzazione Git non riuscita.' }
}

# Aggiunge soltanto codice, documentazione e JSON tradotti. raw/, extracted/,
# reports/, cache e archivio compilato restano fuori dalla repository.
& git add -- README.md .gitignore publish_github.ps1 docs tools translated/chapters translated/choices_ui.json
if ($LASTEXITCODE -ne 0) { throw 'Preparazione dei file Git non riuscita.' }

& git diff --cached --quiet
if ($LASTEXITCODE -eq 1) {
    & git commit -m 'Avvia il progetto di traduzione italiana'
    if ($LASTEXITCODE -ne 0) {
        throw 'Commit non riuscito. Configura nome ed email Git e rilancia lo script.'
    }
} elseif ($LASTEXITCODE -ne 0) {
    throw 'Controllo dei file preparati non riuscito.'
}

& gh repo create $Repository --private --source . --remote origin --push
if ($LASTEXITCODE -ne 0) {
    throw 'Creazione o push non riusciti. Verifica nome repository, accesso GitHub e configurazione Git.'
}

Write-Host "Repository privata creata e aggiornata: $Repository"
