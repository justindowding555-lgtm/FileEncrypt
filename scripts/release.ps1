param(
    [switch]$Publish
)

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Push-Location $projectRoot
try {
    $branch = git branch --show-current
    if ($LASTEXITCODE -ne 0 -or $branch -ne 'main') { throw 'Run the release command from the main branch.' }
    $version = (Get-Content -LiteralPath 'package.json' -Raw | ConvertFrom-Json).version
    $notesPath = Join-Path $projectRoot "docs/releases/v$version.md"
    $notes = Get-Content -LiteralPath $notesPath -Raw
    if ([string]::IsNullOrWhiteSpace($notes)) { throw 'Release notes must not be empty.' }
    $privateKeyPath = Join-Path $env:LOCALAPPDATA 'FileEncrypt/updater/signing.key'
    $installer = Join-Path $projectRoot "src-tauri/target/release/bundle/nsis/FileEncrypt_${version}_x64-setup.exe"

    & (Join-Path $PSScriptRoot 'build-release.ps1') -PrivateKeyPath $privateKeyPath -PublicKeyPath "$privateKeyPath.pub"
    & (Join-Path $PSScriptRoot 'create-update-manifest.ps1') -Version $version -InstallerPath $installer -Notes $notes
    git push origin main
    if ($LASTEXITCODE -ne 0) { throw 'Could not push the release source to GitHub.' }
    & (Join-Path $PSScriptRoot 'publish-release.ps1') -NotesPath $notesPath -Publish:$Publish
} finally {
    Pop-Location
}
