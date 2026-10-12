param(
    [Parameter(Mandatory = $true)][string]$PrivateKeyPath,
    [Parameter(Mandatory = $true)][string]$PublicKeyPath,
    [string]$PasswordFilePath
)

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$private = (Resolve-Path -LiteralPath $PrivateKeyPath).Path
$public = (Get-Content -LiteralPath $PublicKeyPath -Raw).Trim()
if ([string]::IsNullOrWhiteSpace($public)) {
    throw 'The updater public key is empty.'
}
$releasePublic = (Get-Content -LiteralPath (Join-Path $projectRoot 'src-tauri/tauri.release.conf.json') -Raw | ConvertFrom-Json).plugins.updater.pubkey
if ($releasePublic -ne $public) {
    throw 'The release configuration public key does not match the selected keypair.'
}
$previousPrivate = $env:TAURI_SIGNING_PRIVATE_KEY
$previousPrivatePath = $env:TAURI_SIGNING_PRIVATE_KEY_PATH
$previousPassword = $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD
$previousPublic = $env:FILEENCRYPT_UPDATER_PUBKEY
# Validation and its dependency/test subprocesses must not inherit signing secrets.
Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY -ErrorAction SilentlyContinue
Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY_PATH -ErrorAction SilentlyContinue
Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD -ErrorAction SilentlyContinue
$env:FILEENCRYPT_UPDATER_PUBKEY = $public
Push-Location $projectRoot
try {
    $sourceStatus = git status --porcelain
    if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect release source status.' }
    if ($sourceStatus) { throw 'Commit the release source before building.' }
    # This gate includes all manifest/lockfile version comparisons and advisories.
    node scripts/quality-gate.mjs
    if ($LASTEXITCODE -ne 0) { throw 'Release quality gate failed.' }
    $version = (Get-Content -LiteralPath 'package.json' -Raw | ConvertFrom-Json).version
    if ([string]::IsNullOrEmpty($previousPassword)) {
        if (-not $PasswordFilePath -and (Test-Path -LiteralPath "$private.password.dpapi" -PathType Leaf)) {
            $PasswordFilePath = "$private.password.dpapi"
        }
        $protected = if ($PasswordFilePath) {
            (Get-Content -LiteralPath $PasswordFilePath -Raw).Trim() | ConvertTo-SecureString
        } else {
            Read-Host 'Enter the updater signing key password' -AsSecureString
        }
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($protected)
        try {
            $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            $protected.Dispose()
        }
    } else { $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $previousPassword }
    if ([string]::IsNullOrEmpty($env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD)) {
        throw 'The updater signing key password cannot be empty.'
    }
    try {
        $env:TAURI_SIGNING_PRIVATE_KEY = (Get-Content -LiteralPath $private -Raw).Trim()
        if ([string]::IsNullOrWhiteSpace($env:TAURI_SIGNING_PRIVATE_KEY)) { throw 'The signing private key is empty.' }
        npm run tauri build -- --config src-tauri/tauri.release.conf.json --bundles nsis -- --locked
        if ($LASTEXITCODE -ne 0) { throw "Tauri release build failed ($LASTEXITCODE)." }
    } finally {
        Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY -ErrorAction SilentlyContinue
        Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD -ErrorAction SilentlyContinue
    }
    $installer = Join-Path $projectRoot "src-tauri/target/release/bundle/nsis/FileEncrypt_${version}_x64-setup.exe"
    node scripts/release-provenance.mjs record $installer
    if ($LASTEXITCODE -ne 0) { throw 'Build provenance recording failed.' }
} finally {
    Pop-Location
    if ($null -eq $previousPrivate) { Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY -ErrorAction SilentlyContinue }
    else { $env:TAURI_SIGNING_PRIVATE_KEY = $previousPrivate }
    if ($null -eq $previousPrivatePath) { Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY_PATH -ErrorAction SilentlyContinue }
    else { $env:TAURI_SIGNING_PRIVATE_KEY_PATH = $previousPrivatePath }
    if ($null -eq $previousPassword) { Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD -ErrorAction SilentlyContinue }
    else { $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $previousPassword }
    if ($null -eq $previousPublic) { Remove-Item Env:FILEENCRYPT_UPDATER_PUBKEY -ErrorAction SilentlyContinue }
    else { $env:FILEENCRYPT_UPDATER_PUBKEY = $previousPublic }
}

Write-Host 'Signed installer, .sig, and build provenance are in src-tauri/target/release/bundle/nsis.'
