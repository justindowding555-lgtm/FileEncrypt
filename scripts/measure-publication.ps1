param(
    [string]$Directory = (Join-Path $PSScriptRoot '../src-tauri/target/measurements'),
    [ValidateRange(1, 1024)][int]$SizeMiB = 16,
    [ValidateRange(1, 20)][int]$Samples = 5
)

# Opt-in synthetic filesystem measurement only. It never opens the application,
# reads private files, or changes FileEncrypt's publication/durability policy.
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'This measurement uses Windows publication APIs.' }
$measureRoot = [IO.Path]::GetFullPath($Directory)
[IO.Directory]::CreateDirectory($measureRoot) | Out-Null
$scratch = Join-Path $measureRoot ('publication-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($scratch) | Out-Null
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class FileEncryptPublicationMeasurement {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern bool MoveFileEx(string existing, string destination, uint flags);
}
'@
$payload = New-Object byte[] (1024 * 1024)
[Security.Cryptography.RandomNumberGenerator]::Fill($payload)
$rows = @()
foreach ($writeThrough in @($false, $true)) {
    for ($sample = 0; $sample -lt $Samples; $sample++) {
        $partial = Join-Path $scratch ('sample-' + $writeThrough + '-' + $sample + '.partial')
        $published = $partial + '.published'
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $options = if ($writeThrough) { [IO.FileOptions]::WriteThrough } else { [IO.FileOptions]::None }
        $stream = [IO.FileStream]::new($partial, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 65536, $options)
        try {
            for ($block = 0; $block -lt $SizeMiB; $block++) { $stream.Write($payload, 0, $payload.Length) }
            # Keep explicit durable flushing and write-through namespace publication
            # in both synthetic cases; this is not an alternative app setting.
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        if (-not [FileEncryptPublicationMeasurement]::MoveFileEx($partial, $published, 8)) {
            throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
        }
        $clock.Stop()
        if ((Get-Item -LiteralPath $published).Length -ne $SizeMiB * 1024 * 1024) { throw 'Synthetic size check failed.' }
        $rows += @{ writeThrough=$writeThrough; sample=$sample; sizeMiB=$SizeMiB; milliseconds=$clock.Elapsed.TotalMilliseconds }
        # Exact generated file only, never recursive deletion or computed outside paths.
        if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($published)) -ne $scratch) { throw 'Measurement path escaped scratch directory.' }
        Remove-Item -LiteralPath $published
    }
}
$report = @{ schema=1; capturedAt=[DateTime]::UtcNow.ToString('o'); directory=$measureRoot; samples=$rows;
    scope='Synthetic Windows writes with Flush(true) and MoveFileEx WRITE_THROUGH; not encryption throughput or power-loss evidence' }
$destination = Join-Path $scratch 'results.json'
[IO.File]::WriteAllText($destination, ($report | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
Write-Host "Measurement saved at $destination"
