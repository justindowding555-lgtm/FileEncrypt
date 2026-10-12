param(
    [Parameter(Mandatory=$true)][int[]]$ProcessIds,
    [Parameter(Mandatory=$true)][string]$Workload,
    [ValidateRange(1, 600)][int]$DurationSeconds = 60,
    [string]$OutputPath = (Join-Path $PSScriptRoot '../src-tauri/target/measurements/resources.json')
)

# Opt-in read-only sampling of an ALREADY RUNNING dev app and its webview
# processes. Workloads are performed by the operator; this script starts none.
$ErrorActionPreference = 'Stop'
$samples = @()
$clock = [Diagnostics.Stopwatch]::StartNew()
while ($clock.Elapsed.TotalSeconds -lt $DurationSeconds) {
    foreach ($processId in $ProcessIds) {
        $process = Get-Process -Id $processId -ErrorAction SilentlyContinue
        if ($process) {
            $samples += @{ seconds=$clock.Elapsed.TotalSeconds; processId=$processId; name=$process.ProcessName;
                privateBytes=$process.PrivateMemorySize64; workingSetBytes=$process.WorkingSet64;
                handles=$process.HandleCount; cpuSeconds=$process.TotalProcessorTime.TotalSeconds }
        }
    }
    Start-Sleep -Milliseconds 250
}
$output = [IO.Path]::GetFullPath($OutputPath)
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($output)) | Out-Null
$report = @{ schema=1; capturedAt=[DateTime]::UtcNow.ToString('o'); workload=$Workload; processIds=$ProcessIds; samples=$samples;
    scope='Private bytes, working set, handles and CPU for explicitly supplied running processes; excludes GPU memory, paging/dumps and unsampled decoder processes' }
[IO.File]::WriteAllText($output, ($report | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
Write-Host "Read-only process samples saved at $output"
