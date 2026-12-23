param(
    [string]$Scenario = "tamper",
    [int]$Repeat = 20,
    [double[]]$EWMAAlpha = @(0.1,0.3,0.6,1.0),
    [int[]]$QuarantinePenalty = @(4,6,8,10),
    [int[]]$QuarantineSeconds = @(10,30,60),
    [int[]]$EvidenceWindowSize = @(6,12,24),
    [int[]]$ProbationAssignments = @(1,2,4),
    [switch]$SkipBuild
)
$ErrorActionPreference = "Stop"
$configDir = Join-Path $PSScriptRoot "../results/sensitivity-configs"
New-Item -ItemType Directory -Force $configDir | Out-Null
foreach ($alpha in $EWMAAlpha) {
  foreach ($penalty in $QuarantinePenalty) {
    foreach ($seconds in $QuarantineSeconds) {
     foreach ($window in $EvidenceWindowSize) {
      foreach ($probation in $ProbationAssignments) {
      $release = [Math]::Max(0, $penalty - 3)
      $config = @{ ewma_alpha=$alpha; quarantine_penalty=$penalty; suspicious_penalty=[Math]::Max(1,$penalty-3); quarantine_release_penalty=$release; quarantine_seconds=$seconds; evidence_window_size=$window; probation_assignments=$probation }
      $path = Join-Path $configDir "alpha-$alpha-penalty-$penalty-seconds-$seconds-window-$window-probation-$probation.json"
      $config | ConvertTo-Json | Set-Content $path -Encoding UTF8
      $args = @("-Scenario",$Scenario,"-Mode","dual-trust-adaptive","-Repeat",$Repeat,"-SchedulerConfig",$path)
      if ($SkipBuild) { $args += "-SkipBuild" }
      & "$PSScriptRoot/run-stage5-live-windows.ps1" @args
      if ($LASTEXITCODE -ne 0) { throw "sensitivity run failed for $path" }
    }
      }
     }
  }
}
& "$PSScriptRoot/../dist/windows/analyze-study.exe" -results "$PSScriptRoot/../results/stage5-live"
