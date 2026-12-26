# Runs every test, checks what it leaves behind, cleans up and checks that nothing is left.
$ErrorActionPreference = 'Stop'
$s = Join-Path $PSScriptRoot '..\Invoke-AgenticEmulation.ps1'
$root = Join-Path $env:ProgramData 'AgenticEmulation'
function Assert($ok, $what) { if (-not $ok) { Write-Output "FAIL $what"; exit 1 }; Write-Output "ok   $what" }
& $s -List
& $s -Test All -WhatIf
Assert (-not (Test-Path $root)) 'WhatIf changes nothing'
& $s -Test All -Confirm:$false | Format-Table Test, Technique, StartUtc
Assert (Test-Path "$root\wwwroot\i4028.aspx") 'marker files created'
Assert ((Get-ScheduledTask -TaskName AgenticEmulation_Microsoft_UPDATES).State -eq 'Disabled') 'task created and disabled'
Assert (Test-Path "$root\w3wp.exe") 'renamed shell created'
Set-Content "$root\secrets\mine.txt" 'not from the script'
& $s -Cleanup -Confirm:$false
Assert (Test-Path "$root\secrets\mine.txt") 'files that are not ours survive cleanup'
Remove-Item $root -Recurse
Assert (-not (Test-Path "$env:ProgramData\artx5v")) 'folders removed'
Assert (-not (Get-ScheduledTask -TaskName AgenticEmulation_Microsoft_UPDATES -ErrorAction SilentlyContinue)) 'task removed'
exit 0
