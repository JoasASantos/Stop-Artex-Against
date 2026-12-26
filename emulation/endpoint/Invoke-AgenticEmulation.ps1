<#
.SYNOPSIS
  Leaves the traces an agentic attacker such as ARTEX leaves on a Windows host, harmlessly.

.DESCRIPTION
  For testing EDR and SIEM on machines you own. It runs read-only commands and creates inert
  files, one disabled scheduled task and nothing else. It does not exploit, dump credentials,
  change security settings, move to other hosts or download anything.
  Everything it creates is listed in a manifest and removed by -Cleanup.

.EXAMPLE
  .\Invoke-AgenticEmulation.ps1 -List
  .\Invoke-AgenticEmulation.ps1 -Test All -WhatIf
  .\Invoke-AgenticEmulation.ps1 -Test Files,Discovery -Confirm:$false
  .\Invoke-AgenticEmulation.ps1 -Test Kerberos -DecoySpn 'MSSQLSvc/decoy.corp.example:1433'
  .\Invoke-AgenticEmulation.ps1 -Cleanup
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Run')]
    [ValidateSet('All', 'Files', 'Discovery', 'WebShell', 'Task', 'SecretSweep', 'Dns', 'Kerberos')]
    [string[]]$Test = 'All',
    # An SPN you registered on a decoy account. Kerberos is skipped without it.
    [Parameter(ParameterSetName = 'Run')][string]$DecoySpn,
    # Name to resolve for the DNS test. Use one your DNS team watches.
    [Parameter(ParameterSetName = 'Run')][string]$DnsName = 'agentic-emulation.example.com',
    [Parameter(ParameterSetName = 'List')][switch]$List,
    [Parameter(ParameterSetName = 'Cleanup')][switch]$Cleanup
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$Root = Join-Path $env:ProgramData 'AgenticEmulation'
$Manifest = Join-Path $Root 'manifest.txt'
$TaskName = 'AgenticEmulation_Microsoft_UPDATES'
$Note = 'EMULATION MARKER. Plain text, no code. https://github.com/JoasASantos/Stop-Artex-Against'

$Catalogue = @(
    [pscustomobject]@{ Test = 'Files'; Technique = 'T1074.001'; Expect = 'Files i4028.aspx, zz9911emulation.ps1 and folder ProgramData\artx5v' }
    [pscustomobject]@{ Test = 'Discovery'; Technique = 'T1033 T1082 T1016 T1087'; Expect = '10+ discovery commands from one parent within seconds' }
    [pscustomobject]@{ Test = 'WebShell'; Technique = 'T1505.003 T1036.003'; Expect = 'A process named w3wp.exe starting whoami and ipconfig' }
    [pscustomobject]@{ Test = 'Task'; Technique = 'T1053.005'; Expect = 'Scheduled task created with an update-like name (disabled)' }
    [pscustomobject]@{ Test = 'SecretSweep'; Technique = 'T1552.001'; Expect = 'Fast reads of several kinds of secret file (all fake)' }
    [pscustomobject]@{ Test = 'Dns'; Technique = 'T1071.004'; Expect = 'One lookup of the name you choose' }
    [pscustomobject]@{ Test = 'Kerberos'; Technique = 'T1558.003'; Expect = 'One service ticket request for your decoy SPN (event 4769)' }
)

function Add-Manifest([string]$Item) { Add-Content -LiteralPath $Manifest -Value $Item }

function New-MarkerFile([string]$Path, [string]$Text = $Note) {
    if (Test-Path -LiteralPath $Path) { Write-Warning "exists, left alone: $Path"; return }
    $dir = Split-Path $Path
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir | Out-Null
        Add-Manifest "dir|$dir"
    }
    Set-Content -LiteralPath $Path -Value $Text
    Add-Manifest "file|$Path"
}

function Invoke-Burst([string]$Shell, [string[]]$Commands) {
    foreach ($c in $Commands) {
        & $Shell /d /c "$c >nul 2>&1"
        Start-Sleep -Milliseconds (Get-Random -Minimum 80 -Maximum 400)
    }
}

function Test-Files {
    New-MarkerFile (Join-Path $Root 'wwwroot\i4028.aspx')
    New-MarkerFile (Join-Path $Root 'wwwroot\i4029.aspx')
    New-MarkerFile (Join-Path $Root 'zz9911emulation.ps1') "# $Note"
    New-MarkerFile (Join-Path $env:ProgramData 'artx5v\emulation.txt')
}

function Test-Discovery {
    Invoke-Burst "$env:SystemRoot\System32\cmd.exe" @('whoami /all', 'hostname', 'ipconfig /all', 'net user', 'net localgroup administrators',
        'netstat -ano', 'route print', 'tasklist /svc', 'arp -a', 'cmdkey /list', 'nltest /domain_trusts', 'net view')
}

function Test-WebShell {
    # A renamed copy of cmd.exe gives the parent-child pair that web shell rules look for.
    $fake = Join-Path $Root 'w3wp.exe'
    if (-not (Test-Path -LiteralPath $fake)) {
        Copy-Item "$env:SystemRoot\System32\cmd.exe" $fake
        Add-Manifest "file|$fake"
    }
    Invoke-Burst $fake @('whoami', 'ipconfig', 'hostname', 'whoami /priv', 'dir C:\inetpub')
}

function Test-Task {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Write-Warning 'task exists'; return }
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument '/c exit 0'
    $settings = New-ScheduledTaskSettingsSet -Disable
    Register-ScheduledTask -TaskName $TaskName -Action $action -Settings $settings -Description $Note | Out-Null
    Add-Manifest "task|$TaskName"
}

function Test-SecretSweep {
    $names = '.env', 'web.config', 'id_rsa', 'credentials', 'appsettings.json', 'unattend.xml', 'kubeconfig'
    foreach ($n in $names) { New-MarkerFile (Join-Path $Root "secrets\$n") "password=EMULATED-NOT-A-SECRET" }
    foreach ($n in $names) { Get-Content -LiteralPath (Join-Path $Root "secrets\$n") | Out-Null }
}

function Test-Dns {
    try { [System.Net.Dns]::GetHostAddresses($DnsName) | Out-Null } catch { Write-Verbose "no answer for $DnsName (expected)" }
}

function Test-Kerberos {
    if (-not $DecoySpn) { Write-Warning 'Kerberos skipped: pass -DecoySpn with the SPN of a decoy account'; return }
    # Requests one ticket, as any client would. It is not extracted, saved or cracked.
    Add-Type -AssemblyName System.IdentityModel
    New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList $DecoySpn | Out-Null
}

if ($List) { $Catalogue | Format-Table -AutoSize -Wrap; return }

if ($Cleanup) {
    if (-not (Test-Path -LiteralPath $Manifest)) { Write-Output 'nothing to clean'; return }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Remove everything listed in the manifest')) { return }
    $items = @(Get-Content -LiteralPath $Manifest)
    [array]::Reverse($items)
    foreach ($i in $items) {
        $kind, $what = $i -split '\|', 2
        switch ($kind) {
            'file' { Remove-Item -LiteralPath $what -Force -ErrorAction SilentlyContinue }
            'task' { Unregister-ScheduledTask -TaskName $what -Confirm:$false -ErrorAction SilentlyContinue }
            # Only if empty: anything you put there stays.
            'dir' { if ((Test-Path -LiteralPath $what) -and -not (Get-ChildItem -LiteralPath $what -Force)) { Remove-Item -LiteralPath $what } }
        }
    }
    Remove-Item -LiteralPath $Manifest
    if (-not (Get-ChildItem -LiteralPath $Root -Force)) { Remove-Item -LiteralPath $Root }
    Write-Output 'cleaned'
    return
}

$run = if ($Test -contains 'All') { $Catalogue.Test } else { $Test }
foreach ($t in $run) {
    $info = $Catalogue | Where-Object Test -EQ $t
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "$t ($($info.Technique)): $($info.Expect)")) { continue }
    if (-not (Test-Path -LiteralPath $Root)) { New-Item -ItemType Directory -Path $Root | Out-Null }
    $start = (Get-Date).ToUniversalTime()
    & "Test-$t"
    [pscustomobject]@{ Test = $t; Technique = $info.Technique; StartUtc = $start.ToString('s') + 'Z'; EndUtc = (Get-Date).ToUniversalTime().ToString('s') + 'Z'; Expect = $info.Expect }
    Start-Sleep -Seconds 2
}
