[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$AgentExe = '',
    [string]$DataDir = '',
    [string]$ServiceName = 'HomeProxyAgent',
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

if ($Uninstall) {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne 'Stopped' -and $PSCmdlet.ShouldProcess($ServiceName, 'Stop Windows service')) {
            Stop-Service -Name $ServiceName -Force
            $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
        }
        if ($PSCmdlet.ShouldProcess($ServiceName, 'Delete Windows service')) {
            & sc.exe delete $ServiceName | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed ($LASTEXITCODE)" }
        }
    }
    return
}

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if ([string]::IsNullOrWhiteSpace($AgentExe)) {
    $AgentExe = Join-Path $scriptDir 'homeproxy-agent.exe'
}
if ([string]::IsNullOrWhiteSpace($DataDir) -and $env:LOCALAPPDATA) {
    $DataDir = Join-Path $env:LOCALAPPDATA 'HomeProxy'
}

if (!(Test-Path -LiteralPath $AgentExe -PathType Leaf)) {
    throw "Missing homeproxy-agent.exe at $AgentExe"
}
if ([string]::IsNullOrWhiteSpace($DataDir)) {
    throw 'LocalAppData directory is unavailable; specify -DataDir explicitly.'
}

$resolvedExe = (Resolve-Path -LiteralPath $AgentExe).Path
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
$resolvedData = (Resolve-Path -LiteralPath $DataDir).Path
$binPath = "`"$resolvedExe`" service --tun --data `"$resolvedData`""

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$userSid = $identity.User.Value

if ($PSCmdlet.ShouldProcess($ServiceName, 'Register early-boot HomeProxy Agent Windows service')) {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne 'Stopped') {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
        }
        & sc.exe config $ServiceName binPath= $binPath start= auto depend= Nsi/Tcpip DisplayName= 'HomeProxy Agent' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc.exe config failed ($LASTEXITCODE)" }
    } else {
        New-Service -Name $ServiceName -BinaryPathName $binPath -DisplayName 'HomeProxy Agent' -Description 'HomeProxy early-boot VPN and proxy service' -StartupType Automatic -DependsOn @('Nsi', 'Tcpip') | Out-Null
    }
    & sc.exe failure $ServiceName reset= 86400 actions= restart/3000/restart/5000/restart/10000 | Out-Null
    $sddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;RPWPCCLCRCWPRC;;;$userSid)(A;;CCLCSWLOCRRC;;;IU)"
    & sc.exe sdset $ServiceName $sddl | Out-Null
}
