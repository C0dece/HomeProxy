param(
    [string]$Go = 'go.exe',
    [string]$WindowsDirectory = 'dist/windows',
    [switch]$Installer,
    [ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [string]$WindowsUpdateEndpoint,
    [string]$WindowsUpdatePublicKey,
    [string]$ReleasePublicKey,
    [switch]$ServerOnly
)

$ErrorActionPreference = 'Stop'
function Invoke-BuildStep([scriptblock]$Step) {
    & $Step
    if ($LASTEXITCODE -ne 0) { throw "Build step exited with code $LASTEXITCODE" }
}

$oldEndpoint = $env:HOMEPROXY_WINDOWS_UPDATE_ENDPOINT
$oldKey = $env:HOMEPROXY_WINDOWS_UPDATE_KEY
$oldReleaseKey = $env:HOMEPROXY_RELEASE_PUBLIC_KEY
$oldTauri = $env:TAURI_CONFIG
$oldReleaseVersion = $env:HOMEPROXY_RELEASE_VERSION
$updatePublicKey = $null
$releasePublicKeyValue = $null
if ($WindowsUpdateEndpoint -or $ReleasePublicKey) {
    if (!$WindowsUpdateEndpoint -or !$ReleasePublicKey) {
        throw 'Portable Windows updates require both WindowsUpdateEndpoint and ReleasePublicKey.'
    }
    $releaseUri = [uri]$WindowsUpdateEndpoint.Replace('{channel}', 'stable')
    if (!$releaseUri.IsAbsoluteUri -or $releaseUri.Scheme -ne 'https' -or $releaseUri.UserInfo) {
        throw 'Use an HTTPS Windows release endpoint.'
    }
    $releasePublicKeyValue = (Get-Content -LiteralPath $ReleasePublicKey -Raw).Trim()
}
if ($WindowsUpdatePublicKey) {
    if (!$Installer -or !$WindowsUpdateEndpoint -or !$env:TAURI_SIGNING_PRIVATE_KEY) {
        throw 'Signed NSIS updates require Installer, WindowsUpdateEndpoint, WindowsUpdatePublicKey and TAURI_SIGNING_PRIVATE_KEY.'
    }
    $updatePublicKey = (Get-Content -LiteralPath $WindowsUpdatePublicKey -Raw).Trim()
}
Push-Location (Join-Path $PSScriptRoot '..')
try {
    if (!$Version -and (Test-Path -LiteralPath 'VERSION')) {
        $Version = (Get-Content -LiteralPath 'VERSION' -Raw).Trim()
        if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Invalid version in VERSION file: $Version" }
    }
    $env:HOMEPROXY_WINDOWS_UPDATE_ENDPOINT = $WindowsUpdateEndpoint
    $env:HOMEPROXY_WINDOWS_UPDATE_KEY = $updatePublicKey
    $env:HOMEPROXY_RELEASE_PUBLIC_KEY = $releasePublicKeyValue
    if ($Version) {
        $env:TAURI_CONFIG = @{ version = $Version } | ConvertTo-Json -Compress
        $env:HOMEPROXY_RELEASE_VERSION = $Version
    }
    if ($Go -eq 'go.exe' -and (Test-Path -LiteralPath '.tools/go/bin/go.exe')) {
        $Go = (Resolve-Path -LiteralPath '.tools/go/bin/go.exe').Path
    }
    Invoke-BuildStep { npm.cmd ci --no-audit --no-fund }
    Invoke-BuildStep { npm.cmd run build }
    $adminAssets = (Resolve-Path -LiteralPath 'dist/admin').Path
    $embedRoot = Join-Path $PWD 'apps/server/admin-panel'
    $replace = @{}
    foreach ($asset in Get-ChildItem -LiteralPath $adminAssets -File -Recurse) {
        $relative = [IO.Path]::GetRelativePath($adminAssets, $asset.FullName)
        $replace[(Join-Path $embedRoot $relative)] = $asset.FullName
    }
    $overlay = Join-Path ([IO.Path]::GetTempPath()) ("homeproxy-admin-" + [guid]::NewGuid() + ".json")
    $serverArgs = @('build', '-mod=readonly', '-trimpath', '-tags=admin_bundle', "-overlay=$overlay", '-o', 'dist/homeproxy-server.exe')
    if ($Version) { $serverArgs += "-ldflags=-X main.releaseVersion=$Version" }
    try {
        @{ Replace = $replace } | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $overlay -Encoding utf8NoBOM
        Invoke-BuildStep { & $Go @serverArgs ./apps/server }
    } finally {
        Remove-Item -LiteralPath $overlay -ErrorAction SilentlyContinue
    }
    Invoke-BuildStep { & $Go build -mod=readonly -trimpath -o dist/homeproxy-verify-release.exe ./updater/server }
    New-Item -ItemType Directory -Path $WindowsDirectory -Force | Out-Null
    $core = (Resolve-Path '.tools/sing-box-1.14.11-windows-amd64').Path
    if ($ServerOnly) {
        Copy-Item -LiteralPath 'dist/homeproxy-server.exe','dist/homeproxy-verify-release.exe' -Destination $WindowsDirectory -Force
        Copy-Item -LiteralPath (Join-Path $core 'sing-box.exe') -Destination $WindowsDirectory -Force
        Copy-Item -LiteralPath (Join-Path $core 'LICENSE') -Destination (Join-Path $WindowsDirectory 'sing-box-license.txt') -Force
        return
    }
    Invoke-BuildStep { cargo build --release --locked -p homeproxy-agent -p homeproxy-desktop }
    Copy-Item -LiteralPath 'target/release/homeproxy-agent.exe','target/release/homeproxy-desktop.exe','dist/homeproxy-server.exe','dist/homeproxy-verify-release.exe' -Destination $WindowsDirectory -Force
    Copy-Item -LiteralPath (Join-Path $core 'sing-box.exe') -Destination $WindowsDirectory -Force
    Copy-Item -LiteralPath (Join-Path $core 'LICENSE') -Destination (Join-Path $WindowsDirectory 'sing-box-license.txt') -Force

    $portableDir = 'dist/portable/homeproxy'
    foreach ($legacyPortable in @('dist/portable/server', 'dist/portable/agent', $portableDir)) {
        if (Test-Path -LiteralPath $legacyPortable) {
            Remove-Item -LiteralPath $legacyPortable -Recurse -Force
        }
    }
    New-Item -ItemType Directory -Path $portableDir -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $WindowsDirectory 'homeproxy-desktop.exe'),`
        (Join-Path $WindowsDirectory 'homeproxy-agent.exe'),`
        'dist/homeproxy-server.exe',`
        'dist/homeproxy-verify-release.exe',`
        (Join-Path $core 'sing-box.exe'),`
        'scripts/Update-ServerFromGitHub.ps1' -Destination $portableDir -Force
    Copy-Item -LiteralPath (Join-Path $core 'LICENSE') -Destination (Join-Path $portableDir 'sing-box-license.txt') -Force
    Copy-Item -LiteralPath 'docs/server.example.json' -Destination (Join-Path $portableDir 'server.example.json') -Force
    if ($ReleasePublicKey) {
        Copy-Item -LiteralPath $ReleasePublicKey -Destination (Join-Path $portableDir 'release-public.pem') -Force
    }

    if ($Installer) {
        $tauri = (Resolve-Path -LiteralPath 'node_modules/.bin/tauri.cmd').Path
        $binaries = 'apps/client/src-tauri/binaries'
        New-Item -ItemType Directory -Path $binaries -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $WindowsDirectory 'homeproxy-agent.exe') -Destination (Join-Path $binaries 'homeproxy-agent-x86_64-pc-windows-msvc.exe') -Force
        Copy-Item -LiteralPath 'dist/homeproxy-server.exe' -Destination (Join-Path $binaries 'homeproxy-server-x86_64-pc-windows-msvc.exe') -Force
        Copy-Item -LiteralPath 'dist/homeproxy-verify-release.exe' -Destination (Join-Path $binaries 'homeproxy-verify-release-x86_64-pc-windows-msvc.exe') -Force
        Copy-Item -LiteralPath (Join-Path $core 'sing-box.exe') -Destination (Join-Path $binaries 'sing-box-x86_64-pc-windows-msvc.exe') -Force
        Copy-Item -LiteralPath (Join-Path $core 'LICENSE') -Destination (Join-Path $binaries 'sing-box-license.txt') -Force
        $bundleArgs = @('bundle', '--config', 'src-tauri/tauri.bundle.conf.json', '--bundles', 'nsis', '--ci')
        if ($updatePublicKey -or $Version) {
            $release = (New-Item -ItemType Directory -Force .homeproxy/windows).FullName
            $bundleConfig = Join-Path $release 'updater-bundle.json'
            $config = @{}
            if ($Version) { $config.version = $Version }
            if ($updatePublicKey) {
                $config.bundle = @{ createUpdaterArtifacts = $true }
                $config.plugins = @{ updater = @{ pubkey = $updatePublicKey } }
            }
            $config | ConvertTo-Json -Depth 5 -Compress | Set-Content -LiteralPath $bundleConfig -Encoding utf8NoBOM
            $bundleArgs += @('--config', $bundleConfig)
        }
        if (!$updatePublicKey) { $bundleArgs += '--no-sign' }
        Push-Location 'apps/client'
        try { Invoke-BuildStep { & $tauri @bundleArgs } }
        finally { Pop-Location }
        $appVersion = if ($Version) { $Version } else {
            (Get-Content -LiteralPath 'apps/client/src-tauri/tauri.conf.json' -Raw | ConvertFrom-Json).version
        }
        $setup = Get-ChildItem -LiteralPath 'target/release/bundle/nsis' -Filter ('*_{0}_x64-setup.exe' -f $appVersion) | Select-Object -First 1
        if (!$setup) { throw 'Tauri did not produce an NSIS installer' }
        Copy-Item -LiteralPath $setup.FullName -Destination $WindowsDirectory -Force
        if ($updatePublicKey) {
            Copy-Item -LiteralPath "$($setup.FullName).sig" -Destination $WindowsDirectory -Force
        }
    }
} finally {
    Pop-Location
    $env:HOMEPROXY_WINDOWS_UPDATE_ENDPOINT = $oldEndpoint
    $env:HOMEPROXY_WINDOWS_UPDATE_KEY = $oldKey
    $env:HOMEPROXY_RELEASE_PUBLIC_KEY = $oldReleaseKey
    $env:TAURI_CONFIG = $oldTauri
    $env:HOMEPROXY_RELEASE_VERSION = $oldReleaseVersion
}
