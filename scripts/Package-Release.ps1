param(
    [ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [Parameter(Mandatory)][ValidatePattern('^[\w.-]+/[\w.-]+$')][string]$Repository,
    [string[]]$Components = @('all'),
    [ValidatePattern('^$|^\d+\.\d+\.\d+$')][string]$WindowsVersion,
    [ValidatePattern('^$|^\d+\.\d+\.\d+$')][string]$ServerVersion,
    [ValidatePattern('^$|^\d+\.\d+\.\d+$')][string]$AndroidVersion,
    [ValidatePattern('^$|^\d+\.\d+\.\d+$')][string]$BrowserVersion,
    [string]$WindowsPayload,
    [string]$AndroidPayload,
    [string]$BaseManifest,
    [string]$BaseWindowsStable,
    [string]$BaseBrowserUpdateXml,
    [string]$VerifyReleaseExe,
    [Parameter(Mandatory)][string]$ReleasePrivateKey,
    [Parameter(Mandatory)][string]$ReleasePublicKey,
    [Parameter(Mandatory)][string]$BrowserPrivateKey,
    [string]$Aapt,
    [string]$OpenSsl = 'openssl.exe',
    [string]$OutputDirectory = 'dist/publish'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$allComponents = @('windows', 'server', 'android', 'browser')
$selected = @($Components | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
if ($selected.Count -eq 0 -or ($selected -contains 'all')) {
    $selected = $allComponents
}
foreach ($c in $selected) {
    if ($c -notin $allComponents) { throw "Unknown component '$c'. Allowed: all, windows, server, android, browser." }
}

$versionFile = Join-Path $PSScriptRoot '..\VERSION'
if (!$Version) {
    if (!(Test-Path -LiteralPath $versionFile)) { throw 'Supply -Version or create a VERSION file in the repository root.' }
    $Version = (Get-Content -LiteralPath $versionFile -Raw).Trim()
    if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Invalid version in VERSION file: $Version" }
}
$winVer = if ($WindowsVersion) { $WindowsVersion } else { $Version }
$srvVer = if ($ServerVersion) { $ServerVersion } else { $Version }
$andVer = if ($AndroidVersion) { $AndroidVersion } else { $Version }
$brwVer = if ($BrowserVersion) { $BrowserVersion } else { $Version }

if (Test-Path -LiteralPath $OutputDirectory) { throw 'Use a new output directory.' }
$out = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$assets = "https://github.com/$Repository/releases/download/v$Version"

$includeWindows = $selected -contains 'windows'
$includeServer = $selected -contains 'server'
$includeAndroid = $selected -contains 'android'
$includeBrowser = $selected -contains 'browser'

$windows = if (($includeWindows -or $includeServer) -and $WindowsPayload) { (Resolve-Path -LiteralPath $WindowsPayload).Path } else { $null }
if (($includeWindows -or $includeServer) -and !$windows) { throw 'WindowsPayload is required when packaging windows or server components.' }
$android = if ($includeAndroid -and $AndroidPayload) { (Resolve-Path -LiteralPath $AndroidPayload).Path } else { $null }
if ($includeAndroid -and !$android) { throw 'AndroidPayload is required when packaging android component.' }
if ($includeAndroid -and !$Aapt) { throw 'Aapt is required when packaging android component.' }

$verifySource = if ($windows -and (Test-Path -LiteralPath (Join-Path $windows 'homeproxy-verify-release.exe'))) {
    Join-Path $windows 'homeproxy-verify-release.exe'
} elseif ($VerifyReleaseExe -and (Test-Path -LiteralPath $VerifyReleaseExe)) {
    (Resolve-Path -LiteralPath $VerifyReleaseExe).Path
} elseif (Test-Path -LiteralPath 'dist/homeproxy-verify-release.exe') {
    (Resolve-Path -LiteralPath 'dist/homeproxy-verify-release.exe').Path
} else {
    throw 'homeproxy-verify-release.exe not found. Supply -VerifyReleaseExe or build WindowsPayload.'
}
$verifyBin = Join-Path $out 'homeproxy-verify-release.exe'
Copy-Item -LiteralPath $verifySource -Destination $verifyBin
Copy-Item -LiteralPath $ReleasePublicKey -Destination (Join-Path $out 'release-public.pem')

$baseEntries = @()
if ($selected.Count -lt $allComponents.Count) {
    if (!$BaseManifest -or !(Test-Path -LiteralPath $BaseManifest)) {
        throw 'Partial release requires -BaseManifest to preserve unchanged component artifacts.'
    }
    $baseObj = Get-Content -LiteralPath $BaseManifest -Raw | ConvertFrom-Json
    $baseEntries = @($baseObj.artifacts)
}

function Copy-BaseEntries([string]$Component, [string]$Platform = '') {
    $matched = @($baseEntries | Where-Object { $_.component -eq $Component -and (!$Platform -or $_.platform -eq $Platform) })
    if ($matched.Count -eq 0) {
        throw "Base manifest does not contain entries for component '$Component' (platform '$Platform')."
    }
    $list = @()
    foreach ($item in $matched) {
        $copy = @{}
        foreach ($prop in $item.PSObject.Properties) { $copy[$prop.Name] = $prop.Value }
        $list += $copy
    }
    return $list
}

function New-ReleaseArtifact([string]$File, [string]$Component, [string]$Platform, [string]$Arch, [string]$ArtifactVersion) {
    $item = Get-Item -LiteralPath (Join-Path $out $File)
    return @{
        component = $Component; channel = 'stable'; version = $ArtifactVersion; platform = $Platform; arch = $Arch
        url = "$assets/$File"; size = $item.Length; sha256 = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        apiMin = 1; apiMax = 1; dbSchema = 5; notes = "HomeProxy $ArtifactVersion"
    }
}

$artifacts = @()
$builtFiles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

if ($includeWindows) {
    $installer = 'homeproxy-windows-x64-setup.exe'
    $original = Join-Path $windows "HomeProxy Agent_${winVer}_x64-setup.exe"
    if (Test-Path -LiteralPath $original) {
        Copy-Item -LiteralPath $original -Destination (Join-Path $out $installer)
        if (Test-Path -LiteralPath "$original.sig") {
            Copy-Item -LiteralPath "$original.sig" -Destination (Join-Path $out "$installer.sig")
            @{
                version = $winVer; apiMin = 1; apiMax = 1; notes = "HomeProxy $winVer"
                platforms = @{'windows-x86_64' = @{ url = "$assets/$installer"; signature = (Get-Content -LiteralPath "$original.sig" -Raw).Trim() }}
            } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out 'windows-stable.json') -Encoding utf8NoBOM
        }
    }

    $agentPortableZip = 'homeproxy-agent-windows-x64-portable.zip'
    $portableEntries = @(
        (Join-Path $windows 'homeproxy-desktop.exe'),
        (Join-Path $windows 'homeproxy-agent.exe'),
        (Join-Path $windows 'sing-box.exe'),
        (Join-Path $windows 'sing-box-license.txt')
    )
    foreach ($optionalName in @('homeproxy-server.exe', 'homeproxy-verify-release.exe')) {
        $candidate = Join-Path $windows $optionalName
        if (Test-Path -LiteralPath $candidate) { $portableEntries += $candidate }
    }
    foreach ($repoFile in @('scripts/Update-ServerFromGitHub.ps1', 'docs/server.example.json')) {
        if (Test-Path -LiteralPath $repoFile) { $portableEntries += $repoFile }
    }
    Compress-Archive -LiteralPath $portableEntries -DestinationPath (Join-Path $out $agentPortableZip)
    $artifacts += (New-ReleaseArtifact $agentPortableZip 'agent' 'windows' 'amd64' $winVer)
    [void]$builtFiles.Add($agentPortableZip)
} else {
    $artifacts += Copy-BaseEntries 'agent' 'windows'
    if ($BaseWindowsStable -and (Test-Path -LiteralPath $BaseWindowsStable)) {
        Copy-Item -LiteralPath $BaseWindowsStable -Destination (Join-Path $out 'windows-stable.json')
    }
}

if ($includeServer) {
    $serverExe = 'homeproxy-server-windows-amd64.exe'
    Copy-Item -LiteralPath (Join-Path $windows 'homeproxy-server.exe') -Destination (Join-Path $out $serverExe)
    $artifacts += (New-ReleaseArtifact $serverExe 'server' 'windows' 'amd64' $srvVer)
    [void]$builtFiles.Add($serverExe)

    $serverZip = Join-Path $out 'homeproxy-server-windows-amd64.zip'
    $serverFiles = @(
        (Join-Path $windows 'homeproxy-server.exe'),
        (Join-Path $windows 'sing-box.exe'),
        (Join-Path $windows 'sing-box-license.txt'),
        $verifyBin,
        (Join-Path $out 'release-public.pem'),
        'docs/server.example.json',
        'scripts/Update-ServerFromGitHub.ps1',
        'scripts/Install-ServerService.ps1'
    )
    if (Test-Path -LiteralPath (Join-Path $windows 'homeproxy-server-gui.exe')) {
        $serverFiles += (Join-Path $windows 'homeproxy-server-gui.exe')
    }
    if (Test-Path -LiteralPath (Join-Path $windows 'admin')) {
        $serverFiles += (Join-Path $windows 'admin')
    }
    Compress-Archive -LiteralPath $serverFiles -DestinationPath $serverZip
} else {
    $artifacts += Copy-BaseEntries 'server' 'windows'
}

if ($includeBrowser) {
    $oldVersion = $env:HOMEPROXY_RELEASE_VERSION
    $oldBrowserUrl = $env:HOMEPROXY_BROWSER_UPDATE_URL
    try {
        $env:HOMEPROXY_RELEASE_VERSION = $brwVer
        $env:HOMEPROXY_BROWSER_UPDATE_URL = $null
        npm.cmd run build:browser
    } finally {
        $env:HOMEPROXY_RELEASE_VERSION = $oldVersion
        $env:HOMEPROXY_BROWSER_UPDATE_URL = $oldBrowserUrl
    }
    $browserZip = Join-Path $out 'homeproxy-browser.zip'
    Compress-Archive -Path 'dist/browser/*' -DestinationPath $browserZip

    $crxTmp = Join-Path ([IO.Path]::GetTempPath()) ("hp-crx-" + [guid]::NewGuid())
    try {
        $crxSrc = Join-Path $crxTmp 'src'
        New-Item -ItemType Directory -Path $crxSrc -Force | Out-Null
        Copy-Item -Path 'dist/browser/*' -Destination $crxSrc -Recurse -Force
        $crxManifestPath = Join-Path $crxSrc 'manifest.json'
        $crxManifest = Get-Content -LiteralPath $crxManifestPath -Raw | ConvertFrom-Json
        $crxManifest | Add-Member -NotePropertyName update_url -NotePropertyValue "https://github.com/$Repository/releases/latest/download/browser-update.xml" -Force
        $crxManifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $crxManifestPath -Encoding utf8NoBOM
        $crxZip = Join-Path $crxTmp 'crx-src.zip'
        Compress-Archive -Path "$crxSrc/*" -DestinationPath $crxZip
        node scripts/pack-browser.mjs $crxZip $BrowserPrivateKey (Join-Path $out 'homeproxy-browser.crx') `
            (Join-Path $out 'browser-update.xml') $brwVer "$assets/homeproxy-browser.crx"
    } finally {
        Remove-Item -LiteralPath $crxTmp -Recurse -Force -ErrorAction SilentlyContinue
    }
    $artifacts += (New-ReleaseArtifact 'homeproxy-browser.zip' 'browser' 'chromium' 'any' $brwVer)
    [void]$builtFiles.Add('homeproxy-browser.zip')
    if (Test-Path -LiteralPath (Join-Path $out 'homeproxy-browser.crx')) {
        $artifacts += (New-ReleaseArtifact 'homeproxy-browser.crx' 'browser-crx' 'chromium' 'any' $brwVer)
        [void]$builtFiles.Add('homeproxy-browser.crx')
    }
} else {
    $artifacts += Copy-BaseEntries 'browser' 'chromium'
    $crxBase = @($baseEntries | Where-Object { $_.component -eq 'browser-crx' -and $_.platform -eq 'chromium' })
    if ($crxBase.Count -gt 0) {
        $artifacts += Copy-BaseEntries 'browser-crx' 'chromium'
    }
    if ($BaseBrowserUpdateXml -and (Test-Path -LiteralPath $BaseBrowserUpdateXml)) {
        Copy-Item -LiteralPath $BaseBrowserUpdateXml -Destination (Join-Path $out 'browser-update.xml')
    }
}

if ($includeAndroid) {
    foreach ($arch in @('aarch64', 'x86_64')) {
        $file = "homeproxy-android-$arch.apk"
        Copy-Item -LiteralPath (Join-Path $android $file) -Destination $out
        $metadata = & $Aapt dump badging (Join-Path $out $file) | Select-Object -First 1
        if ($metadata -notmatch "versionCode='([0-9]+)' versionName='([^']+)'" -or $Matches[2] -ne $andVer) {
            throw "Android APK version mismatch for $arch (expected $andVer, got '$($Matches[2])')."
        }
        $artifact = New-ReleaseArtifact $file 'agent' 'android' $arch $andVer
        $artifact.versionCode = [long]$Matches[1]
        $artifacts += $artifact
        [void]$builtFiles.Add($file)
    }
} else {
    $artifacts += Copy-BaseEntries 'agent' 'android'
}

$manifest = Join-Path $out 'release.json'
@{format=1; artifacts=$artifacts} | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $manifest -Encoding utf8NoBOM
$signature = Join-Path $out 'release.signature.bin'
try {
    & $OpenSsl pkeyutl -sign -rawin -inkey $ReleasePrivateKey -in $manifest -out $signature
    [Convert]::ToBase64String([IO.File]::ReadAllBytes($signature)) | Set-Content -LiteralPath (Join-Path $out 'release.sig') -Encoding Ascii
    foreach ($entry in $artifacts) {
        $file = (Split-Path $entry.url -Leaf)
        if (!$builtFiles.Contains($file)) { continue }
        $verified = Join-Path $out ".$file.verified"
        & $verifyBin -manifest $manifest -signature (Join-Path $out 'release.sig') `
            -public-key $ReleasePublicKey -package (Join-Path $out $file) -out $verified `
            -component $entry.component -platform $entry.platform -arch $entry.arch -current 0.0.0
        Remove-Item -LiteralPath $verified
    }
} finally { Remove-Item -LiteralPath $signature -ErrorAction SilentlyContinue }
