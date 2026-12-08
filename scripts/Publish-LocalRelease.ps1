param(
    [ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [ValidatePattern('^[\w.-]+/[\w.-]+$')][string]$Repository = 'C0dece/HomeProxy',
    [string[]]$Components = @('all'),
    [string]$KeysDir = 'keys',
    [string]$Sdk = $env:ANDROID_HOME,
    [string]$Ndk = $env:NDK_HOME,
    [switch]$Draft,
    [switch]$SkipUpload
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$project = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

Push-Location $project
$prevAndroidPwd = [Environment]::GetEnvironmentVariable('HOMEPROXY_ANDROID_KEY_PASSWORD', 'Process')
try {
    $allComponents = @('windows', 'server', 'android', 'browser')
    $selected = @($Components | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
    if ($selected.Count -eq 0 -or ($selected -contains 'all')) {
        $selected = $allComponents
    }
    foreach ($c in $selected) {
        if ($c -notin $allComponents) { throw "Unknown component '$c'. Allowed: all, windows, server, android, browser." }
    }
    $includeWindows = $selected -contains 'windows'
    $includeServer = $selected -contains 'server'
    $includeAndroid = $selected -contains 'android'
    $isPartial = $selected.Count -lt $allComponents.Count

    $versionsMap = @{}
    $versionsJsonPath = Join-Path $project 'VERSIONS.json'
    if (Test-Path -LiteralPath $versionsJsonPath -PathType Leaf) {
        $parsedVersions = Get-Content -LiteralPath $versionsJsonPath -Raw | ConvertFrom-Json
        foreach ($prop in $parsedVersions.PSObject.Properties) {
            if ($prop.Value -notmatch '^\d+\.\d+\.\d+$') {
                throw "Invalid version for '$($prop.Name)' in VERSIONS.json: $($prop.Value)"
            }
            $versionsMap[$prop.Name] = [string]$prop.Value
        }
    }

    if (!$Version) {
        $versionFile = Join-Path $project 'VERSION'
        if (!(Test-Path -LiteralPath $versionFile -PathType Leaf)) {
            throw 'Supply -Version or create VERSION file in the repository root.'
        }
        $Version = (Get-Content -LiteralPath $versionFile -Raw).Trim()
        if ($Version -notmatch '^\d+\.\d+\.\d+$') {
            throw "Invalid version in VERSION file: $Version"
        }
    }

    function Resolve-ComponentVersion([string]$Name) {
        if ($versionsMap.ContainsKey($Name)) { return $versionsMap[$Name] }
        return $Version
    }
    $winVer = Resolve-ComponentVersion 'windows'
    $srvVer = Resolve-ComponentVersion 'server'
    $andVer = Resolve-ComponentVersion 'android'
    $brwVer = Resolve-ComponentVersion 'browser'

    $keysRoot = if ([IO.Path]::IsPathRooted($KeysDir)) { $KeysDir } else { Join-Path $project $KeysDir }
    $relPriv = Join-Path $keysRoot 'release-private.pem'
    $relPub = Join-Path $keysRoot 'release-public.pem'
    $browserPriv = Join-Path $keysRoot 'browser-private.pem'
    $androidStore = Join-Path $keysRoot 'android.p12'
    $androidPwdFile = Join-Path $keysRoot 'android-password.txt'

    $missing = @()
    $requiredKeys = @($relPriv, $relPub, $browserPriv)
    if ($includeAndroid) { $requiredKeys += $androidStore }
    foreach ($file in $requiredKeys) {
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) { $missing += $file }
    }
    $androidPassword = $env:HOMEPROXY_ANDROID_KEY_PASSWORD
    if ($includeAndroid) {
        if ([string]::IsNullOrWhiteSpace($androidPassword) -and (Test-Path -LiteralPath $androidPwdFile -PathType Leaf)) {
            $androidPassword = (Get-Content -LiteralPath $androidPwdFile -Raw).Trim()
        }
        if ([string]::IsNullOrWhiteSpace($androidPassword)) {
            $missing += "$androidPwdFile (or env HOMEPROXY_ANDROID_KEY_PASSWORD)"
        }
    }
    if ($missing.Count -gt 0) {
        throw ("Missing signing keys in '$keysRoot':`n - " + ($missing -join "`n - "))
    }

    $aapt = $null
    if ($includeAndroid) {
        if (!$Sdk -and (Test-Path -LiteralPath 'D:\Dev\SDKs\Android')) { $Sdk = 'D:\Dev\SDKs\Android' }
        if (!$Ndk) { $Ndk = Join-Path $project '.tools/android/android-ndk-r30' }
        $aapt = Get-ChildItem (Join-Path $Sdk 'build-tools') -Filter aapt2.exe -File -Recurse -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
        if (!$aapt) { throw "Could not find aapt2.exe under '$Sdk\build-tools'." }
    }

    $ssl = 'C:\Program Files\Git\usr\bin\openssl.exe'
    if (!(Test-Path -LiteralPath $ssl -PathType Leaf)) {
        $ssl = (Get-Command openssl.exe -ErrorAction Stop).Source
    }

    $latestTag = $null
    if (!$SkipUpload -or $isPartial) {
        $latestTag = gh release list --repo $Repository --limit 1 --exclude-drafts --exclude-pre-releases --json tagName --jq '.[0].tagName'
        if (!$SkipUpload -and $latestTag -and [version]$Version -le [version]$latestTag.TrimStart('v')) {
            throw "Release version $Version must be greater than latest published $latestTag."
        }
    }

    $stageRoot = Join-Path $project "dist/local-release-$Version"
    if (Test-Path -LiteralPath $stageRoot) {
        Remove-Item -LiteralPath $stageRoot -Recurse -Force
    }
    $winDir = Join-Path $stageRoot 'windows'
    $androidDir = Join-Path $stageRoot 'android'
    $baseDir = Join-Path $stageRoot 'base'
    $publishDir = Join-Path $stageRoot 'publish'

    $baseManifest = $null
    $baseWindowsStable = $null
    $baseBrowserUpdateXml = $null
    if ($isPartial) {
        if (!$latestTag) { throw "Cannot build partial release without an existing published GitHub release." }
        New-Item -ItemType Directory -Path $baseDir -Force | Out-Null
        Write-Host "[0/4] Fetching signed base manifest from $latestTag..."
        gh release download $latestTag --repo $Repository -p 'release.json' -p 'release.sig' -D $baseDir
        $baseManifest = Join-Path $baseDir 'release.json'
        $baseSig = Join-Path $baseDir 'release.sig'
        $baseSigBin = Join-Path $baseDir 'release.sig.bin'
        [IO.File]::WriteAllBytes($baseSigBin, [Convert]::FromBase64String((Get-Content -LiteralPath $baseSig -Raw).Trim()))
        & $ssl pkeyutl -verify -pubin -inkey $relPub -rawin -in $baseManifest -sigfile $baseSigBin | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Base manifest signature verification failed for $latestTag." }
        if (!$includeWindows) {
            try {
                gh release download $latestTag --repo $Repository -p 'windows-stable.json' -D $baseDir 2>$null
                if (Test-Path -LiteralPath (Join-Path $baseDir 'windows-stable.json')) {
                    $baseWindowsStable = Join-Path $baseDir 'windows-stable.json'
                }
            } catch {}
        }
        if ($selected -notcontains 'browser') {
            try {
                gh release download $latestTag --repo $Repository -p 'browser-update.xml' -D $baseDir 2>$null
                if (Test-Path -LiteralPath (Join-Path $baseDir 'browser-update.xml')) {
                    $baseBrowserUpdateXml = Join-Path $baseDir 'browser-update.xml'
                }
            } catch {}
        }
    }

    $feed = "https://github.com/$Repository/releases/latest/download"
    if ($includeAndroid) { $env:HOMEPROXY_ANDROID_KEY_PASSWORD = $androidPassword.Trim() }

    $verifyExe = $null
    if ($includeWindows) {
        Write-Host "[1/4] Building signed portable Windows artifacts ($winVer)..."
        & (Join-Path $PSScriptRoot 'Build.ps1') -Version $winVer -WindowsDirectory $winDir `
            -WindowsUpdateEndpoint $feed -ReleasePublicKey $relPub
        if ($includeServer -and $srvVer -ne $winVer) {
            Write-Host "[1b/4] Rebuilding server binary with server version ($srvVer)..."
            & (Join-Path $PSScriptRoot 'Build.ps1') -ServerOnly -Version $srvVer -WindowsDirectory $winDir
        }
        Copy-Item dist/homeproxy-server.exe, dist/homeproxy-verify-release.exe -Destination $winDir -Force
        Copy-Item dist/admin -Destination $winDir -Recurse -Force
    } elseif ($includeServer) {
        Write-Host "[1/4] Building server artifacts ($srvVer)..."
        & (Join-Path $PSScriptRoot 'Build.ps1') -ServerOnly -Version $srvVer -WindowsDirectory $winDir
        Copy-Item dist/admin -Destination $winDir -Recurse -Force
    } else {
        $goBin = if (Test-Path -LiteralPath '.tools/go/bin/go.exe') { (Resolve-Path '.tools/go/bin/go.exe').Path } else { 'go.exe' }
        & $goBin build -mod=readonly -trimpath -o dist/homeproxy-verify-release.exe ./updater/server
        $verifyExe = 'dist/homeproxy-verify-release.exe'
    }

    if ($includeAndroid) {
        foreach ($arch in @('aarch64', 'x86_64')) {
            Write-Host "[2/4] Building signed Android APK ($arch, v$andVer)..."
            & (Join-Path $PSScriptRoot 'Build-Android.ps1') -Target $arch -Sdk $Sdk -Ndk $Ndk -Version $andVer `
                -SigningKeystore $androidStore -OutputDirectory $androidDir -ReleasePublicKey $relPub `
                -UpdateManifest "$feed/release.json" -UpdateSignature "$feed/release.sig"
        }
    }

    Write-Host "[3/4] Packaging signed release bundle (components: $($selected -join ', '))..."
    $pkgArgs = @{
        Version = $Version
        Repository = $Repository
        Components = $selected
        WindowsVersion = $winVer
        ServerVersion = $srvVer
        AndroidVersion = $andVer
        BrowserVersion = $brwVer
        ReleasePrivateKey = $relPriv
        ReleasePublicKey = $relPub
        BrowserPrivateKey = $browserPriv
        OpenSsl = $ssl
        OutputDirectory = $publishDir
    }
    if ($includeWindows -or $includeServer) { $pkgArgs.WindowsPayload = $winDir }
    if ($verifyExe) { $pkgArgs.VerifyReleaseExe = $verifyExe }
    if ($includeAndroid) {
        $pkgArgs.AndroidPayload = $androidDir
        $pkgArgs.Aapt = $aapt
    }
    if ($baseManifest) { $pkgArgs.BaseManifest = $baseManifest }
    if ($baseWindowsStable) { $pkgArgs.BaseWindowsStable = $baseWindowsStable }
    if ($baseBrowserUpdateXml) { $pkgArgs.BaseBrowserUpdateXml = $baseBrowserUpdateXml }
    & (Join-Path $PSScriptRoot 'Package-Release.ps1') @pkgArgs

    if ($SkipUpload) {
        Write-Host "Release bundle ready (upload skipped): $publishDir"
        return
    }

    Write-Host "[4/4] Uploading release v$Version to GitHub..."
    $tag = "v$Version"
    $headSha = (git rev-parse HEAD).Trim()
    $files = @(Get-ChildItem -LiteralPath $publishDir -File | ForEach-Object FullName)
    gh release create $tag @files --repo $Repository --draft --target $headSha --title "HomeProxy $Version" --generate-notes
    if (!$Draft) {
        gh release edit $tag --repo $Repository --draft=false --latest
    }
    Write-Host "Published release $tag from local build."
} finally {
    [Environment]::SetEnvironmentVariable('HOMEPROXY_ANDROID_KEY_PASSWORD', $prevAndroidPwd, 'Process')
    Pop-Location
}
