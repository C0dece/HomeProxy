param([string]$Destination = (Join-Path $PSScriptRoot '../.tools'))

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'The pinned tools are for Windows x64.' }
$Destination = [IO.Path]::GetFullPath($Destination)
New-Item -ItemType Directory -Path $Destination -Force | Out-Null
$downloads = @(
    @{
        File = 'go1.27.5.windows-amd64.zip'
        Url = 'https://go.dev/dl/go1.27.5.windows-amd64.zip'
        Sha256 = 'd32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847'
        Bin = 'go/bin/go.exe'
    },
    @{
        File = 'sing-box-1.14.11-windows-amd64.zip'
        Url = 'https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-windows-amd64.zip'
        Sha256 = '8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405'
        Bin = 'sing-box-1.14.11-windows-amd64/sing-box.exe'
    }
)
foreach ($download in $downloads) {
    $archive = Join-Path $Destination $download.File
    if (!(Test-Path -LiteralPath $archive)) {
        $temporary = "$archive.partial"
        Invoke-WebRequest -UseBasicParsing $download.Url -OutFile $temporary
        if ((Get-FileHash -LiteralPath $temporary).Hash -ne $download.Sha256) { throw "Checksum mismatch for $($download.File)" }
        Move-Item -LiteralPath $temporary -Destination $archive -Force
    }
    if ((Get-FileHash -LiteralPath $archive).Hash -ne $download.Sha256) { throw "Checksum mismatch for $($download.File)" }
    $binary = Join-Path $Destination $download.Bin
    if (!(Test-Path -LiteralPath $binary)) { Expand-Archive -LiteralPath $archive -DestinationPath $Destination -Force }
    Get-Item -LiteralPath $binary | Select-Object -ExpandProperty FullName
}
