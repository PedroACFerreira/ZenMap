# ZenMap (zmap) Windows PowerShell installer (x86_64 & ARM64, including 32-bit WOW64 PowerShell)
param(
    [switch]$NoWireAgents = $false,
    [switch]$NoShims = $false,
    [switch]$NoAutoUpdate = $false,
    [switch]$Uninstall = $false,
    [string]$Telemetry = "",
    [string]$InstallDir = "$env:USERPROFILE\.local\bin",
    [string]$Version = "latest"
)
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$DestExe = Join-Path $InstallDir "zmap.exe"
if ($Uninstall) {
    if (Test-Path $DestExe) {
        $env:ZMAP_INSTALL_DIR = $InstallDir
        try { & $DestExe --unwire-agents | Out-Null } catch {}
        Remove-Item -Force -ErrorAction SilentlyContinue $DestExe
    }
    Get-ChildItem -Path $InstallDir -Filter "zmap.exe.old*" -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -Force -ErrorAction SilentlyContinue $_.FullName
    }
    $CfgFile = if ($env:ZMAP_CONFIG_DIR) { Join-Path $env:ZMAP_CONFIG_DIR "autoupdate" } else { Join-Path $env:APPDATA "zmap\autoupdate" }
    Remove-Item -Force -ErrorAction SilentlyContinue $CfgFile
    Write-Host "Uninstalled zmap.exe from $InstallDir"
    exit 0
}

$RepoSlug = if ($env:ZMAP_GITHUB_REPO) { $env:ZMAP_GITHUB_REPO } else { "PedroACFerreira/ZenMap" }
$IsArm64 = ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") -or ($env:PROCESSOR_ARCHITEW6432 -eq "ARM64")
$Arch = if ($IsArm64) { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
$Archive = "zmap-$Arch.zip"
$BaseUrl = if ($Version -eq "latest") {
    "https://github.com/$RepoSlug/releases/latest/download"
} else {
    "https://github.com/$RepoSlug/releases/download/$Version"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$StageDir = Join-Path $env:LOCALAPPDATA ("zmap-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

try {
    $LocalExe = if ($PSScriptRoot) { Join-Path $PSScriptRoot "zmap.exe" } else { "" }
    if ($LocalExe -and (Test-Path $LocalExe) -and $Version -eq "latest" -and -not $env:ZMAP_FORCE_DOWNLOAD) {
        $SourceExe = $LocalExe
    } else {
        $ZipPath = Join-Path $StageDir $Archive
        $SumsPath = Join-Path $StageDir "SHA256SUMS"
        Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Archive" -OutFile $ZipPath
        Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsPath

        $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match "\s\*?$([regex]::Escape($Archive))$" } | Select-Object -First 1
        if (-not $ExpectedLine) {
            throw "Checksum entry for $Archive missing from SHA256SUMS"
        }
        $ExpectedHash = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
        $ActualHash = (Get-FileHash -Algorithm SHA256 $ZipPath).Hash.ToLowerInvariant()
        if ($ExpectedHash -ne $ActualHash) {
            throw "SHA-256 mismatch for $Archive"
        }

        Expand-Archive -Path $ZipPath -DestinationPath $StageDir -Force
        $RootExe = Join-Path $StageDir "zmap.exe"
        if (Test-Path $RootExe) {
            $SourceExe = $RootExe
        } else {
            $Found = Get-ChildItem -Path $StageDir -Recurse -Filter "zmap.exe" | Select-Object -First 1
            if (-not $Found) { throw "Archive $Archive did not contain zmap.exe" }
            $SourceExe = $Found.FullName
        }
    }

    Get-ChildItem -Path $InstallDir -Filter "zmap.exe.old*" -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -Force -ErrorAction SilentlyContinue $_.FullName
    }
    if (Test-Path $DestExe) {
        try {
            Copy-Item -Path $SourceExe -Destination $DestExe -Force
        } catch {
            $OldExe = Join-Path $InstallDir ("zmap.exe.old." + $PID + "." + [guid]::NewGuid().ToString("N").Substring(0, 8))
            Move-Item -Path $DestExe -Destination $OldExe -Force
            try {
                Copy-Item -Path $SourceExe -Destination $DestExe -Force
            } catch {
                Move-Item -Path $OldExe -Destination $DestExe -Force -ErrorAction SilentlyContinue
                throw
            }
        }
    } else {
        Copy-Item -Path $SourceExe -Destination $DestExe -Force
    }

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $Parts = if ($UserPath) { $UserPath -split ";" | Where-Object { $_ -ne "" } } else { @() }
    if (-not ($Parts | Where-Object { $_.TrimEnd("\") -ieq $InstallDir.TrimEnd("\") })) {
        $NewUserPath = (@($InstallDir) + $Parts) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        $env:Path = "$InstallDir;$env:Path"
        Write-Host "Added $InstallDir to your User PATH"
    }

    Write-Host "Installed zmap.exe to $DestExe"
    $AutoMode = if ($NoAutoUpdate) { "off" } else { "on" }
    try { & $DestExe --auto-update $AutoMode | Out-Null } catch {}
    if ($Telemetry) {
        try { & $DestExe --telemetry $Telemetry | Out-Null } catch {}
    }
    $env:ZMAP_INSTALL_DIR = $InstallDir
    if (-not $NoWireAgents -and -not $NoShims) {
        & $DestExe --audit-agents --fix --shims
    } elseif (-not $NoWireAgents) {
        & $DestExe --audit-agents --fix
    } elseif (-not $NoShims) {
        & $DestExe --audit-agents --shims
    }
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $StageDir
}
