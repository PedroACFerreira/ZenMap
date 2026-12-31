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
$ProgressPreference = "SilentlyContinue"
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

function Set-UserPathEntry {
    param(
        [string]$TargetDir,
        [switch]$Remove
    )
    $NormTarget = $TargetDir.TrimEnd("\")
    $RegKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
    if (-not $RegKey) { return }
    try {
        $HasPath = $RegKey.GetValueNames() -contains "Path"
        $RawPath = if ($HasPath) {
            [string]$RegKey.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        } else {
            ""
        }
        $Kind = if ($HasPath) {
            $RegKey.GetValueKind("Path")
        } else {
            [Microsoft.Win32.RegistryValueKind]::ExpandString
        }
        $Parts = if ($RawPath) { $RawPath -split ";" | Where-Object { $_ -ne "" } } else { @() }
        $ExpandNorm = {
            param([string]$Entry)
            [Environment]::ExpandEnvironmentVariables($Entry).TrimEnd("\")
        }
        if ($Remove) {
            $Filtered = @($Parts | Where-Object { (& $ExpandNorm $_) -ine $NormTarget })
            if ($Filtered.Count -ne $Parts.Count) {
                $NewRaw = $Filtered -join ";"
                if ($NewRaw.Contains("%")) { $Kind = [Microsoft.Win32.RegistryValueKind]::ExpandString }
                $RegKey.SetValue("Path", $NewRaw, $Kind)
                $SessionParts = @($env:Path -split ";" | Where-Object { $_ -ne "" -and $_.TrimEnd("\") -ine $NormTarget })
                $env:Path = $SessionParts -join ";"
            }
        } else {
            $AlreadyPresent = $Parts | Where-Object { (& $ExpandNorm $_) -ieq $NormTarget }
            if (-not $AlreadyPresent) {
                $NewRaw = (@($TargetDir) + $Parts) -join ";"
                if ($NewRaw.Contains("%")) { $Kind = [Microsoft.Win32.RegistryValueKind]::ExpandString }
                $RegKey.SetValue("Path", $NewRaw, $Kind)
                $env:Path = "$TargetDir;$env:Path"
                Write-Host "Added $TargetDir to your User PATH"
            }
        }
    } finally {
        $RegKey.Close()
    }
}

function Test-IsZmapBinary {
    param([string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath)) { return $false }
    try {
        $Item = Get-Item -LiteralPath $FilePath -Force
        if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $true }
        if ($Item.Length -gt 16MB -or $Item.Length -lt 16) { return $false }
        $Bytes = [IO.File]::ReadAllBytes($FilePath)
        $Text = [Text.Encoding]::ASCII.GetString($Bytes)
        return $Text.Contains("ZMAP_SELF_7C3E9A")
    } catch {
        return $false
    }
}

$DestExe = Join-Path $InstallDir "zmap.exe"
$ShimNames = @("zenmap", "ctags", "universal-ctags", "etags", "readtags", "ast-grep")
if ($Uninstall) {
    if (Test-Path -LiteralPath $DestExe) {
        $env:ZMAP_INSTALL_DIR = $InstallDir
        try { & $DestExe --unwire-agents | Out-Null } catch {}
        Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $DestExe
    }
    foreach ($Shim in $ShimNames) {
        $ShimExe = Join-Path $InstallDir "$Shim.exe"
        $BakExe = Join-Path $InstallDir "$Shim.exe.bak-pre-zmap"
        if ((Test-Path -LiteralPath $ShimExe) -and ($Shim -eq "zenmap" -or (Test-Path -LiteralPath $BakExe) -or (Test-IsZmapBinary $ShimExe))) {
            Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $ShimExe
        }
        if ((Test-Path -LiteralPath $BakExe) -and -not (Test-Path -LiteralPath $ShimExe)) {
            Move-Item -Force -Path $BakExe -Destination $ShimExe -ErrorAction SilentlyContinue
        }
        Get-ChildItem -Path $InstallDir -Filter "$Shim.exe.old*" -Force -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $_.FullName
        }
        Get-ChildItem -Path $InstallDir -Filter ".$Shim.exe.new.*" -Force -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $_.FullName
        }
    }
    Get-ChildItem -Path $InstallDir -Filter "zmap.exe.old*" -Force -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $_.FullName
    }
    Get-ChildItem -Path $InstallDir -Filter ".zmap.exe.new.*" -Force -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $_.FullName
    }
    if (-not (Test-Path -LiteralPath $InstallDir) -or @(Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue).Count -eq 0) {
        Set-UserPathEntry -TargetDir $InstallDir -Remove
    }
    $CfgDir = if ($env:ZMAP_CONFIG_DIR) { $env:ZMAP_CONFIG_DIR } else { Join-Path $env:APPDATA "zmap" }
    $CfgFile = Join-Path $CfgDir "autoupdate"
    Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $CfgFile
    Write-Host "Uninstalled zmap.exe from $InstallDir"
    exit 0
}

$RepoSlug = if ($env:ZMAP_GITHUB_REPO) { $env:ZMAP_GITHUB_REPO } else { "PedroACFerreira/ZenMap" }
$OsArch = try { [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() } catch { "" }
$IsArm64 = ($OsArch -eq "Arm64") -or ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") -or ($env:PROCESSOR_ARCHITEW6432 -eq "ARM64")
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

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $ZipRef = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
        try {
            foreach ($Entry in $ZipRef.Entries) {
                if ($Entry.FullName -match '^[\\/ ]|:|(^|[\\/])\s*\.\.\s*([\\/]|$)') {
                    throw "Refusing $Archive: unsafe archive path $($Entry.FullName)"
                }
            }
        } finally {
            $ZipRef.Dispose()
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

    Set-UserPathEntry -TargetDir $InstallDir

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
