# install.ps1 - One-command Windows installer for ReSec AI (`resec`).
#
# Usage:
#   irm https://raw.githubusercontent.com/newCYS/ReSec-AI-Harness/main/install.ps1 | iex
#
# Environment overrides:
#   RESEC_REPO         GitHub owner/repo (default: newCYS/ReSec-AI-Harness)
#   RESEC_VERSION      Specific release version/tag (e.g. 0.10.0 or v0.10.0)
#   RESEC_INSTALL_DIR  Destination bin directory (default: $env:LOCALAPPDATA\resec\bin)
#   RESEC_FROM_SOURCE  Set to 1 to force `cargo install --git` source build

$ErrorActionPreference = 'Stop'

function Step-Ok {
    param([string]$Label, [string]$Detail = '')
    if ([string]::IsNullOrWhiteSpace($Detail)) {
        Write-Host "[ok] $Label"
    } else {
        Write-Host "[ok] $Label ($Detail)"
    }
}

function Step-Fail {
    param([string]$Label, [string]$Reason = '')
    if ([string]::IsNullOrWhiteSpace($Reason)) {
        Write-Warning "[fail] $Label"
    } else {
        Write-Warning "[fail] $Label ($Reason)"
    }
}

function Save-Release {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [Parameter(Mandatory = $false)][string]$Name = 'artifact'
    )

    Add-Type -AssemblyName System.Net.Http
    $readTimeout = [TimeSpan]::FromSeconds(60)
    $attempt = 1
    while ($attempt -le 3) {
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.AllowAutoRedirect = $true
        $client = New-Object System.Net.Http.HttpClient($handler)
        $client.Timeout = [TimeSpan]::FromMinutes(10)
        $client.DefaultRequestHeaders.UserAgent.ParseAdd('resec-installer/1.0')
        try {
            $response = $client.GetAsync($Uri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            if (-not $response.IsSuccessStatusCode) {
                throw "HTTP $([int]$response.StatusCode) fetching $Uri"
            }
            $total = $response.Content.Headers.ContentLength
            $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
            $fs = [System.IO.File]::Create($OutFile)
            try {
                $buffer = New-Object byte[] 65536
                [long]$downloaded = 0
                while ($true) {
                    $readTask = $stream.ReadAsync($buffer, 0, $buffer.Length)
                    if (-not $readTask.Wait($readTimeout)) {
                        throw "the body of $Name stalled"
                    }
                    $count = $readTask.Result
                    if ($count -le 0) {
                        break
                    }
                    $fs.Write($buffer, 0, $count)
                    $downloaded += $count
                    if ($total -and $total -gt 0) {
                        $pct = [int](($downloaded * 100) / $total)
                        Write-Host ("`r  $Name : $downloaded / $total bytes ($pct%)") -NoNewline
                    }
                }
                if ($total -and $total -gt 0) {
                    Write-Host ""
                }
            } finally {
                $fs.Dispose()
                $stream.Dispose()
            }
            return
        } catch {
            if (Test-Path $OutFile) {
                Remove-Item -Force $OutFile -ErrorAction SilentlyContinue
            }
            if ($attempt -ge 3) {
                throw
            }
            Write-Warning "Retrying download ($attempt/3): $($_.Exception.Message)"
            Start-Sleep -Seconds 1
            $attempt++
        } finally {
            $client.Dispose()
        }
    }
}

$repo = if ($env:RESEC_REPO) { $env:RESEC_REPO } else { 'newCYS/ReSec-AI-Harness' }
$requestedVersion = if ($env:RESEC_VERSION) { $env:RESEC_VERSION.Trim() } else { '' }
$fromSource = ($env:RESEC_FROM_SOURCE -eq '1')
$defaultBin = Join-Path (Join-Path $env:LOCALAPPDATA 'resec') 'bin'
$installDir = if ($env:RESEC_INSTALL_DIR) { $env:RESEC_INSTALL_DIR.Trim() } else { $defaultBin }

$arch = $env:PROCESSOR_ARCHITECTURE
if ($arch -ne 'AMD64') {
    throw "Unsupported Windows architecture '$arch': x86_64 (AMD64) build only."
}

$platform = 'win32-x64'
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("resec-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
New-Item -ItemType Directory -Path $installDir -Force | Out-Null

function Resolve-ReleaseTag {
    param([string]$RepoName, [string]$Requested)
    if ($Requested) {
        if ($Requested.StartsWith('v')) { return $Requested }
        return "v$Requested"
    }
    try {
        $headers = @{ 'User-Agent' = 'resec-installer/1.0' }
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$RepoName/releases/latest" -Headers $headers -TimeoutSec 20
        if ($release -and $release.tag_name) {
            return [string]$release.tag_name
        }
    } catch {
        return $null
    }
    return $null
}

function Install-FromRelease {
    param([string]$RepoName, [string]$Tag, [string]$PlatformName, [string]$StageDir, [string]$DestDir)
    $version = $Tag.TrimStart('v')
    $zipName = "resec-$version-$PlatformName.zip"
    $baseDownload = "https://github.com/$RepoName/releases/download/$Tag"
    $zipPath = Join-Path $StageDir $zipName
    $sumsPath = Join-Path $StageDir 'SHA256SUMS'

    Write-Host "Downloading ReSec AI $Tag ($PlatformName)..."
    $callerProgress = $ProgressPreference
    $callerVerbose = $VerbosePreference
    $ProgressPreference = 'SilentlyContinue'
    $VerbosePreference = 'SilentlyContinue'
    try {
        Save-Release -Uri "$baseDownload/$zipName" -OutFile $zipPath -Name $zipName
        Save-Release -Uri "$baseDownload/SHA256SUMS" -OutFile $sumsPath -Name 'SHA256SUMS'
    } finally {
        $ProgressPreference = $callerProgress
        $VerbosePreference = $callerVerbose
    }

    $sumsLine = Get-Content -Path $sumsPath | Where-Object { $_ -match ("\s+\.?/?" + [regex]::Escape($zipName) + "$") } | Select-Object -First 1
    if (-not $sumsLine) {
        throw "SHA256SUMS missing checksum entry for $zipName"
    }
    $expectedHash = ($sumsLine -split '\s+')[0].ToLowerInvariant()
    $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 mismatch for $zipName (expected $expectedHash, got $actualHash)"
    }
    Step-Ok 'Verified SHA-256 checksum' $zipName

    $unpackDir = Join-Path $StageDir 'unpack'
    Expand-Archive -Path $zipPath -DestinationPath $unpackDir -Force
    $exeFile = Get-ChildItem -Path $unpackDir -Recurse -Filter 'resec.exe' -File | Select-Object -First 1
    if (-not $exeFile) {
        throw "Archive $zipName did not contain resec.exe"
    }
    Copy-Item -Path $exeFile.FullName -Destination (Join-Path $DestDir 'resec.exe') -Force
    Step-Ok 'Installed binary' (Join-Path $DestDir 'resec.exe')
}

function Install-FromSource {
    param([string]$RepoName, [string]$Requested, [string]$StageDir, [string]$DestDir)
    $cargoCmd = Get-Command cargo -CommandType Application -ErrorAction SilentlyContinue
    if (-not $cargoCmd) {
        throw "No prebuilt release found and 'cargo' is not installed. Install Rust from https://rustup.rs first."
    }
    Write-Host "Building ReSec AI from source via cargo ($RepoName)..."
    $cargoRoot = Join-Path $StageDir 'cargo-root'
    New-Item -ItemType Directory -Path $cargoRoot -Force | Out-Null
    $gitUrl = "https://github.com/$RepoName.git"
    if ($Requested) {
        $tag = if ($Requested.StartsWith('v')) { $Requested } else { "v$Requested" }
        & $cargoCmd.Source install --git $gitUrl --tag $tag --locked --force --root $cargoRoot resec-cli
    } else {
        & $cargoCmd.Source install --git $gitUrl --branch main --locked --force --root $cargoRoot resec-cli
    }
    if ($LASTEXITCODE -ne 0) {
        throw "cargo install failed with exit code $LASTEXITCODE"
    }
    $builtExe = Join-Path (Join-Path $cargoRoot 'bin') 'resec.exe'
    if (-not (Test-Path $builtExe -PathType Leaf)) {
        throw "Built binary missing at $builtExe"
    }
    Copy-Item -Path $builtExe -Destination (Join-Path $DestDir 'resec.exe') -Force
    Step-Ok 'Built and installed binary from source' (Join-Path $DestDir 'resec.exe')
}

function Ensure-UserPath {
    param([string]$Dir)
    $regPath = 'HKCU:\Environment'
    $curUser = ''
    try {
        $curUser = [string](Get-ItemProperty -Path $regPath -Name 'Path' -ErrorAction SilentlyContinue).'Path'
    } catch {
        $curUser = ''
    }
    $entries = @($curUser -split ';' | Where-Object { $_ -and $_.Trim() -ne '' })
    $already = $entries | Where-Object { $_.Trim().TrimEnd('\') -ieq $Dir.TrimEnd('\') }
    if (-not $already) {
        $newPath = if ($entries.Count -gt 0) { ($entries + $Dir) -join ';' } else { $Dir }
        Set-ItemProperty -Path $regPath -Name 'Path' -Value $newPath
        Step-Ok 'Added install directory to User PATH' $Dir
    }
    $sessionEntries = @($env:Path -split ';' | Where-Object { $_ -and $_.Trim().TrimEnd('\') -ieq $Dir.TrimEnd('\') })
    if (-not $sessionEntries) {
        $env:Path = "$Dir;$env:Path"
    }
}

try {
    Write-Host "Installing ReSec AI into $installDir..."
    $installedViaRelease = $false
    if (-not $fromSource) {
        $tag = Resolve-ReleaseTag -RepoName $repo -Requested $requestedVersion
        if ($tag) {
            try {
                Install-FromRelease -RepoName $repo -Tag $tag -PlatformName $platform -StageDir $tempRoot -DestDir $installDir
                $installedViaRelease = $true
            } catch {
                Step-Fail 'Prebuilt release install' $_.Exception.Message
            }
        }
    }
    if (-not $installedViaRelease) {
        Install-FromSource -RepoName $repo -Requested $requestedVersion -StageDir $tempRoot -DestDir $installDir
    }

    Ensure-UserPath -Dir $installDir
    $targetExe = Join-Path $installDir 'resec.exe'
    $verOut = & $targetExe --version 2>&1
    if ($LASTEXITCODE -eq -1073741515) {
        Write-Warning "resec.exe exited with 0xC0000135 (missing Visual C++ runtime DLL)."
    } elseif ($LASTEXITCODE -ne 0) {
        Write-Warning "resec.exe --version returned exit code ${LASTEXITCODE}: $verOut"
    } else {
        Step-Ok 'Verified launcher' "$verOut"
    }
    Write-Host "Run 'resec' to start ReSec AI."
} finally {
    if (Test-Path $tempRoot) {
        Remove-Item -Recurse -Force $tempRoot -ErrorAction SilentlyContinue
    }
}
