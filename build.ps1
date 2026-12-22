# Dockport build: icons -> Windows resources -> Go binaries -> MSI.
# Requires: Go (D:\go or PATH), Windows SDK rc.exe, MSVC cvtres.exe, .NET SDK (WiX 5 via NuGet).
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$go = if (Test-Path "D:\go\bin\go.exe") { "D:\go\bin\go.exe" } else { "go" }
$rc = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\rc.exe" | Sort-Object FullName | Select-Object -Last 1
$cvtres = Get-ChildItem "$env:ProgramFiles\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*\bin\Hostx64\x64\cvtres.exe" | Sort-Object FullName | Select-Object -Last 1
if (-not $rc -or -not $cvtres) { throw "rc.exe (Windows SDK) veya cvtres.exe (MSVC) bulunamadı" }
$sdkVer = Split-Path (Split-Path $rc.FullName -Parent | Split-Path -Parent) -Leaf
$kit = Split-Path (Split-Path (Split-Path (Split-Path $rc.FullName -Parent) -Parent) -Parent) -Parent
$sdkInc = Join-Path $kit "Include\$sdkVer\um"
$sdkShared = Join-Path $kit "Include\$sdkVer\shared"

if (-not (Test-Path "$root\build\data\dbip-country-lite.mmdb")) { & "$root\build\fetch-data.ps1" }

Push-Location "$root\src"
try {
  & $go run ./tools/mkicon "$root\build\icon"; if ($LASTEXITCODE) { throw "mkicon" }
  foreach ($name in "dockport", "dockport-ui") {
    Push-Location "$root\build\res"
    & $rc.FullName /nologo /i $sdkInc /i $sdkShared /fo "$name.res" "$name.rc"; if ($LASTEXITCODE) { throw "rc $name" }
    & $cvtres.FullName /nologo /machine:x64 /out:"$root\src\cmd\$name\rsrc_windows_amd64.syso" "$name.res"; if ($LASTEXITCODE) { throw "cvtres $name" }
    & $go -C "$root\src" run ./tools/fixsyso "$root\src\cmd\$name\rsrc_windows_amd64.syso"; if ($LASTEXITCODE) { throw "fixsyso $name" }
    Pop-Location
  }
  & $go vet ./...; if ($LASTEXITCODE) { throw "vet" }
  & $go build -trimpath -ldflags "-s -w" -o "$root\bin\dockport.exe" ./cmd/dockport; if ($LASTEXITCODE) { throw "build dockport" }
  & $go build -trimpath -ldflags "-s -w -H windowsgui" -o "$root\bin\dockport-ui.exe" ./cmd/dockport-ui; if ($LASTEXITCODE) { throw "build dockport-ui" }
} finally { Pop-Location }

dotnet build "$root\installer\Dockport.wixproj" -c Release -o "$root\dist" -nologo -v:minimal
if ($LASTEXITCODE) { throw "msi" }
Get-ChildItem "$root\dist\*.msi" | ForEach-Object { "{0}  {1:N1} MB  SHA256 {2}" -f $_.Name, ($_.Length/1MB), (Get-FileHash $_.FullName).Hash }
