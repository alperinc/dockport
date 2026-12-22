# Downloads the data files bundled into the MSI (build\data). Same sources as
# src\internal\intel\sources.go; licenses in THIRD_PARTY_NOTICES.md.
$ErrorActionPreference = "Stop"
$dir = Join-Path $PSScriptRoot "data"
New-Item -ItemType Directory -Force $dir | Out-Null
$ua = "Dockport-build"
function Get-File($url, $out) { Write-Host "  $url"; Invoke-WebRequest $url -OutFile (Join-Path $dir $out) -UserAgent $ua -UseBasicParsing }
function Get-DbIp($kind) {
  foreach ($m in @((Get-Date).ToUniversalTime(), (Get-Date).ToUniversalTime().AddMonths(-1))) {
    $gz = Join-Path $dir "dbip-$kind-lite.mmdb.gz"
    try { Get-File ("https://download.db-ip.com/free/dbip-$kind-lite-{0:yyyy-MM}.mmdb.gz" -f $m) "dbip-$kind-lite.mmdb.gz" } catch { continue }
    $in = [IO.File]::OpenRead($gz); $outf = [IO.File]::Create((Join-Path $dir "dbip-$kind-lite.mmdb"))
    $z = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
    $z.CopyTo($outf); $z.Close(); $outf.Close(); $in.Close(); Remove-Item $gz
    return
  }
  throw "DB-IP $kind indirilemedi"
}
Get-DbIp country
Get-DbIp asn
Get-File "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt" "ads-adguard-dns.txt"
Get-File "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt" "telemetry-windowsspyblocker.txt"
Get-File "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt" "malware-urlhaus.txt"
Get-File "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt" "phishing.txt"
Get-ChildItem $dir | Format-Table Name, Length -AutoSize
