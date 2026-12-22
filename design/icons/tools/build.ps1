<#
  kijiji stift-iconen — build
  Converts every line icon in ../svg-lijn/*.svg into a filled marker icon in ../svg-stift/*.svg
  (via marker.js in a headless Chromium browser) and refreshes ../catalogus.html.

  Usage:   powershell -ExecutionPolicy Bypass -File design/icons/tools/build.ps1
  Options: -Browser <path to msedge.exe / chrome.exe>   (auto-detected when omitted)
           -SkipCatalog                                 (only convert)
#>
param([string]$Browser, [switch]$SkipCatalog)
$ErrorActionPreference = 'Stop'
$tools = $PSScriptRoot
$icons = Split-Path $tools -Parent
$src = Join-Path $icons 'svg-lijn'
$dst = Join-Path $icons 'svg-stift'
New-Item -ItemType Directory -Force -Path $dst | Out-Null

if (-not $Browser) {
  $candidates = @(
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
  )
  $Browser = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
  if (-not $Browser) { throw 'No Edge/Chrome found. Pass -Browser <path>.' }
}

$body = New-Object System.Text.StringBuilder
foreach ($f in Get-ChildItem $src -Filter *.svg | Sort-Object Name) {
  if ($f.BaseName -notmatch '^[a-z0-9-]+$') {
    throw "Invalid icon filename '$($f.Name)' (must match ^[a-z0-9-]+.svg)."
  }
  $raw = [System.IO.File]::ReadAllText($f.FullName)
  if ($raw -match '(?i)<script\b|<foreignObject\b|javascript:|\bon[a-z]+\s*=') {
    throw "Rejected unsafe SVG content in '$($f.Name)' before headless Chromium render."
  }
  [void]$body.Append(($raw -replace '<svg ', "<svg data-name=`"$($f.BaseName)`" "))
  [void]$body.Append("`n<pre id=`"out-$($f.BaseName)`"></pre>`n")
}
$js = [System.IO.File]::ReadAllText((Join-Path $tools 'marker.js'))
$csp = "<meta http-equiv=`"Content-Security-Policy`" content=`"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'`">"
$gen = Join-Path ([System.IO.Path]::GetTempPath()) ("kijiji_marker_gen_" + [Guid]::NewGuid().ToString('N') + '.html')
try {
  [System.IO.File]::WriteAllText($gen, "<!DOCTYPE html><html><head><meta charset=`"utf-8`">$csp</head><body>$($body.ToString())<script>$js</script></body></html>")

  $ErrorActionPreference = 'Continue'
  $dom = & $Browser --headless=new --disable-gpu --dump-dom "file:///$($gen -replace '\\','/')" 2>$null | Out-String
  $ErrorActionPreference = 'Stop'
} finally {
  Remove-Item $gen -ErrorAction SilentlyContinue
}

$count = 0
foreach ($m in [regex]::Matches($dom, '(?s)<pre id="out-([a-z0-9\-]+)">(.*?)</pre>')) {
  $content = [System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value)
  if (-not $content.Trim()) { throw "Empty output for $($m.Groups[1].Value) - check its source SVG." }
  [System.IO.File]::WriteAllText((Join-Path $dst "$($m.Groups[1].Value).svg"), $content)
  $count++
}
$expected = (Get-ChildItem $src -Filter *.svg).Count
if ($count -ne $expected) { throw "Converted $count of $expected icons." }
"stift: $count icons -> $dst"
if (-not $SkipCatalog) { & (Join-Path $tools 'catalog.ps1') }
