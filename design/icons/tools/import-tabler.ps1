<#
  kijiji stift-iconen -- import from Tabler Icons (MIT, https://tabler.io/icons)
  For icons we have not hand-drawn yet. Reads tabler-imports.txt ("our-name = tabler-name"),
  downloads the pinned Tabler outline SVG and writes ../svg-lijn/<our-name>.svg normalised to
  our 48x48 grid with stroke 3.5 and data-wobble="1" (marker.js adds a hand-drawn wobble).
  Existing files are skipped unless -Force (hand-drawn icons are never overwritten by accident).
  Afterwards run build.ps1.
#>
param([switch]$Force, [string]$Version = '3.59.0')
$ErrorActionPreference = 'Stop'
if ($Version -notmatch '^\d+\.\d+\.\d+$') {
  throw "Invalid Tabler Icons version '$Version' (must strictly match ^\d+\.\d+\.\d+$)."
}

$tools = $PSScriptRoot
$lijn = Join-Path (Split-Path $tools -Parent) 'svg-lijn'
$head = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="48" height="48" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" data-source="tabler:{0}@{1}" data-wobble="1">'
$done = 0
foreach ($line in Get-Content (Join-Path $tools 'tabler-imports.txt')) {
  if ($line -match '^\s*#' -or $line -notmatch '=') { continue }
  $ours, $theirs = ($line -split '=', 2) | ForEach-Object { $_.Trim() }
  if ($ours -notmatch '^[a-z0-9-]+$' -or $theirs -notmatch '^[a-z0-9-]+$') {
    throw "Invalid icon identifier in tabler-imports.txt: '$ours' = '$theirs' (must match ^[a-z0-9-]+$)."
  }
  $target = Join-Path $lijn "$ours.svg"
  if ((Test-Path $target) -and -not $Force) {
    if ([System.IO.File]::ReadAllText($target) -notmatch 'data-source="tabler:') { "skip  $ours (hand-drawn)"; continue }
    "skip  $ours (exists)"; continue
  }
  $url = "https://unpkg.com/@tabler/icons@$Version/icons/outline/$theirs.svg"
  $raw = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 30 $url).Content
  if ($raw -match '(?i)<script\b|<foreignObject\b|javascript:|\bon[a-z]+\s*=') {
    throw "Rejected unsafe active content in fetched Tabler SVG '$theirs'."
  }
  foreach ($um in [regex]::Matches($raw, '(?i)https?://[^\s"''<>]+')) {
    if ($um.Value.ToLowerInvariant() -ne 'http://www.w3.org/2000/svg') {
      throw "Rejected unexpected external URI '$($um.Value)' in fetched Tabler SVG '$theirs'."
    }
  }
  $inner = $raw -replace '(?s)^\s*<svg[^>]*>', '' -replace '(?s)</svg>\s*$', ''
  $inner = $inner -replace '<path stroke="none" d="M0 0h24v24H0z" fill="none"\s*/>', ''
  $inner = (($inner -split "`n") | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join ''
  $svg = ($head -f $theirs, $Version) + "`n  <g transform=`"scale(2)`">$inner</g>`n</svg>`n"
  [System.IO.File]::WriteAllText($target, $svg)
  "added $ours  <- tabler:$theirs"
  $done++
}
"imported: $done"
