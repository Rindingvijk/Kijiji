<#
  kijiji stift-iconen — catalog
  Regenerates ../catalogus.html from ../svg-stift/*.svg, grouped according to groups.txt.
  Icons not listed in groups.txt appear under "Overig".
#>
$ErrorActionPreference = 'Stop'
$tools = $PSScriptRoot
$icons = Split-Path $tools -Parent
$stift = Join-Path $icons 'svg-stift'

$groups = [ordered]@{}
foreach ($line in Get-Content (Join-Path $tools 'groups.txt') -Encoding UTF8) {
  if ($line -match '^\s*#' -or $line -notmatch ':') { continue }
  $k, $v = $line -split ':', 2
  $groups[$k.Trim()] = @($v.Trim() -split '\s+' | Where-Object { $_ })
}
function Inner($n) {
  $raw = [System.IO.File]::ReadAllText((Join-Path $stift "$n.svg"))
  ($raw -replace '(?s)^\s*<svg[^>]*>', '' -replace '(?s)</svg>\s*$', '').Trim()
}
function Ico($n, $s) { "<svg xmlns=`"http://www.w3.org/2000/svg`" viewBox=`"0 0 48 48`" width=`"$s`" height=`"$s`" fill=`"currentColor`">$(Inner $n)</svg>" }
function Src($n) { $raw = [System.IO.File]::ReadAllText((Join-Path $stift "$n.svg")); if ($raw -match 'data-source="tabler:') { ' <span class="src">tabler</span>' } else { '' } }

$all = Get-ChildItem $stift -Filter *.svg | Sort-Object Name | ForEach-Object BaseName
$listed = $groups.Values | ForEach-Object { $_ }
$rest = @($all | Where-Object { $_ -notin $listed })
if ($rest.Count) { $groups['Overig'] = $rest }

$sections = ''
foreach ($g in $groups.Keys) {
  $names = @($groups[$g] | Where-Object { $_ -in $all })
  if (-not $names.Count) { continue }
  $cards = ($names | ForEach-Object { "<figure>$(Ico $_ 64)<figcaption>$_$(Src $_)</figcaption></figure>" }) -join ''
  $sections += "<section><h2>$g <small>($($names.Count))</small></h2><div class=`"grid`">$cards</div></section>`n"
}
$row24 = ($all | ForEach-Object { Ico $_ 24 }) -join ''
$html = @"
<!DOCTYPE html>
<html lang="nl"><head><meta charset="utf-8"><title>kijiji stift-iconen - catalogus</title>
<style>
  body{margin:0;font-family:Segoe UI,system-ui,sans-serif;background:#F7F1E8;color:#1E1512}
  header{background:#1E1512;color:#F7F1E8;padding:26px 40px} header h1{margin:0;font-size:22px} header p{margin:6px 0 0;font-size:13px;color:#cbb9a5}
  section{padding:22px 40px 6px} h2{font-size:16px;margin:0 0 14px} h2 small{color:#7D6B62;font-weight:400}
  .grid{display:grid;grid-template-columns:repeat(8,1fr);gap:12px}
  figure{margin:0;background:#fff;border-radius:22px;padding:16px 4px 10px;text-align:center;box-shadow:0 2px 10px rgba(30,21,18,.05)}
  figcaption{font:11px Consolas,monospace;color:#5D4B43;margin-top:6px} .src{font-size:9px;color:#B45309}
  .strip{display:flex;flex-wrap:wrap;gap:14px;padding:16px 20px;border-radius:22px}
  .light{background:#fff} .dark{background:#1E1512;color:#F7F1E8} .orange{background:#F7931A;color:#1E1512}
</style></head><body>
<header><h1>kijiji &middot; stift-iconen</h1><p>$($all.Count) iconen &middot; 48&times;48 grid &middot; gevulde vormen, fill="currentColor" &middot; bron: svg-lijn/ &rarr; tools/build.ps1 &rarr; svg-stift/ &middot; <span style="color:#F9C53D">tabler</span> = basis uit Tabler Icons (MIT), omgezet naar stift</p></header>
$sections
<section><h2>Alle iconen op 24px</h2>
<div class="strip light">$row24</div><br><div class="strip dark">$row24</div><br><div class="strip orange">$row24</div><br></section>
</body></html>
"@
[System.IO.File]::WriteAllText((Join-Path $icons 'catalogus.html'), $html)
"catalogus: $($all.Count) icons"
