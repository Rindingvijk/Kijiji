<#
  kijiji app-icoon — build
  Bron: k-trace.json = de k (en streepjes) automatisch overgetrokken uit ../../logo/kijiji_combined_v2.jpeg (trace.js).
  Bouwt alle vector-masters (SVG) en exporteert PNG/ICO/Contents.json/Android-XML/webmanifest voor
  drie ontwerpen: basis (zonder accenten), streepjes (optie 1), sparkles (optie 2) - licht & donker.
  Gebruik: powershell -ExecutionPolicy Bypass -File design/app-icon/tools/build.ps1
#>
param([string]$Browser)
$ErrorActionPreference = 'Stop'
$tools = $PSScriptRoot
$root = Split-Path $tools -Parent
$inv = [System.Globalization.CultureInfo]::InvariantCulture
function F($v) { ([double]$v).ToString('0.###', $inv) }

if (-not $Browser) {
  $Browser = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $Browser) { throw 'Edge/Chrome niet gevonden; geef -Browser <pad>.' }
}

# ---------- bron: de echte k ----------
$trace = Get-Content (Join-Path (Split-Path $root -Parent) 'logo\k-trace.json') -Raw | ConvertFrom-Json
foreach ($entryProp in $trace.PSObject.Properties) {
  if ($null -ne $entryProp.Value.loops) {
    foreach ($lp in @($entryProp.Value.loops)) {
      if (([string]$lp.d) -notmatch '^[MLQCTSZmlqctsz0-9.,\s-]+$') {
        throw "Rejected unsafe SVG path 'd' in k-trace.json ($($entryProp.Name))."
      }
    }
  }
}
$kLoops = @($trace.k.loops | Sort-Object { [math]::Abs([double]$_.area) } -Descending)
$KOUT = $kLoops[0].d
$KALL = ($kLoops | ForEach-Object { $_.d }) -join ' '
$kb = $trace.k.bbox
$KCX = ([double]$kb[0] + [double]$kb[2]) / 2; $KCY = ([double]$kb[1] + [double]$kb[3]) / 2; $KH = [double]$kb[3] - [double]$kb[1]

# ---------- huisstijl ----------
$INK = '#1E1512'; $MUSTARD = '#E5B22D'; $WHITE = '#FFFFFF'
$THEMES = @{
  light = @{ bg = $MUSTARD; acc = $INK; sh = '#6B4A00'; sho = '.35' }
  dark  = @{ bg = $INK; acc = $MUSTARD; sh = '#000000'; sho = '.55' }
}
$DESIGNS = @('basis', 'streepjes', 'sparkles')
$PLACE = @{ basis = @{ x = 50; y = 51; h = 62 }; streepjes = @{ x = 47.5; y = 53; h = 56 }; sparkles = @{ x = 49; y = 53; h = 56 } }
$TILT = -3
$HALO = 62   # witte die-cut rand in logo-pixels (lijndikte = 2x marge), gelijk aan de rand in het logo

function KMarkup($design, [hashtable]$o) {
  $p = $PLACE[$design]; $s = $p.h / $KH
  $m = "<g transform=`"translate($($p.x) $($p.y)) rotate($TILT) scale($(F $s)) translate($(F (-1 * $KCX)) $(F (-1 * $KCY)))`">"
  if ($o.mode -eq 'sticker') {
    $d = 2.4 / $s
    $m += "<path d=`"$KOUT`" transform=`"translate($(F ($d * 0.5)) $(F $d))`" fill=`"$($o.sh)`" stroke=`"$($o.sh)`" stroke-width=`"$HALO`" stroke-linejoin=`"round`" opacity=`"$($o.sho)`"/>"
    $m += "<path d=`"$KOUT`" fill=`"$($o.halo)`" stroke=`"$($o.halo)`" stroke-width=`"$HALO`" stroke-linejoin=`"round`"/>"
    $m += "<path d=`"$KALL`" fill=`"$($o.ink)`" fill-rule=`"evenodd`"/>"
  } elseif ($o.mode -eq 'outline') {
    $m += "<path d=`"$KALL`" fill=`"$($o.ink)`" fill-rule=`"evenodd`"/>"
  } else {
    $m += "<path d=`"$KOUT`" fill=`"$($o.ink)`"/>"
  }
  $m + '</g>'
}
function Star($x, $y, $s) {
  $q = $s * 0.18
  "<path d=`"M$(F $x) $(F ($y-$s)) Q$(F ($x+$q)) $(F ($y-$q)) $(F ($x+$s)) $(F $y) Q$(F ($x+$q)) $(F ($y+$q)) $(F $x) $(F ($y+$s)) Q$(F ($x-$q)) $(F ($y+$q)) $(F ($x-$s)) $(F $y) Q$(F ($x-$q)) $(F ($y-$q)) $(F $x) $(F ($y-$s)) Z`"/>"
}
function Lines($color, $w, [string[]]$paths) {
  "<g fill=`"none`" stroke=`"$color`" stroke-width=`"$w`" stroke-linecap=`"round`">" + (($paths | ForEach-Object { "<path d=`"$_`"/>" }) -join '') + '</g>'
}
function Accents($design, $color) {
  if ($design -eq 'streepjes') {
    # optie 1: drie streepjes rechtsboven (bij de arm) en drie linksonder (bij de stam), naar buiten waaierend
    return Lines $color 3.5 @(
      'M68.6 24.4 Q70.8 20.2 72.8 15.8', 'M74.6 28.4 Q78.4 25.2 82.4 22.4', 'M78 34.6 Q82.2 33.6 86.4 33.2',
      'M19.4 62.8 Q15.4 61.8 11.4 61.4', 'M19.8 68.8 Q15.8 70.2 11.8 72.2', 'M21.8 74.8 Q18.8 78 15.8 81.6')
  }
  if ($design -eq 'sparkles') {
    # optie 2: boogjes linksboven, grote + kleine sparkle rechts, stipjes, streepjes rechtsonder, sparkle linksonder
    return (Lines $color 3.2 @('M16.4 34.2 Q13.4 28.4 16.2 22.2', 'M22 25 Q20.6 20 22.8 15.6', 'M77.4 73.6 Q80 75 82.6 76.8', 'M75.4 79.8 Q77.2 82 79 84.6')) +
      "<g fill=`"$color`">" + (Star 77.4 23.2 7.6) + (Star 85 40.2 3.9) + (Star 21.4 71 5.8) +
      "<circle cx=`"81.2`" cy=`"51.4`" r=`"1.8`"/><circle cx=`"15.8`" cy=`"48.6`" r=`"1.4`"/></g>"
  }
  ''
}
function Body($design, $theme, $accColor) {
  $TH = $THEMES[$theme]
  (Accents $design $accColor) + (KMarkup $design @{ mode = 'sticker'; sh = $TH.sh; sho = $TH.sho; halo = $WHITE; ink = $INK })
}
function Wrap($w, $h, $vb, $inner) { "<svg xmlns=`"http://www.w3.org/2000/svg`" viewBox=`"$vb`" width=`"$w`" height=`"$h`">$inner</svg>" }
function Scaled($scale, $inner, $c = 50) { "<g transform=`"translate($c $c) scale($scale) translate(-50 -50)`">$inner</g>" }

# ---------- vector-masters ----------
$SVG = @{}
foreach ($d in $DESIGNS) {
  foreach ($t in 'light', 'dark') {
    $TH = $THEMES[$t]
    $SVG["$d/$t/square"]  = Wrap 1024 1024 '0 0 100 100' ("<rect width=`"100`" height=`"100`" fill=`"$($TH.bg)`"/>" + (Body $d $t $TH.acc))
    $SVG["$d/$t/rounded"] = Wrap 1024 1024 '0 0 100 100' ("<rect width=`"100`" height=`"100`" rx=`"22.37`" fill=`"$($TH.bg)`"/>" + (Body $d $t $TH.acc))
    $SVG["$d/$t/circle"]  = Wrap 1024 1024 '0 0 100 100' ("<circle cx=`"50`" cy=`"50`" r=`"50`" fill=`"$($TH.bg)`"/>" + (Body $d $t $TH.acc))
    $SVG["$d/$t/sticker"] = Wrap 1024 1024 '0 0 100 100' (Body $d $t $TH.acc)
    $SVG["$d/$t/maskable"] = Wrap 1024 1024 '0 0 100 100' ("<rect width=`"100`" height=`"100`" fill=`"$($TH.bg)`"/>" + (Scaled 0.8 (Body $d $t $TH.acc)))
    $SVG["$d/$t/splash"] = Wrap 1290 2796 '0 0 1290 2796' ("<rect width=`"1290`" height=`"2796`" fill=`"$($TH.bg)`"/><g transform=`"translate(645 1398) scale(5.2) translate(-50 -50)`">$(Body $d $t $TH.acc)</g>")
    $SVG["$d/$t/splash-center"] = Wrap 1152 1152 '0 0 100 100' (Scaled 0.66 (Body $d $t $TH.acc))
  }
  $SVG["$d/adaptive-foreground"] = Wrap 432 432 '0 0 108 108' (Scaled 0.72 (Body $d 'light' $INK) 54)
  $SVG["$d/adaptive-monochrome"] = Wrap 432 432 '0 0 108 108' (Scaled 0.72 ((Accents $d $WHITE) + (KMarkup $d @{ mode = 'outline'; ink = $WHITE })) 54)
  $SVG["$d/tinted"] = Wrap 1024 1024 '0 0 100 100' ((Accents $d $WHITE) + (KMarkup $d @{ mode = 'sticker'; sh = '#000000'; sho = '.3'; halo = $WHITE; ink = $INK }))
  foreach ($c in @(@('ink', $INK), @('white', $WHITE), @('current', 'currentColor'))) {
    $SVG["$d/mono-outline/$($c[0])"] = Wrap 1024 1024 '0 0 100 100' ((Accents $d $c[1]) + (KMarkup $d @{ mode = 'outline'; ink = $c[1] }))
    $SVG["$d/mono-solid/$($c[0])"] = Wrap 1024 1024 '0 0 100 100' ((Accents $d $c[1]) + (KMarkup $d @{ mode = 'solid'; ink = $c[1] }))
  }
}
$SVG['notification'] = Wrap 96 96 '0 0 100 100' (Scaled 1.12 (KMarkup 'basis' @{ mode = 'solid'; ink = $WHITE }))

# SVG-bestanden wegschrijven
function Out-File2($rel, $text) { $p = Join-Path $root $rel; New-Item -ItemType Directory -Force -Path (Split-Path $p -Parent) | Out-Null; [System.IO.File]::WriteAllText($p, $text) }
Remove-Item (Join-Path $root 'export') -Recurse -Force -ErrorAction SilentlyContinue
foreach ($d in $DESIGNS) {
  foreach ($t in 'light', 'dark') {
    foreach ($s in 'square', 'rounded', 'circle', 'sticker', 'maskable', 'splash', 'splash-center') {
      $name = if ($s -eq 'sticker') { "sticker-op-$(if ($t -eq 'light') { 'licht' } else { 'donker' })" } else { "$s-$(if ($t -eq 'light') { 'licht' } else { 'donker' })" }
      Out-File2 "export/$d/svg/$name.svg" $SVG["$d/$t/$s"]
    }
  }
  Out-File2 "export/$d/svg/android-adaptive-foreground.svg" $SVG["$d/adaptive-foreground"]
  Out-File2 "export/$d/svg/android-adaptive-monochrome.svg" $SVG["$d/adaptive-monochrome"]
  Out-File2 "export/$d/svg/ios-tinted.svg" $SVG["$d/tinted"]
  Out-File2 "export/$d/svg/mono-lijn.svg" $SVG["$d/mono-outline/current"]
  Out-File2 "export/$d/svg/mono-vol.svg" $SVG["$d/mono-solid/current"]
}
Out-File2 'export/gedeeld/svg/notificatie.svg' $SVG['notification']

# ---------- PNG-jobs ----------
$JOBS = New-Object System.Collections.ArrayList
function Job($path, $key, $w, $h = $null) { if (-not $h) { $h = $w }; [void]$JOBS.Add([ordered]@{ p = $path; k = $key; w = $w; h = $h }) }
# accenten worden onder 64 px onleesbaar -> automatisch de basis-k
function K($d, $rest, $size) { $dd = if ($size -lt 64) { 'basis' } else { $d }; "$dd/$rest" }
$DENS = [ordered]@{ mdpi = 1; hdpi = 1.5; xhdpi = 2; xxhdpi = 3; xxxhdpi = 4 }
foreach ($d in $DESIGNS) {
  $b = "export/$d"
  foreach ($t in 'light', 'dark') {
    $nl = if ($t -eq 'light') { 'licht' } else { 'donker' }
    foreach ($n in 1024, 512, 256, 128, 64, 48, 32, 16) { Job "$b/png/app-icoon-$nl-$n.png" (K $d "$t/rounded" $n) $n }
    Job "$b/png/app-icoon-$nl-vierkant-1024.png" "$d/$t/square" 1024
    Job "$b/png/app-icoon-$nl-rond-512.png" "$d/$t/circle" 512
    Job "$b/png/sticker-op-$nl-1024.png" "$d/$t/sticker" 1024
    Job "$b/png/sticker-op-$nl-512.png" "$d/$t/sticker" 512
    Job "$b/splash/splash-$nl-1290x2796.png" "$d/$t/splash" 1290 2796
    Job "$b/splash/splash-midden-$nl-1152.png" "$d/$t/splash-center" 1152
  }
  foreach ($m in 'outline', 'solid') { foreach ($c in 'ink', 'white') {
    $mn = if ($m -eq 'outline') { 'lijn' } else { 'vol' }; $cn = if ($c -eq 'ink') { 'bruin' } else { 'wit' }
    Job "$b/png/mono-$mn-$cn-1024.png" "$d/mono-$m/$c" 1024
  } }
  # iOS (Xcode 14+ single-size + iOS 18 dark/tinted) en losse maten voor oudere tooling
  Job "$b/ios/AppIcon.appiconset/AppIcon-1024.png" "$d/light/square" 1024
  Job "$b/ios/AppIcon.appiconset/AppIcon-1024-dark.png" "$d/dark/sticker" 1024
  Job "$b/ios/AppIcon.appiconset/AppIcon-1024-tinted.png" "$d/tinted" 1024
  foreach ($n in 20, 29, 40, 58, 60, 76, 80, 87, 120, 152, 167, 180) { Job "$b/ios/losse-maten/Icon-$n.png" (K $d 'light/square' $n) $n }
  # Android
  foreach ($k in $DENS.Keys) {
    $L = [int](48 * $DENS[$k]); $FG = [int](108 * $DENS[$k])
    Job "$b/android/res/mipmap-$k/ic_launcher.png" (K $d 'light/rounded' $L) $L
    Job "$b/android/res/mipmap-$k/ic_launcher_round.png" (K $d 'light/circle' $L) $L
    Job "$b/android/res/mipmap-$k/ic_launcher_foreground.png" "$d/adaptive-foreground" $FG
    Job "$b/android/res/mipmap-$k/ic_launcher_monochrome.png" "$d/adaptive-monochrome" $FG
  }
  Job "$b/android/playstore-512.png" "$d/light/square" 512
  # Web
  foreach ($n in 16, 32, 48) { Job "$b/web/favicon-$n.png" "basis/light/rounded" $n }
  Job "$b/web/apple-touch-icon.png" "$d/light/square" 180
  Job "$b/web/android-chrome-192.png" "$d/light/rounded" 192
  Job "$b/web/android-chrome-512.png" "$d/light/rounded" 512
  Job "$b/web/maskable-192.png" "$d/light/maskable" 192
  Job "$b/web/maskable-512.png" "$d/light/maskable" 512
}
foreach ($k in $DENS.Keys) { $N = [int](24 * $DENS[$k]); Job "export/gedeeld/android/res/drawable-$k/ic_stat_kijiji.png" 'notification' $N }

# ---------- renderen in headless browser ----------
$missing = @($JOBS | Where-Object { -not $SVG.ContainsKey($_.k) } | ForEach-Object { "$($_.p) -> $($_.k)" })
if ($missing.Count) { throw "Onbekende SVG-sleutels:`n$($missing -join "`n")" }
$svgJson = '{' + (($SVG.Keys | ForEach-Object { '"' + $_ + '":' + (ConvertTo-Json -Compress $SVG[$_]) }) -join ',') + '}'
$jobJson = '[' + (($JOBS | ForEach-Object { "{`"p`":`"$($_.p)`",`"k`":`"$($_.k)`",`"w`":$($_.w),`"h`":$($_.h)}" }) -join ',') + ']'
$csp = "<meta http-equiv=`"Content-Security-Policy`" content=`"default-src 'none'; script-src 'unsafe-inline'; img-src data:; style-src 'unsafe-inline'`">"
$page = Join-Path ([System.IO.Path]::GetTempPath()) ("kijiji_icon_render_" + [Guid]::NewGuid().ToString('N') + '.html')
try {
  [System.IO.File]::WriteAllText($page, "<!DOCTYPE html><html><head><meta charset=`"utf-8`">$csp</head><body><script>window.SVGS=$svgJson;window.JOBS=$jobJson;</script><script>$([System.IO.File]::ReadAllText((Join-Path $tools 'render.js')))</script></body></html>")
  $ErrorActionPreference = 'Continue'
  $dom = & $Browser --headless=new --disable-gpu --virtual-time-budget=600000 --dump-dom "file:///$($page -replace '\\','/')" 2>$null | Out-String
  $ErrorActionPreference = 'Stop'
} finally {
  Remove-Item $page -ErrorAction SilentlyContinue
}
$m = [regex]::Match($dom, '(?s)<pre id="out">([^<]*)</pre>', 'RightToLeft')
if (-not $m.Success) { throw 'Renderen mislukt (geen output).' }
$count = 0
foreach ($line in ($m.Groups[1].Value -split "`n")) {
  if (-not $line.Trim()) { continue }
  $rel, $b64 = $line.Trim() -split "\|", 2
  if ($rel -eq 'ERROR') { throw "Render-fout: $b64" }
  $p = Join-Path $root $rel; New-Item -ItemType Directory -Force -Path (Split-Path $p -Parent) | Out-Null
  try { [System.IO.File]::WriteAllBytes($p, [Convert]::FromBase64String($b64)) } catch { throw "Schrijven mislukt voor [$rel] ($($p.Length) tekens): $($_.Exception.Message)" }; $count++
}
if ($count -ne $JOBS.Count) { throw "Slechts $count van $($JOBS.Count) PNG's gerenderd." }

# ---------- extra formaten ----------
function Write-Ico($pngs, $target) {
  $ms = New-Object System.IO.MemoryStream; $bw = New-Object System.IO.BinaryWriter($ms)
  $bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt16]$pngs.Count)
  $offset = 6 + 16 * $pngs.Count; $datas = @()
  foreach ($p in $pngs) {
    $bytes = [System.IO.File]::ReadAllBytes($p.file); $datas += , $bytes
    $sz = if ($p.size -ge 256) { 0 } else { $p.size }
    $bw.Write([byte]$sz); $bw.Write([byte]$sz); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([UInt16]1); $bw.Write([UInt16]32); $bw.Write([UInt32]$bytes.Length); $bw.Write([UInt32]$offset)
    $offset += $bytes.Length
  }
  foreach ($bytes in $datas) { $bw.Write($bytes) }
  $bw.Flush(); [System.IO.File]::WriteAllBytes($target, $ms.ToArray()); $bw.Dispose()
}
$contents = @'
{
  "images" : [
    { "filename" : "AppIcon-1024.png", "idiom" : "universal", "platform" : "ios", "size" : "1024x1024" },
    { "appearances" : [ { "appearance" : "luminosity", "value" : "dark" } ], "filename" : "AppIcon-1024-dark.png", "idiom" : "universal", "platform" : "ios", "size" : "1024x1024" },
    { "appearances" : [ { "appearance" : "luminosity", "value" : "tinted" } ], "filename" : "AppIcon-1024-tinted.png", "idiom" : "universal", "platform" : "ios", "size" : "1024x1024" }
  ],
  "info" : { "author" : "xcode", "version" : 1 }
}
'@
$adaptive = '<?xml version="1.0" encoding="utf-8"?>' + "`n" + '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">' + "`n" +
  '    <background android:drawable="@color/ic_launcher_background"/>' + "`n" + '    <foreground android:drawable="@mipmap/ic_launcher_foreground"/>' + "`n" +
  '    <monochrome android:drawable="@mipmap/ic_launcher_monochrome"/>' + "`n" + '</adaptive-icon>' + "`n"
$bgColor = '<?xml version="1.0" encoding="utf-8"?>' + "`n" + "<resources>`n    <color name=`"ic_launcher_background`">$MUSTARD</color>`n</resources>`n"
foreach ($d in $DESIGNS) {
  $b = Join-Path $root "export/$d"
  [System.IO.File]::WriteAllText("$b/ios/AppIcon.appiconset/Contents.json", $contents)
  Out-File2 "export/$d/android/res/mipmap-anydpi-v26/ic_launcher.xml" $adaptive
  Out-File2 "export/$d/android/res/mipmap-anydpi-v26/ic_launcher_round.xml" $adaptive
  Out-File2 "export/$d/android/res/values/ic_launcher_background.xml" $bgColor
  Write-Ico @(@{ file = "$b/web/favicon-16.png"; size = 16 }, @{ file = "$b/web/favicon-32.png"; size = 32 }, @{ file = "$b/web/favicon-48.png"; size = 48 }) "$b/web/favicon.ico"
  Out-File2 "export/$d/web/favicon.svg" $SVG['basis/light/rounded']
  $manifest = @"
{
  "name": "kijiji",
  "short_name": "kijiji",
  "icons": [
    { "src": "/android-chrome-192.png", "sizes": "192x192", "type": "image/png" },
    { "src": "/android-chrome-512.png", "sizes": "512x512", "type": "image/png" },
    { "src": "/maskable-192.png", "sizes": "192x192", "type": "image/png", "purpose": "maskable" },
    { "src": "/maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable" }
  ],
  "theme_color": "$MUSTARD",
  "background_color": "$MUSTARD",
  "display": "standalone"
}
"@
  [System.IO.File]::WriteAllText("$b/web/site.webmanifest", $manifest)
  $head = @'
<!-- in <head> -->
<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="manifest" href="/site.webmanifest">
<meta name="theme-color" content="#E5B22D">
'@
  [System.IO.File]::WriteAllText("$b/web/head-snippet.html", $head)
}
"svg: $((Get-ChildItem (Join-Path $root 'export') -Recurse -Filter *.svg).Count) · png: $count · ico: $((Get-ChildItem (Join-Path $root 'export') -Recurse -Filter *.ico).Count)"
# definitieve set = basis (losse k zonder streepjes) + notificatie-icoon
$def = Join-Path $root 'definitief'
Remove-Item $def -Recurse -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $root 'export/basis') $def -Recurse
Copy-Item (Join-Path $root 'export/gedeeld/android/res/*') (Join-Path $def 'android/res') -Recurse -Force
Copy-Item (Join-Path $root 'export/gedeeld/svg/notificatie.svg') (Join-Path $def 'svg')
"definitief: $((Get-ChildItem $def -Recurse -File).Count) bestanden"
& (Join-Path $tools 'overview.ps1')



