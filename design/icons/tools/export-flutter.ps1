<#
  kijiji stift-iconen — export to Flutter zero-dependency vector registry
  Compiles every 48x48 filled marker icon in ../svg-stift/*.svg into a compact,
  lossless (0.1px precision) pure-Dart binary registry (`stift_icons_data.dart`)
  with full round-trip verification.

  Usage:
    powershell -ExecutionPolicy Bypass -File design/icons/tools/export-flutter.ps1
    powershell -ExecutionPolicy Bypass -File design/icons/tools/export-flutter.ps1 -OutFile <worktree-root>\apps\client_flutter\lib\presentation\widgets\stift_icons_data.dart
#>
param(
  [string]$OutFile
)
$ErrorActionPreference = 'Stop'

$toolsDir = $PSScriptRoot
$iconsDir = Split-Path $toolsDir -Parent
$designDir = Split-Path $iconsDir -Parent
$repoRoot = Split-Path $designDir -Parent
$svgDir = Join-Path $iconsDir 'svg-stift'

if (-not $OutFile) {
  $OutFile = Join-Path $repoRoot 'apps\client_flutter\lib\presentation\widgets\stift_icons_data.dart'
}

$dartReserved = @(
  'assert','break','case','catch','class','const','continue','default','do',
  'else','enum','extends','false','final','finally','for','if','in','is',
  'new','null','rethrow','return','super','switch','this','throw','true',
  'try','var','void','with','while'
)

function To-CamelCase([string]$kebab) {
  $parts = $kebab -split '-'
  $res = $parts[0].ToLowerInvariant()
  for ($i = 1; $i -lt $parts.Length; $i++) {
    $p = $parts[$i]
    if ($p.Length -gt 0) {
      $res += $p.Substring(0, 1).ToUpperInvariant() + $p.Substring(1).ToLowerInvariant()
    }
  }
  if ($dartReserved -contains $res) {
    $res = "${res}Icon"
  }
  return $res
}

function Write-Int16LE([System.Collections.Generic.List[byte]]$buf, [int]$val) {
  if ($val -lt -32768 -or $val -gt 32767) { throw "Int16 overflow: $val" }
  $u = $val -band 0xFFFF
  $buf.Add([byte]($u -band 0xFF))
  $buf.Add([byte](($u -shr 8) -band 0xFF))
}

function Write-UInt16LE([System.Collections.Generic.List[byte]]$buf, [int]$val) {
  if ($val -lt 0 -or $val -gt 65535) { throw "UInt16 overflow: $val" }
  $buf.Add([byte]($val -band 0xFF))
  $buf.Add([byte](($val -shr 8) -band 0xFF))
}

function Read-Int16LE([byte[]]$bytes, [ref]$idx) {
  $lo = [int]$bytes[$idx.Value]
  $hi = [int]$bytes[$idx.Value + 1]
  $idx.Value += 2
  $u = $lo -bor ($hi -shl 8)
  if ($u -ge 32768) { return $u - 65536 }
  return $u
}

function Read-UInt16LE([byte[]]$bytes, [ref]$idx) {
  $lo = [int]$bytes[$idx.Value]
  $hi = [int]$bytes[$idx.Value + 1]
  $idx.Value += 2
  return $lo -bor ($hi -shl 8)
}

$files = Get-ChildItem -Path $svgDir -Filter '*.svg' | Sort-Object BaseName
if ($files.Count -eq 0) {
  throw "No SVG files found in $svgDir"
}

$entries = New-Object System.Collections.Generic.List[object]
$totalRawBytes = 0
$seenIds = @{}

foreach ($f in $files) {
  $svgName = $f.BaseName
  $dartId = To-CamelCase $svgName
  if ($seenIds.ContainsKey($dartId)) {
    throw "Duplicate Dart enum id '$dartId' for '$svgName' and '$($seenIds[$dartId])'"
  }
  $seenIds[$dartId] = $svgName

  $raw = [System.IO.File]::ReadAllText($f.FullName)
  if ($raw -notmatch 'viewBox="0 0 48 48"') {
    throw "Unexpected viewBox in $($f.Name)"
  }

  foreach ($tm in [regex]::Matches($raw, '<([a-zA-Z0-9:_-]+)')) {
    $tag = $tm.Groups[1].Value
    if ($tag -notin @('svg', 'path', 'circle')) {
      throw "Unsupported tag <$tag> in $($f.Name)"
    }
  }

  $layers = New-Object System.Collections.Generic.List[object]
  foreach ($pm in [regex]::Matches($raw, '<path[^>]*d="([^"]+)"')) {
    $d = $pm.Groups[1].Value
    foreach ($cm in [regex]::Matches($d, '[A-Za-z]')) {
      if ($cm.Value -notin @('M', 'L', 'Z')) {
        throw "Unsupported SVG path command '$($cm.Value)' in $($f.Name)"
      }
    }
    $subPaths = New-Object System.Collections.Generic.List[object]
    $subChunks = $d -split '(?=M)' | Where-Object { $_.Trim().Length -gt 0 }
    foreach ($chunk in $subChunks) {
      $nums = [regex]::Matches($chunk, '-?\d+(?:\.\d+)?') | ForEach-Object { [int][Math]::Round([double]$_.Value * 10.0) }
      if ($nums.Count -lt 4 -or ($nums.Count % 2) -ne 0) {
        throw "Invalid coordinate count ($($nums.Count)) in $($f.Name)"
      }
      $pts = New-Object System.Collections.Generic.List[int[]]
      for ($i = 0; $i -lt $nums.Count; $i += 2) {
        $pts.Add(@([int]$nums[$i], [int]$nums[$i + 1]))
      }
      $subPaths.Add($pts)
    }
    if ($subPaths.Count -gt 255) { throw "Too many sub-paths ($($subPaths.Count)) in $($f.Name)" }
    if ($subPaths.Count -gt 0) {
      $layers.Add($subPaths)
    }
  }

  $circles = New-Object System.Collections.Generic.List[int[]]
  foreach ($cm in [regex]::Matches($raw, '<circle([^>]+)/>')) {
    $attrs = $cm.Groups[1].Value
    if ($attrs -notmatch 'cx="(-?\d+(?:\.\d+)?)"') { throw "Missing cx in $($f.Name)" }
    $cx = [int][Math]::Round([double]$Matches[1] * 10.0)
    if ($attrs -notmatch 'cy="(-?\d+(?:\.\d+)?)"') { throw "Missing cy in $($f.Name)" }
    $cy = [int][Math]::Round([double]$Matches[1] * 10.0)
    if ($attrs -notmatch 'r="(-?\d+(?:\.\d+)?)"') { throw "Missing r in $($f.Name)" }
    $r = [int][Math]::Round([double]$Matches[1] * 10.0)
    $circles.Add(@($cx, $cy, $r))
  }

  if ($layers.Count -gt 255) { throw "Too many layers ($($layers.Count)) in $($f.Name)" }
  if ($circles.Count -gt 255) { throw "Too many circles ($($circles.Count)) in $($f.Name)" }

  $buf = New-Object System.Collections.Generic.List[byte]
  $buf.Add([byte]$layers.Count)
  $buf.Add([byte]$circles.Count)

  foreach ($layer in $layers) {
    $buf.Add([byte]$layer.Count)
    foreach ($pts in $layer) {
      Write-UInt16LE $buf $pts.Count
      $px = $pts[0][0]
      $py = $pts[0][1]
      Write-Int16LE $buf $px
      Write-Int16LE $buf $py
      for ($i = 1; $i -lt $pts.Count; $i++) {
        $nx = $pts[$i][0]
        $ny = $pts[$i][1]
        $dx = $nx - $px
        $dy = $ny - $py
        if ($dx -ge -127 -and $dx -le 127 -and $dy -ge -127 -and $dy -le 127) {
          $buf.Add([byte]($dx -band 0xFF))
          $buf.Add([byte]($dy -band 0xFF))
        } else {
          $buf.Add([byte]0x80)
          Write-Int16LE $buf $nx
          Write-Int16LE $buf $ny
        }
        $px = $nx
        $py = $ny
      }
    }
  }

  foreach ($c in $circles) {
    Write-Int16LE $buf $c[0]
    Write-Int16LE $buf $c[1]
    Write-UInt16LE $buf $c[2]
  }

  $bytes = $buf.ToArray()
  $b64 = [Convert]::ToBase64String($bytes)

  # Round-trip lossless verification (per-<path>-element layers preserved)
  $dec = [Convert]::FromBase64String($b64)
  $pos = 0
  $lCount = [int]$dec[$pos]; $pos++
  $cCount = [int]$dec[$pos]; $pos++
  if ($lCount -ne $layers.Count -or $cCount -ne $circles.Count) { throw "Header mismatch on $($f.Name)" }
  for ($l = 0; $l -lt $lCount; $l++) {
    $spCount = [int]$dec[$pos]; $pos++
    if ($spCount -ne $layers[$l].Count) { throw "Sub-path count mismatch in layer $l of $($f.Name)" }
    for ($p = 0; $p -lt $spCount; $p++) {
      $ptCount = Read-UInt16LE $dec ([ref]$pos)
      if ($ptCount -ne $layers[$l][$p].Count) { throw "Point count mismatch in layer $l sub-path $p of $($f.Name)" }
      $rx = Read-Int16LE $dec ([ref]$pos)
      $ry = Read-Int16LE $dec ([ref]$pos)
      if ($rx -ne $layers[$l][$p][0][0] -or $ry -ne $layers[$l][$p][0][1]) { throw "P0 mismatch in layer $l sub-path $p of $($f.Name)" }
      for ($i = 1; $i -lt $ptCount; $i++) {
        $b0 = [int]$dec[$pos]; $pos++
        if ($b0 -eq 0x80) {
          $rx = Read-Int16LE $dec ([ref]$pos)
          $ry = Read-Int16LE $dec ([ref]$pos)
        } else {
          $dx = if ($b0 -ge 128) { $b0 - 256 } else { $b0 }
          $b1 = [int]$dec[$pos]; $pos++
          $dy = if ($b1 -ge 128) { $b1 - 256 } else { $b1 }
          $rx += $dx
          $ry += $dy
        }
        if ($rx -ne $layers[$l][$p][$i][0] -or $ry -ne $layers[$l][$p][$i][1]) {
          throw "Vertex $i mismatch in layer $l sub-path $p of $($f.Name)"
        }
      }
    }
  }
  for ($ci = 0; $ci -lt $cCount; $ci++) {
    $rcx = Read-Int16LE $dec ([ref]$pos)
    $rcy = Read-Int16LE $dec ([ref]$pos)
    $rr = Read-UInt16LE $dec ([ref]$pos)
    if ($rcx -ne $circles[$ci][0] -or $rcy -ne $circles[$ci][1] -or $rr -ne $circles[$ci][2]) {
      throw "Circle $ci mismatch in $($f.Name)"
    }
  }
  if ($pos -ne $dec.Length) { throw "Trailing bytes in $($f.Name)" }

  $totalRawBytes += $bytes.Length
  $entries.Add([pscustomobject]@{ Id = $dartId; SvgName = $svgName; B64 = $b64 })
}

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('/// Canonical Kijiji hand-drawn "stift" (marker) icon vector registry.')
[void]$sb.AppendLine('///')
[void]$sb.AppendLine('/// Generated deterministically from `design/icons/svg-stift/*.svg` (48x48 grid,')
[void]$sb.AppendLine('/// `fill="currentColor"`, `fill-rule="nonzero"`, lossless 0.1px coordinate encoding).')
[void]$sb.AppendLine('/// Zero external dependencies (`dart:convert` + `dart:typed_data` + `dart:ui` only);')
[void]$sb.AppendLine('/// `DAG-03` & `NEG-19` compliant.')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('enum StiftIconId {')
for ($i = 0; $i -lt $entries.Count; $i++) {
  $e = $entries[$i]
  $sep = if ($i -eq $entries.Count - 1) { ';' } else { ',' }
  [void]$sb.AppendLine("  $($e.Id)('$($e.SvgName)', '$($e.B64)')$sep")
}
[void]$sb.AppendLine('')
[void]$sb.AppendLine('  const StiftIconId(this.svgName, this.encodedGeometry);')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('  /// Canonical kebab-case SVG basename (matching `design/icons/svg-stift/<svgName>.svg`).')
[void]$sb.AppendLine('  final String svgName;')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('  /// Lossless compact binary geometry payload (base64, 48x48 viewBox, 0.1px precision).')
[void]$sb.AppendLine('  final String encodedGeometry;')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('  static final Map<String, StiftIconId> _bySvgName = <String, StiftIconId>{')
[void]$sb.AppendLine('    for (final StiftIconId id in StiftIconId.values) id.svgName: id,')
[void]$sb.AppendLine('  };')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('  /// Looks up a canonical stift icon by its kebab-case SVG filename (without `.svg`).')
[void]$sb.AppendLine('  static StiftIconId? fromSvgName(String svgName) => _bySvgName[svgName];')
[void]$sb.AppendLine('}')

$outDir = Split-Path $OutFile -Parent
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($OutFile, $sb.ToString(), $utf8NoBom)

"flutter: $($entries.Count) icons ($totalRawBytes raw bytes) -> $OutFile"
