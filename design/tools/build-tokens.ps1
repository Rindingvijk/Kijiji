<#
  Kijiji Design Tokens -- deterministic CSS generator & Flutter theme drift checker.
  Reads ../tokens.json, validates aliases (and bidirectional Flutter theme.dart drift
  when -CheckThemeDrift is set) BEFORE writing ../tokens.css (UTF-8 no BOM).

  Usage:
    powershell -ExecutionPolicy Bypass -File design/tools/build-tokens.ps1
    powershell -ExecutionPolicy Bypass -File design/tools/build-tokens.ps1 -CheckThemeDrift
#>
param([switch]$CheckThemeDrift)
$ErrorActionPreference = 'Stop'

$designDir = Split-Path $PSScriptRoot -Parent
$repoRoot  = Split-Path $designDir -Parent
$jsonPath  = Join-Path $designDir 'tokens.json'
$cssPath   = Join-Path $designDir 'tokens.css'
$tokens    = Get-Content $jsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
$inv       = [System.Globalization.CultureInfo]::InvariantCulture

function To-Kebab([string]$name) {
  return [regex]::Replace($name, '([a-z0-9])([A-Z])', '$1-$2').ToLowerInvariant()
}

$colorProps = @($tokens.colors.PSObject.Properties)
$tokenMap = @{}
foreach ($p in $colorProps) { $tokenMap[$p.Name] = ([string]$p.Value).ToUpperInvariant() }

$aliases = [ordered]@{
  espresso   = 'surfaceEspresso'
  paper      = 'surfacePaper'
  mustard    = 'brandMustard'
  'sun-gold' = 'surfaceSunGold'
  bitcoin    = 'accentBitcoin'
  cappuccino = 'surfaceCappuccino'
  ink        = 'inkPrimary'
}
foreach ($k in $aliases.Keys) {
  $target = $aliases[$k]
  if (-not $tokenMap.ContainsKey($target)) {
    throw "Invalid CSS alias '--kijiji-$k': target color '$target' does not exist in design/tokens.json"
  }
}

$driftReport = $null
if ($CheckThemeDrift) {
  $themePath = Join-Path $repoRoot 'apps\client_flutter\lib\presentation\theme.dart'
  if (-not (Test-Path $themePath)) { throw "Missing Flutter theme file: $themePath" }
  $themeSrc = [System.IO.File]::ReadAllText($themePath)
  $blockMatch = [regex]::Match($themeSrc, '(?s)class KijijiTokens\s*\{(.*?)\n\}')
  if (-not $blockMatch.Success) { throw 'Could not locate class KijijiTokens in theme.dart' }
  $kijijiBlock = $blockMatch.Groups[1].Value

  $drifts = New-Object System.Collections.Generic.List[string]
  $dartColors = @{}
  foreach ($m in [regex]::Matches($kijijiBlock, 'static const Color (\w+)\s*=\s*Color\(0xFF([0-9A-Fa-f]{6})\);')) {
    $name = $m.Groups[1].Value
    $hex  = '#' + $m.Groups[2].Value.ToUpperInvariant()
    $dartColors[$name] = $hex
    if (-not $tokenMap.ContainsKey($name)) {
      $drifts.Add("Missing in tokens.json: $name ($hex)")
    } elseif ($tokenMap[$name] -ne $hex) {
      $drifts.Add("Color drift for ${name}: tokens.json=$($tokenMap[$name]) vs theme.dart=$hex")
    }
  }
  if ($dartColors.Count -eq 0) { throw 'No KijijiTokens Color constants matched in theme.dart' }

  foreach ($p in $colorProps) {
    if (-not $dartColors.ContainsKey($p.Name)) {
      $drifts.Add("Missing in theme.dart (KijijiTokens): $($p.Name) ($($tokenMap[$p.Name]))")
    }
  }

  foreach ($pair in @(@('cardRadius', 'card'), @('sheetTopRadius', 'sheetTop'))) {
    $rm = [regex]::Match($kijijiBlock, "static const double $($pair[0])\s*=\s*(\d+(?:\.\d+)?);")
    if (-not $rm.Success) { $drifts.Add("Missing radius $($pair[0]) in theme.dart"); continue }
    $dartVal = [double]::Parse($rm.Groups[1].Value, $inv)
    $jsonRaw = [string]$tokens.radii."$($pair[1])"
    $jm = [regex]::Match($jsonRaw, '^(\d+(?:\.\d+)?)px$')
    if (-not $jm.Success) { $drifts.Add("Invalid radius syntax in tokens.json for $($pair[1]): $jsonRaw"); continue }
    $jsonVal = [double]::Parse($jm.Groups[1].Value, $inv)
    if ([math]::Abs($dartVal - $jsonVal) -gt 1e-9) {
      $drifts.Add("Radius drift for $($pair[0]): tokens.json=$jsonRaw vs theme.dart=${dartVal}px")
    }
  }

  if ($drifts.Count -gt 0) { throw ("Theme drift detected:`n - " + ($drifts -join "`n - ")) }
  $driftReport = "theme-drift: 0 mismatches ($($dartColors.Count) colors + 2 radii verified bidirectionally against theme.dart)"
}

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("/* Kijiji Design Tokens v$($tokens.meta.version) -- generated from design/tokens.json via design/tools/build-tokens.ps1 */")
$lines.Add('/* Do not edit by hand; update design/tokens.json and re-run design/tools/build-tokens.ps1. */')
$lines.Add(':root {')
$lines.Add('  /* Canonical Surface, Brand, Status & Ink Colors */')
foreach ($p in $colorProps) {
  $lines.Add("  --kijiji-color-$(To-Kebab $p.Name): $($p.Value);")
}
$lines.Add('')
$lines.Add('  /* Short Semantic Aliases */')
foreach ($k in $aliases.Keys) {
  $lines.Add("  --kijiji-${k}: var(--kijiji-color-$(To-Kebab $aliases[$k]));")
}
$lines.Add('')
$lines.Add('  /* Border Radii */')
foreach ($p in @($tokens.radii.PSObject.Properties)) {
  $lines.Add("  --kijiji-radius-$(To-Kebab $p.Name): $($p.Value);")
}
$lines.Add('')
$lines.Add('  /* Borderless Warm Elevation Shadows */')
foreach ($p in @($tokens.shadows.PSObject.Properties)) {
  $lines.Add("  --kijiji-shadow-$(To-Kebab $p.Name): $($p.Value);")
}
$lines.Add('')
$lines.Add('  /* Typography & Accessibility Geometry */')
$lines.Add("  --kijiji-font-family: $($tokens.typography.fontFamily);")
$lines.Add("  --kijiji-font-feature-settings: $($tokens.typography.fontFeatureSettings);")
$lines.Add("  --kijiji-font-min-touch-target: $($tokens.typography.minTouchTargetPx)px;")
$lines.Add('}')

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($cssPath, (($lines -join "`n") + "`n"), $utf8NoBom)
Write-Output "tokens: $($colorProps.Count) colors -> $cssPath"
if ($driftReport) { Write-Output $driftReport }
