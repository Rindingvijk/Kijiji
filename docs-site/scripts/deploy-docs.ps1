<#
.SYNOPSIS
  Syncs docs from Rust source, builds Starlight + llms mirrors, verifies Caddy CSP hashes,
  and atomically deploys docs-site/dist/ over SSH/SCP.
.DESCRIPTION
  Reads DEPLOY_HOST, DEPLOY_USER, DEPLOY_PORT, DEPLOY_SSH_KEY, DEPLOY_BASE_DIR,
  and DEPLOY_KEEP_RELEASES from gitignored docs-site/.env.deploy (or matching env vars).
#>

param(
  [switch]$SkipBuild,
  [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$DocsRoot = Split-Path -Parent $PSScriptRoot
$RepoRoot = Split-Path -Parent $DocsRoot
Set-Location $RepoRoot

$Cfg = @{}
$EnvFile = Join-Path $DocsRoot '.env.deploy'
if (Test-Path $EnvFile) {
  foreach ($rawLine in (Get-Content $EnvFile)) {
    $line = $rawLine.Trim()
    if (-not $line -or $line.StartsWith('#')) { continue }
    $eqIdx = $line.IndexOf('=')
    if ($eqIdx -lt 1) { continue }
    $k = $line.Substring(0, $eqIdx).Trim()
    $v = $line.Substring($eqIdx + 1).Trim().Trim('"').Trim("'")
    $Cfg[$k] = $v
  }
}

function Get-CfgVal($name, $defaultVal = '') {
  if ($Cfg.ContainsKey($name) -and $Cfg[$name]) { return $Cfg[$name] }
  $envVal = [Environment]::GetEnvironmentVariable($name)
  if ($envVal) { return $envVal }
  return $defaultVal
}

$DeployHost    = Get-CfgVal 'DEPLOY_HOST'
$DeployUser    = Get-CfgVal 'DEPLOY_USER'
$DeployPort    = Get-CfgVal 'DEPLOY_PORT' '22'
$DeployKey     = Get-CfgVal 'DEPLOY_SSH_KEY' (Join-Path $env:USERPROFILE '.ssh\kijiji_hostnet_ed25519')
$RemoteBaseDir = Get-CfgVal 'DEPLOY_BASE_DIR' '/srv/kijiji/docs-site'
$KeepReleases  = [int](Get-CfgVal 'DEPLOY_KEEP_RELEASES' '5')

foreach ($pair in @(@('DEPLOY_HOST', $DeployHost), @('DEPLOY_USER', $DeployUser))) {
  if (-not $pair[1]) {
    Write-Error "Missing $($pair[0]). Configure it in docs-site/.env.deploy or as an environment variable."
    exit 1
  }
}

if (-not $RemoteBaseDir -or $RemoteBaseDir -eq '/' -or $RemoteBaseDir.Length -lt 5) {
  Write-Error "Refusing unsafe DEPLOY_BASE_DIR: '$RemoteBaseDir'"
  exit 1
}

if (-not (Test-Path $DeployKey)) {
  Write-Error "SSH private key not found at: $DeployKey"
  exit 1
}

Write-Host "`n=== Kijiji Docs Atomic Deploy -> ${DeployUser}@${DeployHost}:${DeployPort} (${RemoteBaseDir}) ===`n"

if (-not $SkipBuild) {
  Write-Host "[1/4] Syncing from code, typechecking, building Starlight + llms mirrors, and checking CSP..."
  node docs-site/scripts/sync-from-code.mjs
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  npm --prefix docs-site run check
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  npm --prefix docs-site run build
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  node docs-site/scripts/check-csp-hashes.mjs
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
  Write-Host "[1/4] Skipping build (-SkipBuild), checking CSP hashes..."
  node docs-site/scripts/check-csp-hashes.mjs
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$DistDir = Join-Path $DocsRoot 'dist'
if (-not (Test-Path (Join-Path $DistDir 'index.html'))) {
  Write-Error "docs-site/dist/index.html missing. Aborting."
  exit 1
}

$ShortSha = (git rev-parse --short HEAD 2>$null)
if (-not $ShortSha) { $ShortSha = 'local' }
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$ReleaseName = "${Stamp}-${ShortSha}"
$LocalTar = Join-Path $env:TEMP "kijiji-docs-$Stamp.tar.gz"
$RemoteTar = "/tmp/kijiji-docs-$Stamp.tar.gz"

Write-Host "[2/4] Packing docs-site/dist/ -> $LocalTar ..."
tar -czf $LocalTar -C $DistDir .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$SizeKB = [Math]::Round((Get-Item $LocalTar).Length / 1KB, 1)
Write-Host "      Archive size: $SizeKB KB (release: $ReleaseName)"

if ($DryRun) {
  Write-Host "[DRY RUN] Would deploy release '$ReleaseName' to $RemoteBaseDir."
  Remove-Item $LocalTar -Force -ErrorAction SilentlyContinue
  exit 0
}

$SshOpts = @(
  '-i', $DeployKey,
  '-o', 'BatchMode=yes',
  '-o', 'StrictHostKeyChecking=accept-new',
  '-o', 'ConnectTimeout=15'
)

try {
  Write-Host "[3/4] Uploading archive via SCP..."
  & scp @SshOpts -P $DeployPort $LocalTar "${DeployUser}@${DeployHost}:${RemoteTar}"
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

  Write-Host "[4/4] Extracting release and flipping $RemoteBaseDir/dist symlink atomically..."
  $TailStart = $KeepReleases + 1
  $RemoteScriptTemplate = @'
set -eu
REL_DIR='__BASE__/releases/__RELEASE__'
mkdir -p "$REL_DIR"
tar -xzf '__TAR__' -C "$REL_DIR"
chmod -R a+rX "$REL_DIR"
test -f "$REL_DIR/index.html"
test -f "$REL_DIR/llms.txt"
ln -sfn "releases/__RELEASE__" '__BASE__/dist.next'
mv -Tf '__BASE__/dist.next' '__BASE__/dist'
rm -f '__TAR__' /tmp/kijiji-docs-*.tar.gz
cd '__BASE__/releases'
ls -1dt 20* 2>/dev/null | tail -n +__TAIL__ | xargs -r rm -rf --
echo "ACTIVE_DOCS_RELEASE=$(readlink '__BASE__/dist')"
'@

  $RemoteScript = $RemoteScriptTemplate.
    Replace('__BASE__', $RemoteBaseDir).
    Replace('__RELEASE__', $ReleaseName).
    Replace('__TAR__', $RemoteTar).
    Replace('__TAIL__', [string]$TailStart)

  $RemoteScriptB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($RemoteScript.Replace("`r`n", "`n")))
  & ssh @SshOpts -p $DeployPort "${DeployUser}@${DeployHost}" "echo '$RemoteScriptB64' | base64 -d | sh -s"
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

  Write-Host "`nDocs deploy succeeded! Live at https://docs.getkijiji.com/`n"
} finally {
  Remove-Item $LocalTar -Force -ErrorAction SilentlyContinue
}
