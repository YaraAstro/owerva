param()

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Set-Location -LiteralPath $repoRoot

pnpm build
if ($LASTEXITCODE -ne 0) { throw 'Workspace build failed' }

$bundle = Join-Path $repoRoot 'infrastructure/docker/bundles/egress-broker/dist'
foreach ($file in @('index.js', 'fetch-gate.js', 'main.js',
    'active-reverse-proxy.js', 'active-proxy-main.js')) {
  Copy-Item -LiteralPath (Join-Path $repoRoot "workers/egress-broker/dist/$file") `
    -Destination (Join-Path $bundle $file) -Force
}

podman build --pull=never -f infrastructure/docker/egress-broker.Containerfile `
  -t owerva-egress-broker:local .
if ($LASTEXITCODE -ne 0) { throw 'Egress broker image build failed' }

podman build --pull=never -f infrastructure/docker/zap-active-proxy.Containerfile `
  -t owerva-zap-active-proxy:local .
if ($LASTEXITCODE -ne 0) { throw 'Active proxy image build failed' }

Write-Output 'T31 active broker and proxy images built locally.'
