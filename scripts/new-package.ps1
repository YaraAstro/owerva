param([Parameter(Mandatory=$true)][string]$Path,
      [Parameter(Mandatory=$true)][string]$Name)
$ErrorActionPreference = 'Stop'
if (Test-Path $Path) { throw "Package already exists: $Path" }
New-Item -ItemType Directory -Path "$Path/src" -Force | Out-Null
$manifest = [ordered]@{
  name = $Name; version = '0.0.0'; private = $true; type = 'module'
  exports = @{'.' = @{types='./dist/index.d.ts'; default='./dist/index.js'}}
  scripts = @{build='tsc -p tsconfig.json'; typecheck='tsc -p tsconfig.json --noEmit'}
}
$manifest | ConvertTo-Json -Depth 6 | Set-Content "$Path/package.json" -Encoding utf8
$relative = ('../' * (($Path -split '/').Count)) + 'tsconfig.base.json'
@{extends=$relative; compilerOptions=@{rootDir='src'; outDir='dist'}; include=@('src/**/*.ts')} |
  ConvertTo-Json -Depth 5 | Set-Content "$Path/tsconfig.json" -Encoding utf8
'export {};' | Set-Content "$Path/src/index.ts" -Encoding utf8
