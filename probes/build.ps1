param(
    [string]$SdkPath = $env:BB_SDK_HOME,
    [string]$JdkPath = $env:JAVA_HOME,
    [string]$OutputDir = (Join-Path $PSScriptRoot 'dist'),
    [string]$Name = 'ProbeSuite'
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
if (!$SdkPath) {
    $SdkPath = Join-Path (Split-Path $repoRoot -Parent) 'tools/blackberry/plugins/net.rim.ejde.componentpack7.1.0_7.1.0.10/components'
}
if (!$JdkPath) {
    $JdkPath = Join-Path (Split-Path $repoRoot -Parent) 'tools/jdk6'
}
$rapc = Join-Path $SdkPath 'bin/rapc.exe'
$javac = Join-Path $JdkPath 'bin/javac.exe'
$jar = Join-Path $JdkPath 'bin/jar.exe'
foreach ($tool in @($rapc, $javac, $jar)) {
    if (!(Test-Path $tool)) { throw "Required tool not found: $tool" }
}
$env:JAVA_HOME = $JdkPath
$env:PATH = (Join-Path $JdkPath 'bin') + ';' + $env:PATH

$name = $Name
if (Test-Path $OutputDir) {
    Get-ChildItem -Path $OutputDir -Filter "$name*" -File | Remove-Item -Force
    foreach ($generatedDir in @('internal-sdk', 'stub-classes')) {
        $path = Join-Path $OutputDir $generatedDir
        if (Test-Path $path) { Remove-Item $path -Recurse -Force }
    }
}

$internalSdk = Join-Path $OutputDir 'internal-sdk/net_rim_api.jar'
$stubClasses = Join-Path $OutputDir 'stub-classes'
New-Item -ItemType Directory -Force $OutputDir, (Split-Path $internalSdk -Parent), $stubClasses | Out-Null
Copy-Item (Join-Path $SdkPath 'lib/net_rim_api.jar') $internalSdk -Force
$stubRoot = Join-Path $PSScriptRoot 'stubs'
& $javac -d $stubClasses (Join-Path $stubRoot 'net/rim/vm/MemStats.java') (Join-Path $stubRoot 'net/rim/vm/Memory.java')
if ($LASTEXITCODE -ne 0) { throw 'Stub compilation failed' }
& $jar uf $internalSdk -C $stubClasses .
if ($LASTEXITCODE -ne 0) { throw 'SDK stub update failed' }

$jad = @(
    "MIDlet-Name: $name",
    'MIDlet-Version: 1.0.0',
    'MIDlet-Vendor: bb9900-unlock',
    "MIDlet-Jar-URL: $name.jar",
    'MIDlet-Jar-Size: 0',
    "MIDlet-1: $name,,ProbeSuiteLauncher",
    'MIDlet-Icon: ProbeSuite.png',
    'MicroEdition-Profile: MIDP-2.0',
    'MicroEdition-Configuration: CLDC-1.1'
)
Set-Content (Join-Path $OutputDir "$name.jad") $jad -Encoding ASCII
Copy-Item (Join-Path $PSScriptRoot 'assets/ProbeSuite.png') (Join-Path $OutputDir 'ProbeSuite.png') -Force
Push-Location $OutputDir
try {
    & $rapc -quiet "import=$internalSdk" "codename=$name" -midlet "jad=$name.jad" (Join-Path $PSScriptRoot 'ProbeSuite.java') (Join-Path $PSScriptRoot 'ProbeSuiteLauncher.java') *> "$name-build.log"
    if ($LASTEXITCODE -ne 0) {
        if (Test-Path "$name-build.log") { Get-Content "$name-build.log" }
        throw 'RAPC compilation failed; see probes/dist/ProbeSuite-build.log'
    }
} finally {
    Pop-Location
}

$codPath = Join-Path $OutputDir "$name.cod"
$cod = [IO.File]::ReadAllBytes($codPath)
if ($cod.Length -lt 4 -or $cod[0] -ne 0xde -or $cod[1] -ne 0xc0) {
    throw 'Invalid COD output'
}
Write-Output "Built $codPath ($($cod.Length) bytes)"
