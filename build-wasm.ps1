$ErrorActionPreference = 'Stop'

$localEmsdk = Join-Path $PSScriptRoot 'tools\emsdk'
$localEmcc = Join-Path $localEmsdk 'upstream\emscripten\emcc.exe'
if (Test-Path -LiteralPath $localEmcc) {
    $node = Get-ChildItem -LiteralPath (Join-Path $localEmsdk 'node') -Filter node.exe -File -Recurse | Select-Object -First 1
    $python = Get-ChildItem -LiteralPath (Join-Path $localEmsdk 'python') -Filter python.exe -File -Recurse | Select-Object -First 1
    $env:EMSDK = $localEmsdk
    if ($node) { $env:EMSDK_NODE = $node.FullName }
    if ($python) { $env:EMSDK_PYTHON = $python.FullName }
    $env:PATH = "$localEmsdk;$(Join-Path $localEmsdk 'upstream\emscripten');$env:PATH"
    $emcc = Get-Command $localEmcc
}
else {
    $emcc = Get-Command emcc -ErrorAction SilentlyContinue
}
if (-not $emcc) {
    throw 'Emscripten is not on PATH. Install and activate emsdk, then run this script again.'
}

$source = Join-Path $PSScriptRoot 'crypto\qr_aes_crypto.c'
$output = Join-Path $PSScriptRoot 'qr_aes_wasm.mjs'
$exports = "-sEXPORTED_FUNCTIONS=['_alloc','_dealloc','_run','_output_length','_free_output','_wipe']"
$runtimeExports = '-sEXPORTED_RUNTIME_METHODS=HEAPU8'

& $emcc.Source $source -O3 -sALLOW_MEMORY_GROWTH=1 -sSTACK_SIZE=1048576 -sMODULARIZE=1 -sEXPORT_ES6=1 '-sENVIRONMENT=web,worker' $exports $runtimeExports -o $output
if ($LASTEXITCODE -ne 0) { throw "Emscripten build failed with exit code $LASTEXITCODE." }

Write-Host "Built $output and its .wasm module."
