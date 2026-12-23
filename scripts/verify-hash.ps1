param(
    [string]$Source = "sample.bin",
    [string]$Received = "received.bin"
)

$sourceHash = Get-FileHash $Source -Algorithm SHA256
$receivedHash = Get-FileHash $Received -Algorithm SHA256

$sourceHash
$receivedHash

if ($sourceHash.Hash -ne $receivedHash.Hash) {
    Write-Error "Hash mismatch: $Source and $Received differ"
    exit 1
}

Write-Host "Hashes match."
