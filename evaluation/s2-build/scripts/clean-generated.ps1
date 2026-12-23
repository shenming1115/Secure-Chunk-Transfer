Remove-Item -Force sample.bin, received.bin, transfer-manifest.json -ErrorAction SilentlyContinue

if (Get-Command docker -ErrorAction SilentlyContinue) {
    docker stop nats-dev
}
