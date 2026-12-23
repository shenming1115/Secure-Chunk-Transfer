param([string[]]$AgentIds=@("agent-a","agent-b","coordinator"),[string]$OutDir="certs",[string]$ServerName="transfer.local")
$ErrorActionPreference="Stop"
if(-not(Get-Command openssl -ErrorAction SilentlyContinue)){throw "openssl is required"}
New-Item -ItemType Directory -Force $OutDir|Out-Null
& openssl req -x509 -newkey rsa:3072 -nodes -days 30 -subj "/CN=Secure Transfer Lab CA" -keyout "$OutDir/ca.key" -out "$OutDir/ca.crt"
& openssl req -newkey rsa:3072 -nodes -subj "/CN=$ServerName" -keyout "$OutDir/server.key" -out "$OutDir/server.csr"
Set-Content "$OutDir/server.ext" "subjectAltName=DNS:$ServerName,DNS:localhost,IP:127.0.0.1`nextendedKeyUsage=serverAuth"
& openssl x509 -req -in "$OutDir/server.csr" -CA "$OutDir/ca.crt" -CAkey "$OutDir/ca.key" -CAcreateserial -days 30 -extfile "$OutDir/server.ext" -out "$OutDir/server.crt"
Set-Content "$OutDir/client.ext" "extendedKeyUsage=clientAuth"
foreach($id in $AgentIds){& openssl req -newkey rsa:3072 -nodes -subj "/CN=$id" -keyout "$OutDir/$id.key" -out "$OutDir/$id.csr";& openssl x509 -req -in "$OutDir/$id.csr" -CA "$OutDir/ca.crt" -CAkey "$OutDir/ca.key" -CAcreateserial -days 30 -extfile "$OutDir/client.ext" -out "$OutDir/$id.crt"}
Write-Host "Lab-only certificates created in $OutDir"
