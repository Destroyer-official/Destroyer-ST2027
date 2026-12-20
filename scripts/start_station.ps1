param(
    [Parameter(Mandatory)][ValidateSet('alpha','bravo')][string]$Station,
    [switch]$Pair,
    [switch]$IPv6,
    [switch]$Preflight
)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
$env:P2P_PRODUCTION = '1'
$env:SECURE_P2P_PRODUCTION = '1'

function Read-StationSetting([string]$Name) {
    $value = [Environment]::GetEnvironmentVariable("P2P_"+$Station.ToUpperInvariant()+"_"+$Name)
    if (!$Pair -and !$value) { $value = [Environment]::GetEnvironmentVariable("P2P_"+$Name) }
    if ($value -match '["\r\n]' -or $value -match '^\s*--') { throw "Invalid setting $Name" }
    if ($value) { return $value.Trim() }
}

function Assert-StationFile([string]$Path) {
    if (!$Path -or ![IO.Path]::IsPathRooted($Path) -or !(Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw 'Missing provisioned file or absolute path'
    }
    if ((Get-Item -LiteralPath $Path).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Refusing redirected file'
    }
}

$stream = $null
try {
    $binary = Join-Path $PWD 'rust_data_plane\target\release\secure-transmit.exe'
    Assert-StationFile $binary
    $expected = $env:P2P_NATIVE_SHA384
    if ($expected -notmatch '\A[a-fA-F0-9]{96}\z') { throw 'Release digest required' }
    # Keep a read-only sharing handle open through process exit.
    $stream = [IO.File]::OpenRead($binary)
    $sha = [Security.Cryptography.SHA384]::Create()
    try {
        $actual = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '')
    } finally {
        $sha.Dispose()
    }
    if ($actual -ne $expected) { throw 'Release identity not confirmed' }

    $psk = Read-StationSetting PSK_FILE
    $peer = Read-StationSetting PEER_AUTH_PK_FILE
    $local = Read-StationSetting AUTH_PK_FILE
    $label = Read-StationSetting AUTH_PKCS11_LABEL
    $env:P2P_HSM_PIN_FILE = Read-StationSetting HSM_PIN_FILE
    foreach ($path in @($psk, $peer, $local, $env:P2P_HSM_PIN_FILE, $env:P2P_PKCS11_MODULE)) {
        Assert-StationFile $path
    }
    if (!$label -or $env:P2P_HSM_PIN -or $env:P2P_PKCS11_SHA384 -notmatch '\A[a-fA-F0-9]{96}\z') {
        throw 'Missing hardware settings or forbidden PIN'
    }
    foreach ($path in @($peer, $local)) {
        if ((Get-Item -LiteralPath $path).Length -gt 5186 -or
            [IO.File]::ReadAllText($path).Trim() -notmatch '\A[a-fA-F0-9]{5184}\z') {
            throw 'Invalid identity file'
        }
    }
    if ([IO.File]::ReadAllText($peer).Trim() -eq [IO.File]::ReadAllText($local).Trim()) {
        throw 'Station identities must be distinct'
    }

    $options = @('node','--production','--transport','stream','--zero-footprint',
                 '--require-mutual-auth','--psk-file',$psk,'--peer-auth-pk-file',$peer,
                 '--auth-pkcs11-label',$label,'--auth-pk-file',$local,'--callsign',$Station)
    if ($Station -eq 'alpha') {
        $endpoint = Read-StationSetting BIND_ENDPOINT
        $options += @('--role','responder','--bind')
    } else {
        $endpoint = Read-StationSetting PEER_ENDPOINT
        $options += @('--role','initiator','--to')
    }
    if (!$endpoint -and $Pair) {
        $endpoint = if ($IPv6) { '[::1]:9060' } else { '127.0.0.1:9060' }
    }
    if (!$endpoint) { throw 'Missing station endpoint' }
    $options += $endpoint
    if ($Preflight) { exit 0 }
    & $binary @options
    exit $LASTEXITCODE
} catch {
    [Console]::Error.WriteLine("Station $Station refused. Check release digest, endpoint, provisioned files and hardware settings.")
    exit 2
} finally {
    if ($stream) { $stream.Dispose() }
}
