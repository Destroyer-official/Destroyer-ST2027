param(
    [Parameter(Mandatory)][ValidateSet('alpha','bravo')][string]$Station,
    [switch]$Pair,
    [switch]$IPv6,
    [switch]$IsolatedLink,
    [switch]$DeveloperSoftware,
    [switch]$RequireWindowsPlatform,
    [switch]$Preflight
)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
if (!$DeveloperSoftware) {
    $RequireWindowsPlatform = $true
    $env:P2P_PRODUCTION = '1'
    $env:SECURE_P2P_PRODUCTION = '1'
}

function Read-StationSetting([string]$Name) {
    $value = [Environment]::GetEnvironmentVariable("P2P_"+$Station.ToUpperInvariant()+"_"+$Name)
    if (!$Pair -and !$value) { $value = [Environment]::GetEnvironmentVariable("P2P_"+$Name) }
    if ($value -match '["\r\n]' -or $value -match '^\s*--') { throw "Invalid setting $Name" }
    if ($value) { return $value.Trim() }
}

function Assert-StationFile([string]$Path) {
    if (!$Path -or $Path -notmatch '^[A-Za-z]:\\' -or !(Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw 'Missing provisioned file or absolute path'
    }
    $item = Get-Item -Force -LiteralPath $Path
    while ($item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing redirected file' }
        if ($item.PSIsContainer) { $item = $item.Parent } else { $item = $item.Directory }
    }
}

function Read-EnrolledIdentity([IO.FileStream]$File, [string]$Digest) {
    if ($Digest -notmatch '\A[a-fA-F0-9]{96}\z' -or $File.Length -gt 5186) {
        throw 'Missing or invalid identity pin'
    }
    $sha = [Security.Cryptography.SHA384]::Create()
    try {
        $actual = [BitConverter]::ToString($sha.ComputeHash($File)).Replace('-', '')
    } finally { $sha.Dispose() }
    if ($actual -ne $Digest) { throw 'Unrecognized identity' }
    $File.Position = 0
    $reader = [IO.StreamReader]::new($File, [Text.Encoding]::ASCII, $false, 4096, $true)
    try {
        $identity = $reader.ReadToEnd()
        if ($identity -notmatch '\A[a-fA-F0-9]{5184}(?:\r?\n)?\z') {
            throw 'Invalid identity file'
        }
        return $identity.Trim()
    } finally { $reader.Dispose() }
}

$peerHandle = $null
$localHandle = $null
$stream = $null
$driver = $null
$pskHandle = $null
$credentialHandle = $null
$removedSettings = @{}
$pinInstalled = $false
try {
    # Reject plaintext PINs before removing station-specific settings.
    foreach ($name in @('P2P_HSM_PIN', 'P2P_ALPHA_HSM_PIN', 'P2P_BRAVO_HSM_PIN')) {
        if ([Environment]::GetEnvironmentVariable($name)) { throw 'Forbidden plaintext PIN' }
    }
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
    foreach ($path in @($psk, $peer, $local)) { Assert-StationFile $path }
    $pskHandle = [IO.File]::OpenRead($psk)
    if ($pskHandle.Length -lt 64 -or $pskHandle.Length -gt 66) { throw 'Invalid PSK file size' }
    if ($DeveloperSoftware) {
        foreach ($name in @('P2P_PRODUCTION','SECURE_P2P_PRODUCTION','P2P_TS_MODE',
                             'P2P_REQUIRE_HARDWARE','P2P_HARDWARE_STRICT')) {
            $setting = [Environment]::GetEnvironmentVariable($name)
            if ($setting -and $setting.Trim() -notmatch '^(0|false|no|off)$') { throw 'Strict policy active' }
        }
        foreach ($name in @('AUTH_PKCS11_LABEL','AUTH_PKCS11_ID','AUTH_TPM_SEALED','HSM_PIN_FILE',
                             'HSM_PIN','HSM_PUBLIC_KEY_FILE','PKCS11_MODULE','PKCS11_SHA384',
                             'LAB_MODE','ALLOW_UNLOCKED_MEM')) {
            if ((Read-StationSetting $name) -or [Environment]::GetEnvironmentVariable("P2P_"+$name)) {
                throw 'Conflicting hardware or lab configuration'
            }
        }
        if ($env:ST2027_LAB_MODE) { throw 'Conflicting lab configuration' }
        $seed = Read-StationSetting AUTH_SK_FILE
        Assert-StationFile $seed
        if ([IO.Path]::GetFullPath($seed) -eq [IO.Path]::GetFullPath($psk)) { throw 'Independent credentials required' }
        $credentialHandle = [IO.File]::OpenRead($seed)
        if ($credentialHandle.Length -lt 64 -or $credentialHandle.Length -gt 66) { throw 'Invalid seed file size' }
        $provider = @('--developer-session','--auth-sk-file',$seed)
        [Console]::Error.WriteLine('DEVELOPMENT ONLY. Software identity. No hardware custody.')
    } else {
        $pinPath = Read-StationSetting HSM_PIN_FILE
        Assert-StationFile $pinPath
        if ([IO.Path]::GetFullPath($pinPath) -eq [IO.Path]::GetFullPath($psk)) { throw 'Independent credentials required' }
        $credentialHandle = [IO.File]::OpenRead($pinPath)
        if (!$credentialHandle.Length) { throw 'Empty PIN file' }
        Assert-StationFile $env:P2P_PKCS11_MODULE
        if (!$label -or $env:P2P_HSM_PIN -or $env:P2P_PKCS11_SHA384 -notmatch '\A[a-fA-F0-9]{96}\z') {
            throw 'Missing hardware settings or forbidden PIN'
        }
        $driver = [IO.File]::OpenRead($env:P2P_PKCS11_MODULE)
        $sha = [Security.Cryptography.SHA384]::Create()
        try {
            $digest = [BitConverter]::ToString($sha.ComputeHash($driver)).Replace('-', '')
        } finally { $sha.Dispose() }
        if ($digest -ne $env:P2P_PKCS11_SHA384) { throw 'Driver identity not confirmed' }
        $provider = @('--production','--auth-pkcs11-label',$label)
    }
    # Hold read-sharing handles from enrollment verification through child exit.
    $peerHandle = [IO.File]::OpenRead($peer)
    $localHandle = [IO.File]::OpenRead($local)
    $peerIdentity = Read-EnrolledIdentity $peerHandle (Read-StationSetting PEER_AUTH_PK_SHA384)
    $localIdentity = Read-EnrolledIdentity $localHandle (Read-StationSetting AUTH_PK_SHA384)
    if ($peerIdentity -eq $localIdentity) { throw 'Station identities must be distinct' }

    $options = @('node','--require-cookie','--transport','stream','--zero-footprint',
                 '--require-mutual-auth','--psk-file',$psk,'--peer-auth-pk-file',$peer,
                 '--auth-pk-file',$local,'--callsign',$Station) + $provider
    if ($Station -eq 'alpha') {
        $endpoint = Read-StationSetting BIND_ENDPOINT
        $options += @('--role','responder','--bind')
    } else {
        $endpoint = Read-StationSetting PEER_ENDPOINT
        $options += @('--role','initiator','--to')
    }
    if ($IsolatedLink -and ($Pair -or $IPv6 -or !$endpoint)) {
        throw 'Isolated links require a single station and explicit IPv4 endpoint'
    }
    if (!$endpoint) {
        $endpoint = if ($IPv6) { '[::1]:9060' } else { '127.0.0.1:9060' }
    }
    # Match native SocketAddr syntax. Do not resolve names during preflight.
    if (!$endpoint -or $endpoint -notmatch '\A(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):([0-9]{1,5})\z') {
        throw 'Invalid station endpoint'
    }
    $ipText = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
    $port = [int]$Matches[3]
    $ip = $null
    if (![Net.IPAddress]::TryParse($ipText, [ref]$ip) -or $port -gt 65535) {
        throw 'Invalid station address or port'
    }
    if ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) {
        if ($Matches[1] -or $ip.ToString() -ne $ipText) { throw 'Invalid IPv4 address' }
    } elseif (!$Matches[1]) { throw 'Expected bracketed IPv6 address' }
    # An inherited address must never opt a station into network access.
    if ($IsolatedLink) {
        $octets = $ip.GetAddressBytes()
        if ($octets.Length -ne 4 -or $octets[0] -ne 169 -or $octets[1] -ne 254 -or
            $octets[2] -lt 1 -or $octets[2] -gt 254 -or $port -eq 0) {
            throw 'Expected an IPv4 link-local unicast endpoint on an isolated link'
        }
    } elseif ($ipText -cne '127.0.0.1' -and $ipText -cne '::1') {
        throw 'Only loopback endpoints are allowed by default'
    }
    if ($Station -eq 'bravo' -and $port -eq 0) { throw 'Peer port required' }
    $options += $endpoint
    # Both the diagnostic and node inherit this process environment. Resolve
    # station settings first, then remove both namespaces and redundant paths.
    foreach ($name in [Environment]::GetEnvironmentVariables().Keys) {
        if ($name -match '^P2P_(ALPHA_|BRAVO_|(AUTH_SK_FILE|PSK_FILE|HSM_PIN_FILE)$)') {
            $removedSettings[$name] = [Environment]::GetEnvironmentVariable($name)
            [Environment]::SetEnvironmentVariable($name, $null)
        }
    }
    if ($RequireWindowsPlatform) {
        & $binary windows-platform-check
        if ($LASTEXITCODE -ne 0) { throw 'Windows platform check failed' }
        $options += '--require-windows-platform'
    }
    if ($Preflight) { exit 0 }
    if (!$DeveloperSoftware) {
        $env:P2P_HSM_PIN_FILE = $pinPath
        $pinInstalled = $true
    }
    & $binary @options
    exit $LASTEXITCODE
} catch {
    [Console]::Error.WriteLine("Station $Station refused. Check release and identity digests, endpoint, provisioned files and hardware settings.")
    exit 2
} finally {
    if ($credentialHandle) { $credentialHandle.Dispose() }
    if ($pskHandle) { $pskHandle.Dispose() }
    if ($peerHandle) { $peerHandle.Dispose() }
    if ($localHandle) { $localHandle.Dispose() }
    if ($driver) { $driver.Dispose() }
    if ($stream) { $stream.Dispose() }
    if ($pinInstalled) { [Environment]::SetEnvironmentVariable('P2P_HSM_PIN_FILE', $null) }
    foreach ($name in $removedSettings.Keys) {
        [Environment]::SetEnvironmentVariable($name, $removedSettings[$name])
    }
}
