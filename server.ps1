# Zero-dependency Login & Logout Backend Server for Windows PowerShell 5.1 (.NET Framework 4.8+)
# Stores user credentials securely in data/users.json using salted PBKDF2-SHA256 hashes.
# Stores active sessions in data/sessions.json using SHA-256 token hashes.

param(
    [int]$Port = 3000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Ensure UTF-8 encoding for I/O
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# Directory paths
$RootDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$PublicDir = [System.IO.Path]::GetFullPath((Join-Path $RootDir 'public'))
$DataDir   = [System.IO.Path]::GetFullPath((Join-Path $RootDir 'data'))
$UsersFile = Join-Path $DataDir 'users.json'
$SessionsFile = Join-Path $DataDir 'sessions.json'

# Security constants
$Pbkdf2Iterations   = 100000
$SaltLength          = 16
$HashLength          = 32
$SessionTokenLength  = 32
$MaxBodyBytes       = 65536
$CookieName         = 'auth_session'
$DefaultSessionHours = 24
$RememberSessionDays = 7
$MaxHistoryEntries  = 15

# Ensure data directory and JSON files exist
if (-not (Test-Path -LiteralPath $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
}

function Write-JsonFileAtomic {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Data
    )
    $json = ConvertTo-Json -InputObject $Data -Depth 10
    $tempPath = "$Path.tmp.$([Guid]::NewGuid().ToString('N'))"
    [System.IO.File]::WriteAllText($tempPath, $json, $Utf8NoBom)
    if (Test-Path -LiteralPath $Path) {
        [System.IO.File]::Copy($tempPath, $Path, $true)
        Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
    } else {
        Move-Item -LiteralPath $tempPath -Destination $Path -Force
    }
}

function Read-JsonStore {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Key
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        $initial = [ordered]@{ $Key = @() }
        Write-JsonFileAtomic -Path $Path -Data $initial
        return @()
    }
    $raw = [System.IO.File]::ReadAllText($Path, $Utf8NoBom)
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return @()
    }
    $parsed = ConvertFrom-Json -InputObject $raw
    $prop = $parsed.PSObject.Properties[$Key]
    if ($null -eq $prop -or $null -eq $prop.Value) {
        return @()
    }
    return @($prop.Value)
}

function Save-Users {
    param([array]$Users)
    Write-JsonFileAtomic -Path $UsersFile -Data ([ordered]@{ users = @($Users) })
}

function Save-Sessions {
    param([array]$Sessions)
    Write-JsonFileAtomic -Path $SessionsFile -Data ([ordered]@{ sessions = @($Sessions) })
}

# Initialize stores on startup
$null = Read-JsonStore -Path $UsersFile -Key 'users'
$null = Read-JsonStore -Path $SessionsFile -Key 'sessions'

# --- Cryptography helpers ---

function Get-RandomBytes {
    param([int]$Length)
    $bytes = New-Object byte[] $Length
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ,$bytes
}

function Get-PasswordHashBase64 {
    param(
        [Parameter(Mandatory)][string]$Password,
        [Parameter(Mandatory)][byte[]]$Salt,
        [int]$Iterations = $Pbkdf2Iterations
    )
    $pbkdf2 = New-Object System.Security.Cryptography.Rfc2898DeriveBytes(
        $Password,
        $Salt,
        $Iterations,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256
    )
    try {
        $derived = $pbkdf2.GetBytes($HashLength)
        return [Convert]::ToBase64String($derived)
    } finally {
        $pbkdf2.Dispose()
    }
}

function Test-ConstantTimeEquals {
    param(
        [Parameter(Mandatory)][byte[]]$A,
        [Parameter(Mandatory)][byte[]]$B
    )
    if ($A.Length -ne $B.Length) {
        return $false
    }
    $diff = 0
    for ($i = 0; $i -lt $A.Length; $i++) {
        $diff = $diff -bor ($A[$i] -bxor $B[$i])
    }
    return ($diff -eq 0)
}

function Get-Sha256Hex {
    param([Parameter(Mandatory)][string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $Utf8NoBom.GetBytes($Text)
        $hash = $sha.ComputeHash($bytes)
        return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function New-SessionToken {
    $bytes = Get-RandomBytes -Length $SessionTokenLength
    return ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

function Get-UtcIsoNow {
    return [DateTime]::UtcNow.ToString('o')
}

function Get-UserAgentSummary {
    param([string]$UserAgent)
    if ([string]::IsNullOrWhiteSpace($UserAgent)) {
        return 'Unknown client'
    }
    $browser = 'Browser'
    if ($UserAgent -match 'Edg/') { $browser = 'Edge' }
    elseif ($UserAgent -match 'OPR/|Opera') { $browser = 'Opera' }
    elseif ($UserAgent -match 'Chrome/') { $browser = 'Chrome' }
    elseif ($UserAgent -match 'Firefox/') { $browser = 'Firefox' }
    elseif ($UserAgent -match 'Safari/') { $browser = 'Safari' }
    elseif ($UserAgent -match 'curl/') { $browser = 'curl' }
    elseif ($UserAgent -match 'PowerShell') { $browser = 'PowerShell' }

    $os = ''
    if ($UserAgent -match 'Windows') { $os = 'Windows' }
    elseif ($UserAgent -match 'Mac OS X|Macintosh') { $os = 'macOS' }
    elseif ($UserAgent -match 'Android') { $os = 'Android' }
    elseif ($UserAgent -match 'iPhone|iPad') { $os = 'iOS' }
    elseif ($UserAgent -match 'Linux') { $os = 'Linux' }

    if ($os) {
        return "$browser on $os"
    }
    return $browser
}

function Add-HistoryEvent {
    param(
        [Parameter(Mandatory)]$User,
        [Parameter(Mandatory)][string]$Action,
        [string]$Client = 'Unknown client'
    )
    $existing = @()
    if ($null -ne $User.PSObject.Properties['loginHistory'] -and $null -ne $User.loginHistory) {
        $existing = @($User.loginHistory)
    }
    $event = [ordered]@{
        action    = $Action
        timestamp = (Get-UtcIsoNow)
        client    = $Client
    }
    $updated = @($event) + $existing
    if ($updated.Count -gt $MaxHistoryEntries) {
        $updated = $updated[0..($MaxHistoryEntries - 1)]
    }
    $User | Add-Member -NotePropertyName 'loginHistory' -NotePropertyValue @($updated) -Force
}

function Get-SafeUserDto {
    param([Parameter(Mandatory)]$User)
    $history = @()
    if ($null -ne $User.PSObject.Properties['loginHistory'] -and $null -ne $User.loginHistory) {
        $history = @($User.loginHistory)
    }
    return [ordered]@{
        id           = $User.id
        name         = $User.name
        email        = $User.email
        algorithm    = $User.algorithm
        iterations   = $User.iterations
        createdAt    = $User.createdAt
        lastLoginAt  = $User.lastLoginAt
        loginHistory = @($history)
    }
}

function ConvertTo-HashtableUser {
    param($User)
    $history = @()
    if ($null -ne $User.PSObject.Properties['loginHistory'] -and $null -ne $User.loginHistory) {
        $history = @($User.loginHistory)
    }
    return [pscustomobject][ordered]@{
        id           = [string]$User.id
        name         = [string]$User.name
        email        = [string]$User.email
        salt         = [string]$User.salt
        passwordHash = [string]$User.passwordHash
        iterations   = [int]$User.iterations
        algorithm    = [string]$User.algorithm
        createdAt    = [string]$User.createdAt
        lastLoginAt  = [string]$User.lastLoginAt
        loginHistory = @($history)
    }
}

# --- HTTP helpers ---

function Set-SecurityHeaders {
    param([System.Net.HttpListenerResponse]$Response)
    $Response.Headers.Set('X-Content-Type-Options', 'nosniff')
    $Response.Headers.Set('X-Frame-Options', 'DENY')
    $Response.Headers.Set('Referrer-Policy', 'same-origin')
}

function Send-JsonResponse {
    param(
        [Parameter(Mandatory)][System.Net.HttpListenerResponse]$Response,
        [int]$StatusCode = 200,
        [Parameter(Mandatory)]$Payload
    )
    Set-SecurityHeaders -Response $Response
    $Response.Headers.Set('Cache-Control', 'no-store')
    $Response.StatusCode = $StatusCode
    $Response.ContentType = 'application/json; charset=utf-8'
    $json = ConvertTo-Json -InputObject $Payload -Depth 10 -Compress
    $buffer = $Utf8NoBom.GetBytes($json)
    $Response.ContentLength64 = $buffer.Length
    $Response.OutputStream.Write($buffer, 0, $buffer.Length)
    $Response.OutputStream.Close()
}

function Read-JsonBody {
    param([System.Net.HttpListenerRequest]$Request)
    if (-not $Request.HasEntityBody) {
        return $null
    }
    if ($Request.ContentLength64 -gt $MaxBodyBytes) {
        throw 'BODY_TOO_LARGE'
    }
    $mem = New-Object System.IO.MemoryStream
    try {
        $buffer = New-Object byte[] 4096
        $total = 0
        while (($read = $Request.InputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $total += $read
            if ($total -gt $MaxBodyBytes) {
                throw 'BODY_TOO_LARGE'
            }
            $mem.Write($buffer, 0, $read)
        }
        $raw = $Utf8NoBom.GetString($mem.ToArray())
        if ([string]::IsNullOrWhiteSpace($raw)) {
            return $null
        }
        return ConvertFrom-Json -InputObject $raw
    } finally {
        $mem.Dispose()
    }
}

function Get-RequestCookie {
    param(
        [System.Net.HttpListenerRequest]$Request,
        [string]$Name
    )
    $cookieHeader = $Request.Headers['Cookie']
    if ([string]::IsNullOrWhiteSpace($cookieHeader)) {
        return $null
    }
    foreach ($part in ($cookieHeader -split ';')) {
        $trimmed = $part.Trim()
        $eqIndex = $trimmed.IndexOf('=')
        if ($eqIndex -gt 0) {
            $k = $trimmed.Substring(0, $eqIndex).Trim()
            if ($k -eq $Name) {
                return $trimmed.Substring($eqIndex + 1).Trim()
            }
        }
    }
    return $null
}

function Set-SessionCookie {
    param(
        [System.Net.HttpListenerResponse]$Response,
        [Parameter(Mandatory)][string]$Token,
        [bool]$Remember = $false
    )
    $cookieValue = "$CookieName=$Token; Path=/; HttpOnly; SameSite=Lax"
    if ($Remember) {
        $maxAge = $RememberSessionDays * 86400
        $cookieValue += "; Max-Age=$maxAge"
    }
    $Response.AppendHeader('Set-Cookie', $cookieValue)
}

function Clear-SessionCookie {
    param([System.Net.HttpListenerResponse]$Response)
    $Response.AppendHeader('Set-Cookie', "$CookieName=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
}

function Test-SameOrigin {
    param(
        [System.Net.HttpListenerRequest]$Request,
        [int]$ServerPort
    )
    $origin = $Request.Headers['Origin']
    if ([string]::IsNullOrWhiteSpace($origin)) {
        return $true
    }
    $allowed = @(
        "http://localhost:$ServerPort",
        "http://127.0.0.1:$ServerPort"
    )
    return ($allowed -contains $origin.TrimEnd('/'))
}

function Prune-ExpiredSessions {
    param([array]$Sessions)
    $now = [DateTime]::UtcNow
    $active = @()
    $changed = $false
    foreach ($s in $Sessions) {
        $expires = [DateTime]::Parse($s.expiresAt, $null, [System.Globalization.DateTimeStyles]::RoundtripKind)
        if ($expires -gt $now) {
            $active += $s
        } else {
            $changed = $true
        }
    }
    if ($changed) {
        Save-Sessions -Sessions $active
    }
    return @($active)
}

function Get-AuthenticatedSession {
    param([System.Net.HttpListenerRequest]$Request)
    $token = Get-RequestCookie -Request $Request -Name $CookieName
    if ([string]::IsNullOrWhiteSpace($token)) {
        return $null
    }
    $tokenHash = Get-Sha256Hex -Text $token
    $sessions = Prune-ExpiredSessions -Sessions (Read-JsonStore -Path $SessionsFile -Key 'sessions')
    $matchedSession = $null
    foreach ($s in $sessions) {
        if ($s.tokenHash -eq $tokenHash) {
            $matchedSession = $s
            break
        }
    }
    if ($null -eq $matchedSession) {
        return $null
    }
    $users = Read-JsonStore -Path $UsersFile -Key 'users'
    $matchedUser = $null
    foreach ($u in $users) {
        if ($u.id -eq $matchedSession.userId) {
            $matchedUser = $u
            break
        }
    }
    if ($null -eq $matchedUser) {
        return $null
    }
    return [ordered]@{
        session   = $matchedSession
        user      = $matchedUser
        tokenHash = $tokenHash
    }
}

function Get-ActiveSessionCountForUser {
    param([string]$UserId)
    $sessions = Prune-ExpiredSessions -Sessions (Read-JsonStore -Path $SessionsFile -Key 'sessions')
    $count = 0
    foreach ($s in $sessions) {
        if ($s.userId -eq $UserId) {
            $count++
        }
    }
    return $count
}

function New-UserSession {
    param(
        [Parameter(Mandatory)][string]$UserId,
        [bool]$Remember = $false,
        [string]$Client = 'Unknown client'
    )
    $token = New-SessionToken
    $tokenHash = Get-Sha256Hex -Text $token
    $expiresAt = if ($Remember) {
        [DateTime]::UtcNow.AddDays($RememberSessionDays).ToString('o')
    } else {
        [DateTime]::UtcNow.AddHours($DefaultSessionHours).ToString('o')
    }
    $sessions = Prune-ExpiredSessions -Sessions (Read-JsonStore -Path $SessionsFile -Key 'sessions')
    $newSession = [ordered]@{
        id        = [Guid]::NewGuid().ToString()
        tokenHash = $tokenHash
        userId    = $UserId
        remember  = $Remember
        client    = $Client
        createdAt = (Get-UtcIsoNow)
        expiresAt = $expiresAt
    }
    $updated = @($sessions) + @($newSession)
    Save-Sessions -Sessions $updated
    return [ordered]@{
        token     = $token
        expiresAt = $expiresAt
        remember  = $Remember
    }
}

function Test-ValidEmail {
    param([string]$Email)
    if ([string]::IsNullOrWhiteSpace($Email) -or $Email.Length -gt 120) {
        return $false
    }
    return ($Email -match '^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$')
}

function Get-MimeType {
    param([string]$FilePath)
    switch ([System.IO.Path]::GetExtension($FilePath).ToLowerInvariant()) {
        '.html' { return 'text/html; charset=utf-8' }
        '.css'  { return 'text/css; charset=utf-8' }
        '.js'   { return 'application/javascript; charset=utf-8' }
        '.json' { return 'application/json; charset=utf-8' }
        '.svg'  { return 'image/svg+xml' }
        '.png'  { return 'image/png' }
        '.jpg'  { return 'image/jpeg' }
        '.ico'  { return 'image/x-icon' }
        default { return 'application/octet-stream' }
    }
}

function Send-StaticFile {
    param(
        [Parameter(Mandatory)][System.Net.HttpListenerResponse]$Response,
        [Parameter(Mandatory)][string]$RequestPath
    )
    $relative = $RequestPath.TrimStart('/')
    if ([string]::IsNullOrWhiteSpace($relative)) {
        $relative = 'index.html'
    }
    $relative = $relative -replace '/', [System.IO.Path]::DirectorySeparatorChar
    $candidate = [System.IO.Path]::GetFullPath((Join-Path $PublicDir $relative))
    $publicPrefix = $PublicDir.TrimEnd([System.IO.Path]::DirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar

    if (-not $candidate.StartsWith($publicPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Send-JsonResponse -Response $Response -StatusCode 403 -Payload @{ error = 'Forbidden' }
        return
    }
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        Send-JsonResponse -Response $Response -StatusCode 404 -Payload @{ error = 'Not found' }
        return
    }
    Set-SecurityHeaders -Response $Response
    $Response.StatusCode = 200
    $Response.ContentType = Get-MimeType -FilePath $candidate
    $Response.Headers.Set('Cache-Control', 'no-cache')
    $bytes = [System.IO.File]::ReadAllBytes($candidate)
    $Response.ContentLength64 = $bytes.Length
    $Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $Response.OutputStream.Close()
}

# --- Request handler ---

function Invoke-ApiRequest {
    param(
        [System.Net.HttpListenerRequest]$Request,
        [System.Net.HttpListenerResponse]$Response
    )
    $method = $Request.HttpMethod.ToUpperInvariant()
    $path = $Request.Url.AbsolutePath.TrimEnd('/')
    if ([string]::IsNullOrEmpty($path)) { $path = '/' }
    $clientInfo = Get-UserAgentSummary -UserAgent $Request.UserAgent

    # CSRF origin check for state-changing requests
    if ($method -in @('POST', 'PUT', 'PATCH', 'DELETE')) {
        if (-not (Test-SameOrigin -Request $Request -ServerPort $Port)) {
            Send-JsonResponse -Response $Response -StatusCode 403 -Payload @{ error = 'Cross-origin request blocked.' }
            return
        }
    }

    # GET /api/health
    if ($method -eq 'GET' -and $path -eq '/api/health') {
        Send-JsonResponse -Response $Response -StatusCode 200 -Payload @{ status = 'ok' }
        return
    }

    # GET /api/auth/me
    if ($method -eq 'GET' -and $path -eq '/api/auth/me') {
        $auth = Get-AuthenticatedSession -Request $Request
        if ($null -eq $auth) {
            Send-JsonResponse -Response $Response -StatusCode 401 -Payload @{ error = 'Not authenticated.' }
            return
        }
        $sessionCount = Get-ActiveSessionCountForUser -UserId $auth.user.id
        Send-JsonResponse -Response $Response -StatusCode 200 -Payload @{
            user = (Get-SafeUserDto -User $auth.user)
            session = [ordered]@{
                remember       = [bool]$auth.session.remember
                createdAt      = $auth.session.createdAt
                expiresAt      = $auth.session.expiresAt
                activeSessions = $sessionCount
            }
        }
        return
    }

    # POST /api/auth/register
    if ($method -eq 'POST' -and $path -eq '/api/auth/register') {
        $body = Read-JsonBody -Request $Request
        if ($null -eq $body) {
            Send-JsonResponse -Response $Response -StatusCode 400 -Payload @{ error = 'Invalid JSON request body.' }
            return
        }
        $name = if ($null -ne $body.PSObject.Properties['name']) { ([string]$body.name).Trim() } else { '' }
        $email = if ($null -ne $body.PSObject.Properties['email']) { ([string]$body.email).Trim().ToLowerInvariant() } else { '' }
        $password = if ($null -ne $body.PSObject.Properties['password']) { [string]$body.password } else { '' }
        $remember = ($null -ne $body.PSObject.Properties['remember'] -and [bool]$body.remember)

        if ([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 80) {
            Send-JsonResponse -Response $Response -StatusCode 400 -Payload @{ error = 'Please enter your name (1 to 80 characters).' }
            return
        }
        if (-not (Test-ValidEmail -Email $email)) {
            Send-JsonResponse -Response $Response -StatusCode 400 -Payload @{ error = 'Please enter a valid email address.' }
            return
        }
        if ($password.Length -lt 8 -or $password.Length -gt 128) {
            Send-JsonResponse -Response $Response -StatusCode 400 -Payload @{ error = 'Password must be between 8 and 128 characters.' }
            return
        }

        $users = @((Read-JsonStore -Path $UsersFile -Key 'users') | ForEach-Object { ConvertTo-HashtableUser $_ })
        foreach ($u in $users) {
            if ($u.email -eq $email) {
                Send-JsonResponse -Response $Response -StatusCode 409 -Payload @{ error = 'An account with this email already exists. Please sign in.' }
                return
            }
        }

        $saltBytes = Get-RandomBytes -Length $SaltLength
        $saltBase64 = [Convert]::ToBase64String($saltBytes)
        $hashBase64 = Get-PasswordHashBase64 -Password $password -Salt $saltBytes -Iterations $Pbkdf2Iterations
        $nowIso = Get-UtcIsoNow

        $newUser = [pscustomobject][ordered]@{
            id           = [Guid]::NewGuid().ToString()
            name         = $name
            email        = $email
            salt         = $saltBase64
            passwordHash = $hashBase64
            iterations   = $Pbkdf2Iterations
            algorithm    = 'PBKDF2-SHA256'
            createdAt    = $nowIso
            lastLoginAt  = $nowIso
            loginHistory = @()
        }
        Add-HistoryEvent -User $newUser -Action 'Account created & signed in' -Client $clientInfo

        $updatedUsers = @($users) + @($newUser)
        Save-Users -Users $updatedUsers

        $session = New-UserSession -UserId $newUser.id -Remember $remember -Client $clientInfo
        Set-SessionCookie -Response $Response -Token $session.token -Remember $remember
        $sessionCount = Get-ActiveSessionCountForUser -UserId $newUser.id

        Send-JsonResponse -Response $Response -StatusCode 201 -Payload @{
            message = 'Account created and credentials securely saved.'
            user    = (Get-SafeUserDto -User $newUser)
            session = [ordered]@{
                remember       = $remember
                createdAt      = $nowIso
                expiresAt      = $session.expiresAt
                activeSessions = $sessionCount
            }
        }
        return
    }

    # POST /api/auth/login
    if ($method -eq 'POST' -and $path -eq '/api/auth/login') {
        $body = Read-JsonBody -Request $Request
        if ($null -eq $body) {
            Send-JsonResponse -Response $Response -StatusCode 400 -Payload @{ error = 'Invalid JSON request body.' }
            return
        }
        $email = if ($null -ne $body.PSObject.Properties['email']) { ([string]$body.email).Trim().ToLowerInvariant() } else { '' }
        $password = if ($null -ne $body.PSObject.Properties['password']) { [string]$body.password } else { '' }
        $remember = ($null -ne $body.PSObject.Properties['remember'] -and [bool]$body.remember)

        if (-not (Test-ValidEmail -Email $email) -or [string]::IsNullOrEmpty($password)) {
            Send-JsonResponse -Response $Response -StatusCode 400 -Payload @{ error = 'Please enter a valid email and password.' }
            return
        }

        $users = @((Read-JsonStore -Path $UsersFile -Key 'users') | ForEach-Object { ConvertTo-HashtableUser $_ })
        $matchedUser = $null
        foreach ($u in $users) {
            if ($u.email -eq $email) {
                $matchedUser = $u
                break
            }
        }

        # Perform hash verification even when user is missing to reduce timing differences
        $saltToUse = if ($null -ne $matchedUser) {
            [Convert]::FromBase64String($matchedUser.salt)
        } else {
            Get-RandomBytes -Length $SaltLength
        }
        $itersToUse = if ($null -ne $matchedUser) { [int]$matchedUser.iterations } else { $Pbkdf2Iterations }
        $computedBase64 = Get-PasswordHashBase64 -Password $password -Salt $saltToUse -Iterations $itersToUse

        $isValid = $false
        if ($null -ne $matchedUser) {
            $expectedBytes = [Convert]::FromBase64String($matchedUser.passwordHash)
            $actualBytes = [Convert]::FromBase64String($computedBase64)
            $isValid = Test-ConstantTimeEquals -A $expectedBytes -B $actualBytes
        }

        if (-not $isValid) {
            Send-JsonResponse -Response $Response -StatusCode 401 -Payload @{ error = 'Invalid email or password.' }
            return
        }

        $nowIso = Get-UtcIsoNow
        $matchedUser.lastLoginAt = $nowIso
        Add-HistoryEvent -User $matchedUser -Action 'Signed in' -Client $clientInfo
        Save-Users -Users $users

        $session = New-UserSession -UserId $matchedUser.id -Remember $remember -Client $clientInfo
        Set-SessionCookie -Response $Response -Token $session.token -Remember $remember
        $sessionCount = Get-ActiveSessionCountForUser -UserId $matchedUser.id

        Send-JsonResponse -Response $Response -StatusCode 200 -Payload @{
            message = 'Signed in successfully.'
            user    = (Get-SafeUserDto -User $matchedUser)
            session = [ordered]@{
                remember       = $remember
                createdAt      = $nowIso
                expiresAt      = $session.expiresAt
                activeSessions = $sessionCount
            }
        }
        return
    }

    # POST /api/auth/logout
    if ($method -eq 'POST' -and $path -eq '/api/auth/logout') {
        $token = Get-RequestCookie -Request $Request -Name $CookieName
        if (-not [string]::IsNullOrWhiteSpace($token)) {
            $tokenHash = Get-Sha256Hex -Text $token
            $sessions = Read-JsonStore -Path $SessionsFile -Key 'sessions'
            $userId = $null
            $remaining = @()
            foreach ($s in $sessions) {
                if ($s.tokenHash -eq $tokenHash) {
                    $userId = $s.userId
                } else {
                    $remaining += $s
                }
            }
            Save-Sessions -Sessions $remaining

            if ($null -ne $userId) {
                $users = @((Read-JsonStore -Path $UsersFile -Key 'users') | ForEach-Object { ConvertTo-HashtableUser $_ })
                foreach ($u in $users) {
                    if ($u.id -eq $userId) {
                        Add-HistoryEvent -User $u -Action 'Signed out' -Client $clientInfo
                        Save-Users -Users $users
                        break
                    }
                }
            }
        }
        Clear-SessionCookie -Response $Response
        Send-JsonResponse -Response $Response -StatusCode 200 -Payload @{ message = 'Signed out successfully.' }
        return
    }

    # POST /api/auth/logout-all
    if ($method -eq 'POST' -and $path -eq '/api/auth/logout-all') {
        $auth = Get-AuthenticatedSession -Request $Request
        if ($null -eq $auth) {
            Send-JsonResponse -Response $Response -StatusCode 401 -Payload @{ error = 'Not authenticated.' }
            return
        }
        $sessions = Read-JsonStore -Path $SessionsFile -Key 'sessions'
        $remaining = @($sessions | Where-Object { $_.userId -ne $auth.user.id })
        Save-Sessions -Sessions $remaining

        $users = @((Read-JsonStore -Path $UsersFile -Key 'users') | ForEach-Object { ConvertTo-HashtableUser $_ })
        foreach ($u in $users) {
            if ($u.id -eq $auth.user.id) {
                Add-HistoryEvent -User $u -Action 'Signed out of all devices' -Client $clientInfo
                Save-Users -Users $users
                break
            }
        }
        Clear-SessionCookie -Response $Response
        Send-JsonResponse -Response $Response -StatusCode 200 -Payload @{ message = 'All active sessions have been revoked.' }
        return
    }

    # POST /api/auth/update-profile
    if ($method -eq 'POST' -and $path -eq '/api/auth/update-profile') {
        $auth = Get-AuthenticatedSession -Request $Request
        if ($null -eq $auth) {
            Send-JsonResponse -Response $Response -StatusCode 401 -Payload @{ error = 'Not authenticated.' }
            return
        }
        $body = Read-JsonBody -Request $Request
        if ($null -eq $body) {
            Send-JsonResponse -Response $Response -StatusCode 400 -Payload @{ error = 'Invalid JSON request body.' }
            return
        }
        $newName = if ($null -ne $body.PSObject.Properties['name']) { ([string]$body.name).Trim() } else { '' }
        if ([string]::IsNullOrWhiteSpace($newName) -or $newName.Length -gt 80) {
            Send-JsonResponse -Response $Response -StatusCode 400 -Payload @{ error = 'Display name must be between 1 and 80 characters.' }
            return
        }

        $users = @((Read-JsonStore -Path $UsersFile -Key 'users') | ForEach-Object { ConvertTo-HashtableUser $_ })
        $updatedUser = $null
        foreach ($u in $users) {
            if ($u.id -eq $auth.user.id) {
                $u.name = $newName
                Add-HistoryEvent -User $u -Action 'Profile name updated' -Client $clientInfo
                $updatedUser = $u
                break
            }
        }
        Save-Users -Users $users
        Send-JsonResponse -Response $Response -StatusCode 200 -Payload @{
            message = 'Display name updated.'
            user    = (Get-SafeUserDto -User $updatedUser)
        }
        return
    }

    # POST /api/auth/change-password
    if ($method -eq 'POST' -and $path -eq '/api/auth/change-password') {
        $auth = Get-AuthenticatedSession -Request $Request
        if ($null -eq $auth) {
            Send-JsonResponse -Response $Response -StatusCode 401 -Payload @{ error = 'Not authenticated.' }
            return
        }
        $body = Read-JsonBody -Request $Request
        if ($null -eq $body) {
            Send-JsonResponse -Response $Response -StatusCode 400 -Payload @{ error = 'Invalid JSON request body.' }
            return
        }
        $currentPassword = if ($null -ne $body.PSObject.Properties['currentPassword']) { [string]$body.currentPassword } else { '' }
        $newPassword = if ($null -ne $body.PSObject.Properties['newPassword']) { [string]$body.newPassword } else { '' }

        if ([string]::IsNullOrEmpty($currentPassword)) {
            Send-JsonResponse -Response $Response -StatusCode 400 -Payload @{ error = 'Please enter your current password.' }
            return
        }
        if ($newPassword.Length -lt 8 -or $newPassword.Length -gt 128) {
            Send-JsonResponse -Response $Response -StatusCode 400 -Payload @{ error = 'New password must be between 8 and 128 characters.' }
            return
        }
        if ($currentPassword -eq $newPassword) {
            Send-JsonResponse -Response $Response -StatusCode 400 -Payload @{ error = 'New password must be different from your current password.' }
            return
        }

        $users = @((Read-JsonStore -Path $UsersFile -Key 'users') | ForEach-Object { ConvertTo-HashtableUser $_ })
        $target = $null
        foreach ($u in $users) {
            if ($u.id -eq $auth.user.id) {
                $target = $u
                break
            }
        }
        if ($null -eq $target) {
            Send-JsonResponse -Response $Response -StatusCode 404 -Payload @{ error = 'Account not found.' }
            return
        }

        $saltBytes = [Convert]::FromBase64String($target.salt)
        $computedBase64 = Get-PasswordHashBase64 -Password $currentPassword -Salt $saltBytes -Iterations ([int]$target.iterations)
        $expectedBytes = [Convert]::FromBase64String($target.passwordHash)
        $actualBytes = [Convert]::FromBase64String($computedBase64)
        if (-not (Test-ConstantTimeEquals -A $expectedBytes -B $actualBytes)) {
            Send-JsonResponse -Response $Response -StatusCode 401 -Payload @{ error = 'Current password is incorrect.' }
            return
        }

        $newSaltBytes = Get-RandomBytes -Length $SaltLength
        $target.salt = [Convert]::ToBase64String($newSaltBytes)
        $target.passwordHash = Get-PasswordHashBase64 -Password $newPassword -Salt $newSaltBytes -Iterations $Pbkdf2Iterations
        $target.iterations = $Pbkdf2Iterations
        $target.algorithm = 'PBKDF2-SHA256'
        Add-HistoryEvent -User $target -Action 'Password changed' -Client $clientInfo
        Save-Users -Users $users

        # Revoke all OTHER active sessions for this user
        $sessions = Read-JsonStore -Path $SessionsFile -Key 'sessions'
        $kept = @($sessions | Where-Object { ($_.userId -ne $target.id) -or ($_.tokenHash -eq $auth.tokenHash) })
        Save-Sessions -Sessions $kept

        Send-JsonResponse -Response $Response -StatusCode 200 -Payload @{
            message        = 'Password updated and other sessions revoked.'
            user           = (Get-SafeUserDto -User $target)
            activeSessions = 1
        }
        return
    }

    Send-JsonResponse -Response $Response -StatusCode 404 -Payload @{ error = 'API endpoint not found.' }
}

# --- Start HTTP Listener ---

$prefix = "http://localhost:$Port/"
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add($prefix)

try {
    $listener.Start()
} catch {
    Write-Error "Failed to start server on $prefix : $($_.Exception.Message)"
    exit 1
}

Write-Host ''
Write-Host '  ============================================' -ForegroundColor Cyan
Write-Host '   SecureAuth Server Running' -ForegroundColor White
Write-Host "   URL  : $prefix" -ForegroundColor Green
Write-Host "   Data : $DataDir" -ForegroundColor DarkGray
Write-Host '   Press Ctrl+C to stop' -ForegroundColor DarkGray
Write-Host '  ============================================' -ForegroundColor Cyan
Write-Host ''

try {
    while ($listener.IsListening) {
        $context = $listener.GetContext()
        $request = $context.Request
        $response = $context.Response
        try {
            $reqPath = $request.Url.AbsolutePath
            if ($reqPath.StartsWith('/api/', [System.StringComparison]::OrdinalIgnoreCase) -or $reqPath -eq '/api') {
                Invoke-ApiRequest -Request $request -Response $response
            } elseif ($request.HttpMethod.ToUpperInvariant() -eq 'GET') {
                Send-StaticFile -Response $response -RequestPath $reqPath
            } else {
                Send-JsonResponse -Response $response -StatusCode 405 -Payload @{ error = 'Method not allowed.' }
            }
        } catch {
            $errMsg = $_.Exception.Message
            if ($errMsg -eq 'BODY_TOO_LARGE') {
                try {
                    Send-JsonResponse -Response $response -StatusCode 413 -Payload @{ error = 'Request payload too large.' }
                } catch {}
            } else {
                Write-Host "[ERROR] $($request.HttpMethod) $($request.Url.AbsolutePath) -> $errMsg" -ForegroundColor Red
                try {
                    Send-JsonResponse -Response $response -StatusCode 500 -Payload @{ error = 'Internal server error.' }
                } catch {}
            }
        } finally {
            try { $response.Close() } catch {}
        }
    }
} finally {
    $listener.Stop()
    $listener.Close()
}
