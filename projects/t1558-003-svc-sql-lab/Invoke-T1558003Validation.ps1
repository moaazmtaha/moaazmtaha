[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$DomainController,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$ServicePrincipalName,

    [ValidateRange(10, 120)]
    [int]$WaitSeconds = 60,

    [ValidateNotNullOrEmpty()]
    [string]$EvidenceDirectory = (Join-Path $env:ProgramData 'ThreatSim\T1558.003\evidence')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Intentionally not a parameter: this validation cannot be redirected to another account.
$TargetSamAccount = 'svc_sql_lab'
$AccountAllowlist = @('svc_sql_lab')
$AllowedAesEventTypes = @('0x11', '0x12', '0x13', '0x14')

function Test-ExactAllowlistMember {
    param(
        [Parameter(Mandatory)]
        [string]$Value,

        [Parameter(Mandatory)]
        [string[]]$Allowlist
    )

    foreach ($allowedValue in $Allowlist) {
        if ([string]::Equals($Value, $allowedValue, [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }

    return $false
}

function Convert-EventDataToHashtable {
    param(
        [Parameter(Mandatory)]
        [System.Diagnostics.Eventing.Reader.EventRecord]$Record
    )

    [xml]$eventXml = $Record.ToXml()
    $fields = @{}

    foreach ($node in $eventXml.Event.EventData.Data) {
        $name = [string]$node.Name
        if (-not [string]::IsNullOrWhiteSpace($name)) {
            $fields[$name] = [string]$node.'#text'
        }
    }

    return $fields
}

function Normalize-EType {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    if ($Value -match '^0[xX][0-9a-fA-F]+$') {
        return $Value.ToLowerInvariant()
    }

    $numericValue = 0
    if ([int]::TryParse($Value, [ref]$numericValue)) {
        return ('0x{0:x}' -f $numericValue)
    }

    return $Value.ToLowerInvariant()
}

if (-not (Test-ExactAllowlistMember -Value $TargetSamAccount -Allowlist $AccountAllowlist)) {
    throw 'Hard-coded account allowlist check failed.'
}

Import-Module ActiveDirectory -ErrorAction Stop

$account = Get-ADUser -Identity $TargetSamAccount -Server $DomainController -Properties @(
    'servicePrincipalName'
    'msDS-SupportedEncryptionTypes'
    'objectSid'
)

if (-not [string]::Equals($account.SamAccountName, $TargetSamAccount, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Exact AD identity resolution did not return the allowlisted account.'
}

$ownedSpns = @($account.ServicePrincipalName)
$spnIsOwned = $false

foreach ($ownedSpn in $ownedSpns) {
    if ([string]::Equals([string]$ownedSpn, $ServicePrincipalName, [StringComparison]::OrdinalIgnoreCase)) {
        $spnIsOwned = $true
        break
    }
}

if (-not $spnIsOwned) {
    throw "Stop: the supplied SPN is not registered on the allowlisted account $TargetSamAccount."
}

$serviceSid = $account.SID.Value
if ([string]::IsNullOrWhiteSpace($serviceSid)) {
    throw 'Stop: the allowlisted account SID could not be resolved.'
}

$currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$requesterSamAccount = ($currentIdentity -split '\\')[-1]

if ([string]::IsNullOrWhiteSpace($requesterSamAccount)) {
    throw 'Stop: the current requester identity is ambiguous.'
}

$latestEvent = Get-WinEvent -ComputerName $DomainController -FilterHashtable @{
    LogName = 'Security'
    Id = 4769
} -MaxEvents 1

$baselineRecordId = [long]$latestEvent.RecordId
$klist = Get-Command 'klist.exe' -CommandType Application -ErrorAction Stop
$requestUtc = [DateTime]::UtcNow

# One bounded service-ticket request. Command output is intentionally discarded and never preserved.
& $klist.Source get $ServicePrincipalName 1>$null 2>$null
$klistExitCode = $LASTEXITCODE

if ($klistExitCode -ne 0) {
    throw "Stop: klist get failed with exit code $klistExitCode. No retry was attempted."
}

$deadline = [DateTime]::UtcNow.AddSeconds($WaitSeconds)
$matchedEvent = $null
$matchedFields = $null

do {
    $candidateEvents = @(
        Get-WinEvent -ComputerName $DomainController -FilterHashtable @{
            LogName = 'Security'
            Id = 4769
        } -ErrorAction SilentlyContinue |
            Where-Object { [long]$_.RecordId -gt $baselineRecordId } |
            Sort-Object RecordId
    )

    foreach ($candidate in $candidateEvents) {
        $fields = Convert-EventDataToHashtable -Record $candidate

        $serviceSidMatches = $fields.ContainsKey('ServiceSid') -and
            [string]::Equals($fields['ServiceSid'], $serviceSid, [StringComparison]::OrdinalIgnoreCase)

        $requesterMatches = $fields.ContainsKey('TargetUserName') -and
            [string]::Equals($fields['TargetUserName'], $requesterSamAccount, [StringComparison]::OrdinalIgnoreCase)

        if ($serviceSidMatches -and $requesterMatches) {
            $matchedEvent = $candidate
            $matchedFields = $fields
            break
        }
    }

    if ($null -eq $matchedEvent) {
        Start-Sleep -Seconds 2
    }
} while (($null -eq $matchedEvent) -and ([DateTime]::UtcNow -lt $deadline))

if ($null -eq $matchedEvent) {
    throw "Stop: no post-baseline event 4769 matched ServiceSid $serviceSid and requester $requesterSamAccount."
}

if (-not $matchedFields.ContainsKey('TicketEncryptionType')) {
    throw 'Stop: the correlated event 4769 did not contain TicketEncryptionType.'
}

$ticketEncryptionType = Normalize-EType -Value $matchedFields['TicketEncryptionType']
$etypeNames = @{
    '0x11' = 'AES128-CTS-HMAC-SHA1-96'
    '0x12' = 'AES256-CTS-HMAC-SHA1-96'
    '0x13' = 'AES128-CTS-HMAC-SHA256-128'
    '0x14' = 'AES256-CTS-HMAC-SHA384-192'
    '0x17' = 'RC4-HMAC'
}

$ticketEncryptionName = if ($etypeNames.ContainsKey($ticketEncryptionType)) {
    $etypeNames[$ticketEncryptionType]
}
else {
    'UNKNOWN_OR_LEGACY'
}

$explicitEncryptionFlags = if ($null -eq $account.'msDS-SupportedEncryptionTypes') {
    0
}
else {
    [int]$account.'msDS-SupportedEncryptionTypes'
}

$isAesTicket = $AllowedAesEventTypes -contains $ticketEncryptionType
$result = if ($isAesTicket) { 'PASS' } else { 'CONTROL_GAP' }

$selectedEventData = [ordered]@{
    EventId = 4769
    RecordId = [long]$matchedEvent.RecordId
    TimeCreatedUtc = $matchedEvent.TimeCreated.ToUniversalTime().ToString('o')
    ServiceName = $matchedFields['ServiceName']
    ServiceSid = $matchedFields['ServiceSid']
    TargetUserName = $matchedFields['TargetUserName']
    TargetDomainName = $matchedFields['TargetDomainName']
    ClientAddress = $matchedFields['IpAddress']
    ClientPort = $matchedFields['IpPort']
    TicketOptions = $matchedFields['TicketOptions']
    TicketEncryptionType = $ticketEncryptionType
    TicketEncryptionName = $ticketEncryptionName
    Status = $matchedFields['Status']
}

$evidence = [ordered]@{
    SchemaVersion = 1
    Technique = 'T1558.003'
    Scope = [ordered]@{
        AccountAllowlist = $AccountAllowlist
        TargetSamAccount = $TargetSamAccount
        ServicePrincipalName = $ServicePrincipalName
        ServiceSid = $serviceSid
        DomainController = $DomainController
        Requester = $currentIdentity
    }
    Request = [ordered]@{
        RequestUtc = $requestUtc.ToString('o')
        NativeCommand = 'klist.exe get <validated-SPN>'
        RequestCount = 1
        ExitCode = $klistExitCode
        ServiceWasContacted = $false
        TicketWasExported = $false
        CredentialMaterialWasCrackedOrReused = $false
    }
    AccountEncryptionConfiguration = [ordered]@{
        MsDSSupportedEncryptionTypes = $explicitEncryptionFlags
        ExplicitRC4 = [bool]($explicitEncryptionFlags -band 0x04)
        ExplicitAES128 = [bool]($explicitEncryptionFlags -band 0x08)
        ExplicitAES256 = [bool]($explicitEncryptionFlags -band 0x10)
    }
    CorrelatedEvent = $selectedEventData
    ProofCondition = [ordered]@{
        AllowlistEnforced = $true
        SpnOwnedByAllowlistedAccount = $true
        Event4769Correlated = $true
        EncryptionTypeVerified = $true
        AesTicket = $isAesTicket
        Result = $result
    }
}

[IO.Directory]::CreateDirectory($EvidenceDirectory) | Out-Null
$evidenceFile = Join-Path $EvidenceDirectory (
    'T1558.003-{0}-{1}.json' -f $TargetSamAccount, [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
)

$evidence | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $evidenceFile -Encoding UTF8

[pscustomobject]@{
    Result = $result
    Target = $TargetSamAccount
    ServicePrincipalName = $ServicePrincipalName
    EventId = 4769
    RecordId = [long]$matchedEvent.RecordId
    TicketEncryptionType = $ticketEncryptionType
    TicketEncryptionName = $ticketEncryptionName
    EvidencePath = $evidenceFile
}

if (-not $isAesTicket) {
    throw "Control gap: event 4769 used $ticketEncryptionType ($ticketEncryptionName). Evidence was preserved at $evidenceFile."
}
