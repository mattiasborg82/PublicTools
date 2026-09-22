if (-not $script:DBFOR_ThreatIntelCache) {
    $script:DBFOR_ThreatIntelCache = @{}
}

function Get-DBFORIpThreatIntel {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$IPAddress,

        [Parameter(Mandatory = $false)]
        [int]$MaxAgeInDays = 90
    )

    $Result = [ordered]@{
        ThreatIntelChecked      = $false
        ThreatIntelStatus       = "NotChecked"
        ThreatIntelSource       = "AbuseIPDB"
        ThreatIntelIPAddress    = $IPAddress
        AbuseConfidenceScore    = $null
        AbuseTotalReports       = $null
        AbuseCountryCode        = $null
        AbuseUsageType          = $null
        AbuseIsp                = $null
        AbuseDomain             = $null
        AbuseLastReportedAt     = $null
        ThreatIntelErrorMessage = $null
    }

    $ParsedIp = $null

    if (-not [System.Net.IPAddress]::TryParse($IPAddress, [ref]$ParsedIp)) {
        $Result.ThreatIntelStatus = "Failed"
        $Result.ThreatIntelErrorMessage = "Invalid IP address."
        return [PSCustomObject]$Result
    }

    if ($script:DBFOR_ThreatIntelCache.ContainsKey($IPAddress)) {
        return $script:DBFOR_ThreatIntelCache[$IPAddress]
    }

    $AbuseIPDBApiKey = $env:DBFOR_ABUSEIPDB_APIKEY

    if ([string]::IsNullOrWhiteSpace($AbuseIPDBApiKey)) {
        $Result.ThreatIntelStatus = "Failed"
        $Result.ThreatIntelErrorMessage = "Missing API key. Set environment variable DBFOR_ABUSEIPDB_APIKEY."
        $ResultObject = [PSCustomObject]$Result
        $script:DBFOR_ThreatIntelCache[$IPAddress] = $ResultObject
        return $ResultObject
    }

    try {
        $EncodedIp = [System.Uri]::EscapeDataString($IPAddress)
        $Uri = "https://api.abuseipdb.com/api/v2/check?ipAddress=$EncodedIp&maxAgeInDays=$MaxAgeInDays"

        $Headers = @{
            Key    = $AbuseIPDBApiKey
            Accept = "application/json"
        }

        $Response = Invoke-RestMethod `
            -Uri $Uri `
            -Method Get `
            -Headers $Headers `
            -TimeoutSec 15 `
            -ErrorAction Stop

        $Result.ThreatIntelChecked   = $true
        $Result.ThreatIntelStatus    = "Success"
        $Result.AbuseConfidenceScore = $Response.data.abuseConfidenceScore
        $Result.AbuseTotalReports    = $Response.data.totalReports
        $Result.AbuseCountryCode     = $Response.data.countryCode
        $Result.AbuseUsageType       = $Response.data.usageType
        $Result.AbuseIsp             = $Response.data.isp
        $Result.AbuseDomain          = $Response.data.domain
        $Result.AbuseLastReportedAt  = $Response.data.lastReportedAt
    }
    catch {
        $Result.ThreatIntelChecked = $true
        $Result.ThreatIntelStatus = "Failed"
        $Result.ThreatIntelErrorMessage = $_.Exception.Message
    }

    $ResultObject = [PSCustomObject]$Result
    $script:DBFOR_ThreatIntelCache[$IPAddress] = $ResultObject

    return $ResultObject
}