function Parse-DBIPsFromLogFile {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [string[]]$Path,

        [Parameter(Mandatory = $false)]
        [switch]$ThreatIntel,

        [Parameter(Mandatory = $false)]
        [string]$OutputCsv,

        [Parameter(Mandatory = $false)]
        [switch]$IncludePrivate,

        [Parameter(Mandatory = $false)]
        [switch]$Recurse,

        [Parameter(Mandatory = $false)]
        [switch]$GeoLookup
    )

    begin {
        $Results = New-Object System.Collections.Generic.List[object]
        $GeoCache = @{}

        $IPv4Regex = '\b(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\b'
        $IPv6Regex = '\b(?:(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}|(?:[A-Fa-f0-9]{1,4}:){1,7}:|(?:[A-Fa-f0-9]{1,4}:){1,6}:[A-Fa-f0-9]{1,4}|(?:[A-Fa-f0-9]{1,4}:){1,5}(?::[A-Fa-f0-9]{1,4}){1,2}|(?:[A-Fa-f0-9]{1,4}:){1,4}(?::[A-Fa-f0-9]{1,4}){1,3}|(?:[A-Fa-f0-9]{1,4}:){1,3}(?::[A-Fa-f0-9]{1,4}){1,4}|(?:[A-Fa-f0-9]{1,4}:){1,2}(?::[A-Fa-f0-9]{1,4}){1,5}|[A-Fa-f0-9]{1,4}:(?:(?::[A-Fa-f0-9]{1,4}){1,6})|:(?:(?::[A-Fa-f0-9]{1,4}){1,7}|:))\b'
        function Test-DBFORPrivateIp {
            param (
                [Parameter(Mandatory = $true)]
                [string]$IPAddress
            )

            $ParsedIp = $null

            if (-not [System.Net.IPAddress]::TryParse($IPAddress, [ref]$ParsedIp)) {
                return $false
            }

            if ($ParsedIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                $Bytes = $ParsedIp.GetAddressBytes()

                if ($Bytes[0] -eq 10) { return $true }
                if ($Bytes[0] -eq 172 -and $Bytes[1] -ge 16 -and $Bytes[1] -le 31) { return $true }
                if ($Bytes[0] -eq 192 -and $Bytes[1] -eq 168) { return $true }
                if ($Bytes[0] -eq 127) { return $true }
                if ($Bytes[0] -eq 169 -and $Bytes[1] -eq 254) { return $true }

                return $false
            }

            if ($ParsedIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                if ($IPAddress -match '^(::1|fe80:|fc|fd)') {
                    return $true
                }

                return $false
            }

            return $false
        }

        function Get-DBFORIpGeoInfo {
            param (
                [Parameter(Mandatory = $true)]
                [string]$IPAddress
            )

            try {
                $EncodedIp = [System.Uri]::EscapeDataString($IPAddress)
                $Uri = "http://ip-api.com/json/$EncodedIp"

                Invoke-RestMethod `
                    -Uri $Uri `
                    -Method Get `
                    -TimeoutSec 10 `
                    -ErrorAction Stop
            }
            catch {
                [PSCustomObject]@{
                    query   = $IPAddress
                    status  = "fail"
                    message = $_.Exception.Message
                }
            }
        }

        function New-DBFORParserObject {
            param (
                [Parameter(Mandatory = $true)]
                [string]$ParserName,

                [Parameter(Mandatory = $true)]
                [string]$Category,

                [Parameter(Mandatory = $true)]
                [string]$SourceFile,

                [Parameter(Mandatory = $false)]
                [int]$LineNumber,

                [Parameter(Mandatory = $true)]
                [string]$IndicatorType,

                [Parameter(Mandatory = $true)]
                [string]$IndicatorValue,

                [Parameter(Mandatory = $false)]
                [string]$RawLine,

                [Parameter(Mandatory = $false)]
                [object]$GeoInfo,
                [Parameter(Mandatory = $false)]
                [object]$ThreatIntelInfo
            )

            [PSCustomObject]@{
                ToolName                = "DBFORModule"
                ParserName              = $ParserName
                Category                = $Category
                SourceFile              = $SourceFile
                LineNumber              = $LineNumber
                IndicatorType           = $IndicatorType
                IndicatorValue          = $IndicatorValue
                RawLine                 = $RawLine
                GeoStatus               = $GeoInfo.status
                GeoCountry              = $GeoInfo.country
                GeoCountryCode          = $GeoInfo.countryCode
                GeoRegion               = $GeoInfo.regionName
                GeoCity                 = $GeoInfo.city
                GeoZip                  = $GeoInfo.zip
                GeoLatitude             = $GeoInfo.lat
                GeoLongitude            = $GeoInfo.lon
                GeoTimezone             = $GeoInfo.timezone
                GeoIsp                  = $GeoInfo.isp
                GeoOrg                  = $GeoInfo.org
                GeoAs                   = $GeoInfo.as
                GeoMessage              = $GeoInfo.message
                ParsedAtUtc             = (Get-Date).ToUniversalTime().ToString("o")
                ThreatIntelChecked      = $ThreatIntelInfo.ThreatIntelChecked
                ThreatIntelStatus       = $ThreatIntelInfo.ThreatIntelStatus
                ThreatIntelSource       = $ThreatIntelInfo.ThreatIntelSource
                AbuseConfidenceScore    = $ThreatIntelInfo.AbuseConfidenceScore
                AbuseTotalReports       = $ThreatIntelInfo.AbuseTotalReports
                AbuseCountryCode        = $ThreatIntelInfo.AbuseCountryCode
                AbuseUsageType          = $ThreatIntelInfo.AbuseUsageType
                AbuseIsp                = $ThreatIntelInfo.AbuseIsp
                AbuseDomain             = $ThreatIntelInfo.AbuseDomain
                AbuseLastReportedAt     = $ThreatIntelInfo.AbuseLastReportedAt
                ThreatIntelErrorMessage = $ThreatIntelInfo.ThreatIntelErrorMessage
                Hostname                = $env:COMPUTERNAME
                Username                = $env:USERNAME
            }
        }
    }

    process {
        foreach ($InputPath in $Path) {
            try {
                if (-not (Test-Path -LiteralPath $InputPath)) {
                    Write-Warning "Path not found: $InputPath"
                    continue
                }

                $Item = Get-Item -LiteralPath $InputPath -ErrorAction Stop

                if ($Item.PSIsContainer) {
                    $Files = Get-ChildItem -LiteralPath $InputPath -File -Recurse:$Recurse -ErrorAction Stop
                }
                else {
                    $Files = @($Item)
                }

                foreach ($File in $Files) {
                    Write-Verbose "Parsing file: $($File.FullName)"

                    $LineNumber = 0

                    Get-Content -LiteralPath $File.FullName -ErrorAction Stop | ForEach-Object {
                        $LineNumber++
                        $Line = $_

                        $Matches = @()
                        $Matches += [regex]::Matches($Line, $IPv4Regex) | ForEach-Object { $_.Value }
                        $Matches += [regex]::Matches($Line, $IPv6Regex) | ForEach-Object { $_.Value }

                        foreach ($Ip in ($Matches | Select-Object -Unique)) {
                            $ParsedIp = $null

                            if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$ParsedIp)) {
                                continue
                            }                            if (-not $IncludePrivate) {
                                if (Test-DBFORPrivateIp -IPAddress $Ip) {
                                    continue
                                }
                            }

                            $GeoInfo = $null
                            $ThreatIntelInfo = $null

                            if ($GeoLookup) {
                                if (-not $GeoCache.ContainsKey($Ip)) {
                                    $GeoCache[$Ip] = Get-DBFORIpGeoInfo -IPAddress $Ip
                                }

                                $GeoInfo = $GeoCache[$Ip]
                            }
                            if ($ThreatIntel) {
                                $ThreatIntelInfo = Get-DBFORIpThreatIntel -IPAddress $Ip
                            }

                            $Object = New-DBFORParserObject `
                                -ParserName "Parse-DBIPsFromLogFile" `
                                -Category "NetworkLogs" `
                                -SourceFile $File.FullName `
                                -LineNumber $LineNumber `
                                -IndicatorType "IPAddress" `
                                -IndicatorValue $Ip `
                                -RawLine $Line `
                                -GeoInfo $GeoInfo `
                                -ThreatIntelInfo $ThreatIntelInfo

                            $Results.Add($Object)
                            $Object
                        }
                    }
                }
            }
            catch {
                Write-Error "Failed to parse path '$InputPath'. Error: $($_.Exception.Message)"
            }
        }
    }

    end {
        if ($OutputCsv) {
            try {
                $OutputFolder = Split-Path -Path $OutputCsv -Parent

                if ($OutputFolder -and -not (Test-Path -LiteralPath $OutputFolder)) {
                    New-Item -Path $OutputFolder -ItemType Directory -Force | Out-Null
                }

                $Results |
                Sort-Object SourceFile, LineNumber, IndicatorValue -Unique |
                Export-Csv -Path $OutputCsv -NoTypeInformation -Encoding UTF8

                Write-Verbose "CSV exported to: $OutputCsv"
            }
            catch {
                Write-Error "Failed to export CSV. Error: $($_.Exception.Message)"
            }
        }
    }
}