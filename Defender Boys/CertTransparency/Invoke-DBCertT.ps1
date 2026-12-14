function Invoke-DBCertT {
    <#
    .SYNOPSIS
    Defender Boys Certificate Transparency discovery and external surface probing.

    .DESCRIPTION
        Searches Certificate Transparency data using api.ctlogs.dev.

        Supports:
          - Recursive domain/subdomain discovery
          - Exact hostname search
          - NamesOnly output
          - DNS resolution
          - IPv4/IPv6 discovery
          - CNAME discovery
          - HTTP/HTTPS probing
          - HTTP status/title/server/redirect discovery
          - Presented TLS certificate inspection
          - Presented certificate vs CT comparison
          - Organization search
          - Serial number search
          - SHA256 certificate lookup
          - Full certificate details
          - Active certificate filtering
          - Wildcard filtering
          - CSV export
          - Pagination
          - Retry/backoff
          - PowerShell 5.1 compatible
          - No external modules

    .EXAMPLE
        Invoke-DBCertT defenderboys.com

    .EXAMPLE
        Invoke-DBCertT defenderboys.com -NamesOnly

    .EXAMPLE
        Invoke-DBCertT defenderboys.com -IncludeWildcard -CertificateDetails

    .EXAMPLE
        Invoke-DBCertT defenderboys.com -Resolve -IncludeIP

    .EXAMPLE
        Invoke-DBCertT defenderboys.com -Probe

    .EXAMPLE
        Invoke-DBCertT defenderboys.com -Probe -IncludeIP

    .EXAMPLE
        Invoke-DBCertT defenderboys.com -Probe -ProbeTimeoutSec 5

    .EXAMPLE
        Invoke-DBCertT -Organization "Microsoft Corporation"

    .EXAMPLE
        Invoke-DBCertT -SerialNumber "0624d0ab311558780b7d5213b9631831"

    .EXAMPLE
        Invoke-DBCertT -SHA256 "<SHA256>"

    .EXAMPLE
        Invoke-DBCertT defenderboys.com -Probe -ExportCsv .\surface.csv
    #>

    [CmdletBinding(DefaultParameterSetName = "Domain")]
    param(


        # SEARCH PARAMETERS


        [Parameter(
            Mandatory = $true,
            Position = 0,
            ParameterSetName = "Domain"
        )]
        [ValidateNotNullOrEmpty()]
        [string]$Domain,


        [Parameter(
            Mandatory = $true,
            ParameterSetName = "Organization"
        )]
        [ValidateNotNullOrEmpty()]
        [string]$Organization,


        [Parameter(
            Mandatory = $true,
            ParameterSetName = "Serial"
        )]
        [ValidateNotNullOrEmpty()]
        [string]$SerialNumber,


        [Parameter(
            Mandatory = $true,
            ParameterSetName = "SHA256"
        )]
        [ValidateNotNullOrEmpty()]
        [string]$SHA256,



        # DOMAIN OPTIONS


        [Parameter(ParameterSetName = "Domain")]
        [switch]$Exact,

        [Parameter(ParameterSetName = "Domain")]
        [switch]$NamesOnly,

        [Parameter(ParameterSetName = "Domain")]
        [switch]$Resolve,

        [Parameter(ParameterSetName = "Domain")]
        [switch]$IncludeIP,

        [Parameter(ParameterSetName = "Domain")]
        [switch]$Probe,



        # GENERAL OPTIONS


        [switch]$ActiveOnly,

        [switch]$IncludeWildcard,

        [switch]$CertificateDetails,

        [string]$ApiKey,

        [ValidateRange(0, 1000000)]
        [int]$MaxResults = 0,

        [ValidateRange(1, 300)]
        [int]$TimeoutSec = 30,

        [ValidateRange(1, 60)]
        [int]$ProbeTimeoutSec = 7,

        [string]$ExportCsv
    )


    # ==============================================================
    # CONFIGURATION
    # ==============================================================

    $BaseUri = "https://api.ctlogs.dev"

    $Headers = @{
        "Accept"     = "application/json"
        "User-Agent" = "Invoke-DBCertT/3.0"
    }

    if ($ApiKey) {
        $Headers["Authorization"] = "Bearer $ApiKey"
    }


    # ==============================================================
    # API REQUEST
    # ==============================================================

    function Invoke-DBCTRequest {

        param(
            [Parameter(Mandatory = $true)]
            [string]$Uri
        )

        $Attempt     = 0
        $MaxAttempts = 5

        while ($Attempt -lt $MaxAttempts) {

            $Attempt++

            try {

                Write-Verbose "GET $Uri"

                $Params = @{
                    Uri         = $Uri
                    Method      = "GET"
                    Headers     = $Headers
                    TimeoutSec  = $TimeoutSec
                    ErrorAction = "Stop"
                }

                if ($PSVersionTable.PSVersion.Major -le 5) {
                    $Params["UseBasicParsing"] = $true
                }

                return Invoke-RestMethod @Params
            }
            catch {

                $StatusCode = $null

                try {
                    if ($_.Exception.Response) {
                        $StatusCode = [int]$_.Exception.Response.StatusCode
                    }
                }
                catch {}


                if (
                    ($StatusCode -eq 429 -or
                     $StatusCode -eq 502 -or
                     $StatusCode -eq 503 -or
                     $StatusCode -eq 504) -and
                    $Attempt -lt $MaxAttempts
                ) {

                    $Delay = [int][Math]::Pow(2, $Attempt)

                    Write-Verbose (
                        "HTTP {0}. Retry {1}/{2} in {3} seconds." -f
                        $StatusCode,
                        $Attempt,
                        $MaxAttempts,
                        $Delay
                    )

                    Start-Sleep -Seconds $Delay
                    continue
                }

                throw
            }
        }
    }


    # ==============================================================
    # PAGINATION
    #
    # IMPORTANT:
    # Uses ordinary PowerShell arrays instead of generic List[object].
    # This avoids the PS 5.1 "Argument types do not match" problem.
    # ==============================================================

    function Invoke-DBCTPagedRequest {

        param(
            [Parameter(Mandatory = $true)]
            [string]$Uri,

            [int]$Limit = 0
        )

        $Output = @()
        $Cursor = $null

        do {

            $RequestUri = $Uri

            if ($Cursor) {

                if ($RequestUri.Contains("?")) {
                    $RequestUri += "&after=$([uri]::EscapeDataString([string]$Cursor))"
                }
                else {
                    $RequestUri += "?after=$([uri]::EscapeDataString([string]$Cursor))"
                }
            }


            $Response = Invoke-DBCTRequest -Uri $RequestUri

            if ($null -eq $Response) {
                break
            }


            $Rows = @()

            if (
                $Response.PSObject.Properties.Name -contains "rows"
            ) {

                if ($null -ne $Response.rows) {

                    foreach ($Item in $Response.rows) {
                        $Rows += $Item
                    }
                }
            }
            else {

                foreach ($Item in @($Response)) {
                    $Rows += $Item
                }
            }


            foreach ($Row in $Rows) {

                if ($null -ne $Row) {

                    $Output += $Row

                    if (
                        $Limit -gt 0 -and
                        $Output.Count -ge $Limit
                    ) {
                        break
                    }
                }
            }


            if (
                $Limit -gt 0 -and
                $Output.Count -ge $Limit
            ) {
                break
            }


            $HasNext = $false
            $NextCursor = $null

            if (
                $Response.PSObject.Properties.Name -contains "has_next"
            ) {
                $HasNext = [bool]$Response.has_next
            }

            if (
                $Response.PSObject.Properties.Name -contains "next_cursor"
            ) {
                $NextCursor = $Response.next_cursor
            }


            if ($HasNext -and $NextCursor) {
                $Cursor = [string]$NextCursor
            }
            else {
                $Cursor = $null
            }

        } while ($Cursor)


        if ($Limit -gt 0) {
            return @($Output | Select-Object -First $Limit)
        }

        return @($Output)
    }


    # ==============================================================
    # SAFE PROPERTY ACCESS
    # ==============================================================

    function Get-DBCTProperty {

        param(
            $Object,
            [string]$Name
        )

        if ($null -eq $Object) {
            return $null
        }

        if (
            $Object.PSObject.Properties.Name -contains $Name
        ) {
            return $Object.$Name
        }

        return $null
    }


    # ==============================================================
    # DATE PARSER
    # ==============================================================

    function Convert-DBCTDate {

        param(
            $Value
        )

        if (-not $Value) {
            return $null
        }

        try {

            return [datetime]::Parse(
                [string]$Value,
                [System.Globalization.CultureInfo]::InvariantCulture,
                [System.Globalization.DateTimeStyles]::AdjustToUniversal
            )
        }
        catch {

            return $null
        }
    }


    # ==============================================================
    # ACTIVE CERTIFICATE TEST
    # ==============================================================

    function Test-DBCTActive {

        param(
            $NotBefore,
            $NotAfter
        )

        $NB = Convert-DBCTDate $NotBefore
        $NA = Convert-DBCTDate $NotAfter

        if (-not $NB -or -not $NA) {
            return $false
        }

        $Now = [datetime]::UtcNow

        return (
            $NB.ToUniversalTime() -le $Now -and
            $NA.ToUniversalTime() -ge $Now
        )
    }


    # ==============================================================
    # NORMALIZE ARRAY PROPERTY
    # ==============================================================

    function ConvertTo-DBCTArray {

        param(
            $Value
        )

        $Output = @()

        if ($null -eq $Value) {
            return @()
        }

        foreach ($Item in @($Value)) {

            if ($null -ne $Item) {
                $Output += $Item
            }
        }

        return @($Output)
    }


    # ==============================================================
    # DNS RESOLUTION
    # ==============================================================

    function Resolve-DBCTName {

        param(
            [Parameter(Mandatory = $true)]
            [string]$Name
        )

        $LookupName = $Name.Trim()

        if ($LookupName.StartsWith("*.")) {
            $LookupName = $LookupName.Substring(2)
        }


        $IPv4  = @()
        $IPv6  = @()
        $CNAME = @()


        $ResolveCommand = Get-Command Resolve-DnsName `
            -ErrorAction SilentlyContinue


        if ($ResolveCommand) {

            try {

                $DnsResults = @(
                    Resolve-DnsName `
                        -Name $LookupName `
                        -ErrorAction Stop
                )


                foreach ($DnsResult in $DnsResults) {

                    if ($DnsResult.Type -eq "A" -and $DnsResult.IPAddress) {

                        $IPv4 += [string]$DnsResult.IPAddress
                    }


                    if ($DnsResult.Type -eq "AAAA" -and $DnsResult.IPAddress) {

                        $IPv6 += [string]$DnsResult.IPAddress
                    }


                    if ($DnsResult.Type -eq "CNAME" -and $DnsResult.NameHost) {

                        $CNAME += ([string]$DnsResult.NameHost).TrimEnd(".")
                    }
                }
            }
            catch {}
        }


        #
        # .NET fallback for addresses
        #

        if (
            $IPv4.Count -eq 0 -and
            $IPv6.Count -eq 0
        ) {

            try {

                $Addresses = @(
                    [System.Net.Dns]::GetHostAddresses($LookupName)
                )


                foreach ($Address in $Addresses) {

                    if (
                        $Address.AddressFamily -eq
                        [System.Net.Sockets.AddressFamily]::InterNetwork
                    ) {

                        $IPv4 += $Address.IPAddressToString
                    }


                    if (
                        $Address.AddressFamily -eq
                        [System.Net.Sockets.AddressFamily]::InterNetworkV6
                    ) {

                        $IPv6 += $Address.IPAddressToString
                    }
                }
            }
            catch {}
        }


        $IPv4 = @(
            $IPv4 |
                Where-Object { $_ } |
                Sort-Object -Unique
        )

        $IPv6 = @(
            $IPv6 |
                Where-Object { $_ } |
                Sort-Object -Unique
        )

        $CNAME = @(
            $CNAME |
                Where-Object { $_ } |
                Sort-Object -Unique
        )


        [PSCustomObject]@{
            Name     = $LookupName
            Resolved = (
                $IPv4.Count -gt 0 -or
                $IPv6.Count -gt 0
            )
            IPv4     = $IPv4
            IPv6     = $IPv6
            CNAME    = $CNAME
        }
    }


    # ==============================================================
    # TLS CERTIFICATE PROBE
    # ==============================================================

    function Get-DBTLSCertificate {

        param(
            [Parameter(Mandatory = $true)]
            [string]$HostName,

            [int]$Port = 443,

            [int]$Timeout = 7
        )


        $TcpClient = $null
        $SslStream = $null


        try {

            $TcpClient = New-Object System.Net.Sockets.TcpClient


            $Async = $TcpClient.BeginConnect(
                $HostName,
                $Port,
                $null,
                $null
            )


            $Connected = $Async.AsyncWaitHandle.WaitOne(
                [TimeSpan]::FromSeconds($Timeout)
            )


            if (-not $Connected) {

                try {
                    $TcpClient.Close()
                }
                catch {}

                return $null
            }


            $TcpClient.EndConnect($Async)


            $Callback = {
                param(
                    $Sender,
                    $Certificate,
                    $Chain,
                    $SslPolicyErrors
                )

                return $true
            }


            $SslStream = New-Object `
                System.Net.Security.SslStream(
                    $TcpClient.GetStream(),
                    $false,
                    $Callback
                )


            $SslStream.ReadTimeout  = $Timeout * 1000
            $SslStream.WriteTimeout = $Timeout * 1000


            $SslStream.AuthenticateAsClient($HostName)


            if (-not $SslStream.RemoteCertificate) {
                return $null
            }


            $Certificate = New-Object `
                System.Security.Cryptography.X509Certificates.X509Certificate2(
                    $SslStream.RemoteCertificate
                )


            $SHA256 = $null

            try {

                $Hasher = [System.Security.Cryptography.SHA256]::Create()

                try {

                    $HashBytes = $Hasher.ComputeHash(
                        $Certificate.RawData
                    )

                    $SHA256 = (
                        [System.BitConverter]::ToString($HashBytes)
                    ).Replace("-", "").ToLower()
                }
                finally {

                    $Hasher.Dispose()
                }
            }
            catch {}


            $DnsNames = @()

            try {

                foreach ($Extension in $Certificate.Extensions) {

                    if ($Extension.Oid.Value -eq "2.5.29.17") {

                        $Formatted = $Extension.Format($true)

                        $Matches = [regex]::Matches(
                            $Formatted,
                            'DNS Name=(?<name>[^,\r\n]+)'
                        )

                        foreach ($Match in $Matches) {

                            $DnsNames += $Match.Groups["name"].Value.Trim()
                        }
                    }
                }
            }
            catch {}


            [PSCustomObject]@{

                Subject = $Certificate.Subject

                SubjectCN = $Certificate.GetNameInfo(
                    [System.Security.Cryptography.X509Certificates.X509NameType]::DnsName,
                    $false
                )

                Issuer = $Certificate.Issuer

                SerialNumber = $Certificate.SerialNumber

                ThumbprintSHA1 = $Certificate.Thumbprint

                SHA256 = $SHA256

                NotBefore = $Certificate.NotBefore

                NotAfter = $Certificate.NotAfter

                SAN = @(
                    $DnsNames |
                        Sort-Object -Unique
                )

                Protocol = [string]$SslStream.SslProtocol
            }
        }
        catch {

            Write-Verbose "TLS probe failed for ${HostName}: $($_.Exception.Message)"

            return $null
        }
        finally {

            if ($SslStream) {

                try {
                    $SslStream.Close()
                }
                catch {}

                try {
                    $SslStream.Dispose()
                }
                catch {}
            }


            if ($TcpClient) {

                try {
                    $TcpClient.Close()
                }
                catch {}

                try {
                    $TcpClient.Dispose()
                }
                catch {}
            }
        }
    }


    # ==============================================================
    # HTTP PROBE
    # ==============================================================

    function Invoke-DBHTTPProbe {

        param(
            [Parameter(Mandatory = $true)]
            [string]$HostName,

            [Parameter(Mandatory = $true)]
            [ValidateSet("http", "https")]
            [string]$Scheme,

            [int]$Timeout = 7
        )


        $Uri = "${Scheme}://${HostName}/"

        $Request = $null
        $Response = $null


        try {

            $Request = [System.Net.HttpWebRequest]::Create($Uri)

            $Request.Method = "GET"

            $Request.UserAgent = "Invoke-DBCertT/3.0"

            $Request.Timeout = $Timeout * 1000

            $Request.ReadWriteTimeout = $Timeout * 1000

            $Request.AllowAutoRedirect = $false

            $Request.MaximumAutomaticRedirections = 0

            $Request.KeepAlive = $false


            #
            # We are doing reconnaissance, not trust validation.
            # Certificate validity is returned separately.
            #

            if ($Scheme -eq "https") {

                $Request.ServerCertificateValidationCallback = {
                    return $true
                }
            }


            try {

                $Response = $Request.GetResponse()
            }
            catch [System.Net.WebException] {

                if ($_.Exception.Response) {

                    $Response = $_.Exception.Response
                }
                else {

                    return [PSCustomObject]@{
                        Reachable = $false
                        URL       = $Uri
                        Status    = $null
                        Server    = $null
                        Location  = $null
                        Title     = $null
                        Error     = $_.Exception.Message
                    }
                }
            }


            if (-not $Response) {

                return [PSCustomObject]@{
                    Reachable = $false
                    URL       = $Uri
                    Status    = $null
                    Server    = $null
                    Location  = $null
                    Title     = $null
                    Error     = "No response"
                }
            }


            $Status = $null

            try {
                $Status = [int]$Response.StatusCode
            }
            catch {}


            $Server = $null
            $Location = $null

            try {
                $Server = $Response.Headers["Server"]
            }
            catch {}

            try {
                $Location = $Response.Headers["Location"]
            }
            catch {}


            $Title = $null


            try {

                $Stream = $Response.GetResponseStream()

                if ($Stream) {

                    $Reader = New-Object System.IO.StreamReader($Stream)

                    try {

                        $Buffer = New-Object char[] 65536

                        $Read = $Reader.ReadBlock(
                            $Buffer,
                            0,
                            $Buffer.Length
                        )

                        if ($Read -gt 0) {

                            $Body = New-Object string(
                                $Buffer,
                                0,
                                $Read
                            )


                            $TitleMatch = [regex]::Match(
                                $Body,
                                '(?is)<title[^>]*>\s*(?<title>.*?)\s*</title>'
                            )


                            if ($TitleMatch.Success) {

                                $Title = $TitleMatch.Groups["title"].Value

                                $Title = [regex]::Replace(
                                    $Title,
                                    '\s+',
                                    ' '
                                ).Trim()


                                if ($Title.Length -gt 200) {
                                    $Title = $Title.Substring(0, 200)
                                }
                            }
                        }
                    }
                    finally {

                        $Reader.Dispose()
                    }
                }
            }
            catch {}


            return [PSCustomObject]@{

                Reachable = $true

                URL = $Uri

                Status = $Status

                Server = $Server

                Location = $Location

                Title = $Title

                Error = $null
            }
        }
        catch {

            return [PSCustomObject]@{

                Reachable = $false

                URL = $Uri

                Status = $null

                Server = $null

                Location = $null

                Title = $null

                Error = $_.Exception.Message
            }
        }
        finally {

            if ($Response) {

                try {
                    $Response.Close()
                }
                catch {}
            }
        }
    }


    # ==============================================================
    # BUILD CERTIFICATE DETAIL OBJECT
    # ==============================================================

    function ConvertTo-DBCertificate {

        param(
            [Parameter(Mandatory = $true)]
            $Certificate
        )


        $SAN = ConvertTo-DBCTArray (
            Get-DBCTProperty $Certificate "san_dns"
        )

        $EKU = ConvertTo-DBCTArray (
            Get-DBCTProperty $Certificate "ext_key_usage"
        )

        $Policies = ConvertTo-DBCTArray (
            Get-DBCTProperty $Certificate "policy_oids"
        )

        $Sightings = ConvertTo-DBCTArray (
            Get-DBCTProperty $Certificate "sightings"
        )


        $NotBefore = Convert-DBCTDate (
            Get-DBCTProperty $Certificate "not_before"
        )

        $NotAfter = Convert-DBCTDate (
            Get-DBCTProperty $Certificate "not_after"
        )


        $Active = Test-DBCTActive `
            -NotBefore $NotBefore `
            -NotAfter $NotAfter


        return [PSCustomObject]@{

            CertificateId = Get-DBCTProperty `
                $Certificate "id"

            SubjectCN = Get-DBCTProperty `
                $Certificate "subject_cn"

            Subject = Get-DBCTProperty `
                $Certificate "subject_dn"

            Issuer = Get-DBCTProperty `
                $Certificate "issuer_dn"

            SerialNumber = Get-DBCTProperty `
                $Certificate "serial_hex"

            SAN = @($SAN)

            SANCount = @($SAN).Count

            NotBefore = $NotBefore

            NotAfter = $NotAfter

            Active = $Active

            SignatureAlgorithm = Get-DBCTProperty `
                $Certificate "sig_algo"

            PublicKeySHA256 = Get-DBCTProperty `
                $Certificate "pubkey_sha256"

            PreCertSHA256 = Get-DBCTProperty `
                $Certificate "precert_sha256"

            CertificateSHA256 = Get-DBCTProperty `
                $Certificate "final_sha256"

            PreCertFirstSeen = Convert-DBCTDate (
                Get-DBCTProperty `
                    $Certificate `
                    "precert_first_seen"
            )

            CertificateFirstSeen = Convert-DBCTDate (
                Get-DBCTProperty `
                    $Certificate `
                    "final_first_seen"
            )

            IsCA = Get-DBCTProperty `
                $Certificate "is_ca"

            ExtendedKeyUsage = @($EKU)

            PolicyOIDs = @($Policies)

            CTSightings = @($Sightings)
        }
    }


    # ==============================================================
    # NORMALIZE SEARCH INPUT
    # ==============================================================

    $Rows = @()
    $DirectCertificate = $null


    switch ($PSCmdlet.ParameterSetName) {


        "Domain" {

            $Domain = $Domain.Trim().ToLower()

            $Domain = $Domain -replace '^https?://', ''

            if ($Domain.Contains("/")) {
                $Domain = $Domain.Split("/")[0]
            }

            if ($Domain.StartsWith("*.")) {
                $Domain = $Domain.Substring(2)
            }

            $Domain = $Domain.TrimEnd(".")


            #
            # Strip :port from normal hostnames.
            #

            if (
                $Domain -match '^(?<host>[^:]+):\d+$'
            ) {
                $Domain = $Matches["host"]
            }


            if (
                $Domain -notmatch
                '^[a-z0-9](?:[a-z0-9\.\-]*[a-z0-9])?$'
            ) {
                throw "Invalid domain: $Domain"
            }


            if ($Exact) {

                $Uri = (
                    "{0}/v1/domain/{1}" -f
                    $BaseUri,
                    [uri]::EscapeDataString($Domain)
                )
            }
            else {

                $Uri = (
                    "{0}/v1/subdomains/{1}" -f
                    $BaseUri,
                    [uri]::EscapeDataString($Domain)
                )
            }


            $Rows = @(
                Invoke-DBCTPagedRequest `
                    -Uri $Uri `
                    -Limit $MaxResults
            )
        }


        "Organization" {

            $Organization = $Organization.Trim()

            $Uri = (
                "{0}/v1/org?q={1}" -f
                $BaseUri,
                [uri]::EscapeDataString($Organization)
            )


            $Rows = @(
                Invoke-DBCTPagedRequest `
                    -Uri $Uri `
                    -Limit $MaxResults
            )
        }


        "Serial" {

            $Serial = (
                $SerialNumber -replace '[:\-\s]', ''
            ).ToLower()


            if ($Serial -notmatch '^[a-f0-9]{4,42}$') {
                throw "Invalid certificate serial number."
            }


            $Uri = (
                "{0}/v1/serial/{1}" -f
                $BaseUri,
                [uri]::EscapeDataString($Serial)
            )


            $Rows = @(
                Invoke-DBCTPagedRequest `
                    -Uri $Uri `
                    -Limit $MaxResults
            )
        }


        "SHA256" {

            $Fingerprint = (
                $SHA256 -replace '[:\-\s]', ''
            ).ToLower()


            if ($Fingerprint -notmatch '^[a-f0-9]{64}$') {

                throw (
                    "SHA256 fingerprint must contain " +
                    "exactly 64 hexadecimal characters."
                )
            }


            $Uri = (
                "{0}/v1/cert/{1}" -f
                $BaseUri,
                $Fingerprint
            )


            $DirectCertificate = Invoke-DBCTRequest `
                -Uri $Uri
        }
    }


    # ==============================================================
    # DIRECT SHA256 LOOKUP
    # ==============================================================

    if ($DirectCertificate) {

        $Result = ConvertTo-DBCertificate `
            -Certificate $DirectCertificate


        if ($ActiveOnly -and -not $Result.Active) {
            return
        }


        if ($ExportCsv) {

            $Result |
                Select-Object `
                    CertificateId,
                    SubjectCN,
                    Subject,
                    Issuer,
                    SerialNumber,
                    @{
                        N = "SAN"
                        E = { $_.SAN -join ";" }
                    },
                    SANCount,
                    NotBefore,
                    NotAfter,
                    Active,
                    SignatureAlgorithm,
                    PublicKeySHA256,
                    PreCertSHA256,
                    CertificateSHA256,
                    PreCertFirstSeen,
                    CertificateFirstSeen,
                    IsCA,
                    @{
                        N = "ExtendedKeyUsage"
                        E = {
                            $_.ExtendedKeyUsage -join ";"
                        }
                    },
                    @{
                        N = "PolicyOIDs"
                        E = {
                            $_.PolicyOIDs -join ";"
                        }
                    } |
                Export-Csv `
                    -Path $ExportCsv `
                    -NoTypeInformation `
                    -Encoding UTF8
        }


        return $Result
    }


    # ==============================================================
    # PROCESS SEARCH RESULTS
    # ==============================================================

    $Processed = @()


    foreach ($Row in $Rows) {

        if ($null -eq $Row) {
            continue
        }


        $NotBefore = Convert-DBCTDate (
            Get-DBCTProperty $Row "not_before"
        )

        $NotAfter = Convert-DBCTDate (
            Get-DBCTProperty $Row "not_after"
        )

        $IsActive = Test-DBCTActive `
            -NotBefore $NotBefore `
            -NotAfter $NotAfter


        if ($ActiveOnly -and -not $IsActive) {
            continue
        }


        switch ($PSCmdlet.ParameterSetName) {


            "Domain" {

                $MatchedDomain = Get-DBCTProperty `
                    $Row "match"


                if (-not $MatchedDomain) {
                    continue
                }


                $MatchedDomain = (
                    [string]$MatchedDomain
                ).Trim().ToLower()


                if (
                    -not $IncludeWildcard -and
                    $MatchedDomain.StartsWith("*.")
                ) {
                    continue
                }


                $Processed += [PSCustomObject]@{

                    Domain = $MatchedDomain

                    CertificateId = Get-DBCTProperty `
                        $Row "id"

                    SerialNumber = Get-DBCTProperty `
                        $Row "serial_hex"

                    Issuer = Get-DBCTProperty `
                        $Row "issuer"

                    KeyAlgorithm = Get-DBCTProperty `
                        $Row "key_algo"

                    SANCount = Get-DBCTProperty `
                        $Row "san_count"

                    NotBefore = $NotBefore

                    NotAfter = $NotAfter

                    Active = $IsActive
                }
            }


            "Organization" {

                $Domains = ConvertTo-DBCTArray (
                    Get-DBCTProperty $Row "domains"
                )


                $Processed += [PSCustomObject]@{

                    Organization = Get-DBCTProperty `
                        $Row "match"

                    SubjectCN = Get-DBCTProperty `
                        $Row "subject_cn"

                    Domains = @($Domains)

                    MoreDomains = Get-DBCTProperty `
                        $Row "domains_more"

                    CertificateId = Get-DBCTProperty `
                        $Row "id"

                    SerialNumber = Get-DBCTProperty `
                        $Row "serial_hex"

                    NotBefore = $NotBefore

                    NotAfter = $NotAfter

                    Active = $IsActive
                }
            }


            "Serial" {

                $Processed += [PSCustomObject]@{

                    SubjectCN = Get-DBCTProperty `
                        $Row "match"

                    CertificateId = Get-DBCTProperty `
                        $Row "id"

                    SerialNumber = Get-DBCTProperty `
                        $Row "serial_hex"

                    Issuer = Get-DBCTProperty `
                        $Row "issuer"

                    KeyAlgorithm = Get-DBCTProperty `
                        $Row "key_algo"

                    SANCount = Get-DBCTProperty `
                        $Row "san_count"

                    NotBefore = $NotBefore

                    NotAfter = $NotAfter

                    Active = $IsActive
                }
            }
        }
    }


    # ==============================================================
    # CERTIFICATE DETAILS
    #
    # Fixed implementation:
    #  - normal arrays only
    #  - explicit property extraction
    #  - arrays normalized separately
    #  - certificate IDs converted to strings
    # ==============================================================

    if ($CertificateDetails) {

        $CertificateIds = @(
            $Processed |
                ForEach-Object {

                    if ($_.CertificateId) {
                        [string]$_.CertificateId
                    }

                } |
                Where-Object { $_ } |
                Sort-Object -Unique
        )


        $DetailedResults = @()

        $Current = 0


        foreach ($CertificateId in $CertificateIds) {

            $Current++


            if ($CertificateIds.Count -gt 0) {

                Write-Progress `
                    -Activity "Retrieving certificate details" `
                    -Status (
                        "{0} / {1}" -f
                        $Current,
                        $CertificateIds.Count
                    ) `
                    -PercentComplete (
                        ($Current / $CertificateIds.Count) * 100
                    )
            }


            try {

                $DetailUri = (
                    "{0}/v1/cert/{1}" -f
                    $BaseUri,
                    [uri]::EscapeDataString(
                        [string]$CertificateId
                    )
                )


                $Certificate = Invoke-DBCTRequest `
                    -Uri $DetailUri


                if ($null -eq $Certificate) {
                    continue
                }


                $Detail = ConvertTo-DBCertificate `
                    -Certificate $Certificate


                if (
                    $ActiveOnly -and
                    -not $Detail.Active
                ) {
                    continue
                }


                $DetailedResults += $Detail
            }
            catch {

                Write-Warning (
                    "Unable to retrieve certificate {0}: {1}" -f
                    $CertificateId,
                    $_.Exception.Message
                )
            }
        }


        Write-Progress `
            -Activity "Retrieving certificate details" `
            -Completed


        if ($ExportCsv) {

            $DetailedResults |
                Select-Object `
                    CertificateId,
                    SubjectCN,
                    Subject,
                    Issuer,
                    SerialNumber,
                    @{
                        N = "SAN"
                        E = { $_.SAN -join ";" }
                    },
                    SANCount,
                    NotBefore,
                    NotAfter,
                    Active,
                    SignatureAlgorithm,
                    PublicKeySHA256,
                    PreCertSHA256,
                    CertificateSHA256,
                    PreCertFirstSeen,
                    CertificateFirstSeen,
                    IsCA,
                    @{
                        N = "ExtendedKeyUsage"
                        E = {
                            $_.ExtendedKeyUsage -join ";"
                        }
                    },
                    @{
                        N = "PolicyOIDs"
                        E = {
                            $_.PolicyOIDs -join ";"
                        }
                    },
                    @{
                        N = "CTSightings"
                        E = {
                            $_.CTSightings -join ";"
                        }
                    } |
                Export-Csv `
                    -Path $ExportCsv `
                    -NoTypeInformation `
                    -Encoding UTF8
        }


        return @($DetailedResults)
    }


    # ==============================================================
    # DOMAIN NAME LIST
    # ==============================================================

    if ($PSCmdlet.ParameterSetName -eq "Domain") {

        $Names = @(
            $Processed |
                ForEach-Object {
                    $_.Domain
                } |
                Where-Object { $_ } |
                Sort-Object -Unique
        )
    }


    # ==============================================================
    # NAMES ONLY
    # ==============================================================

    if (
        $PSCmdlet.ParameterSetName -eq "Domain" -and
        $NamesOnly -and
        -not $Resolve -and
        -not $Probe
    ) {

        if ($ExportCsv) {

            $Names |
                ForEach-Object {

                    [PSCustomObject]@{
                        Domain = $_
                    }

                } |
                Export-Csv `
                    -Path $ExportCsv `
                    -NoTypeInformation `
                    -Encoding UTF8
        }


        return @($Names)
    }


    # ==============================================================
    # PROBE
    # ==============================================================

    if (
        $PSCmdlet.ParameterSetName -eq "Domain" -and
        $Probe
    ) {

        #
        # Wildcards cannot be directly DNS/HTTP probed.
        # Strip wildcard and deduplicate resulting hostnames.
        #

        $ProbeNames = @(
            $Names |
                ForEach-Object {

                    $N = [string]$_

                    if ($N.StartsWith("*.")) {
                        $N = $N.Substring(2)
                    }

                    $N

                } |
                Where-Object { $_ } |
                Sort-Object -Unique
        )


        #
        # Build CT SHA256 map once.
        #
        # Certificate details are fetched only where needed.
        #

        $CTCertificateMap = @{}

        $ProbeResults = @()

        $Current = 0


        foreach ($Name in $ProbeNames) {

            $Current++


            Write-Progress `
                -Activity "Probing CT discovered hosts" `
                -Status (
                    "{0} / {1} - {2}" -f
                    $Current,
                    $ProbeNames.Count,
                    $Name
                ) `
                -PercentComplete (
                    ($Current / $ProbeNames.Count) * 100
                )


            # ------------------------------------------------------
            # DNS
            # ------------------------------------------------------

            $DNS = Resolve-DBCTName -Name $Name


            # ------------------------------------------------------
            # HTTP
            # ------------------------------------------------------

            $HTTP = Invoke-DBHTTPProbe `
                -HostName $Name `
                -Scheme "http" `
                -Timeout $ProbeTimeoutSec


            # ------------------------------------------------------
            # HTTPS
            # ------------------------------------------------------

            $HTTPS = Invoke-DBHTTPProbe `
                -HostName $Name `
                -Scheme "https" `
                -Timeout $ProbeTimeoutSec


            # ------------------------------------------------------
            # TLS CERTIFICATE
            # ------------------------------------------------------

            $TLS = Get-DBTLSCertificate `
                -HostName $Name `
                -Port 443 `
                -Timeout $ProbeTimeoutSec


            # ------------------------------------------------------
            # CT CERTIFICATE COMPARISON
            # ------------------------------------------------------

            $CertificateMatchesCT = $null

            if ($TLS -and $TLS.SHA256) {

                $Fingerprint = $TLS.SHA256.ToLower()


                if (
                    $CTCertificateMap.ContainsKey(
                        $Fingerprint
                    )
                ) {

                    $CertificateMatchesCT = `
                        $CTCertificateMap[$Fingerprint]
                }
                else {

                    try {

                        $LookupUri = (
                            "{0}/v1/cert/{1}" -f
                            $BaseUri,
                            $Fingerprint
                        )


                        $CTCert = Invoke-DBCTRequest `
                            -Uri $LookupUri


                        if ($CTCert) {

                            $CertificateMatchesCT = $true
                            $CTCertificateMap[$Fingerprint] = $true
                        }
                        else {

                            $CertificateMatchesCT = $false
                            $CTCertificateMap[$Fingerprint] = $false
                        }
                    }
                    catch {

                        #
                        # A failed lookup should not automatically
                        # mean "not logged".
                        #

                        $CertificateMatchesCT = $null
                    }
                }
            }


            # ------------------------------------------------------
            # IP OUTPUT
            # ------------------------------------------------------

            if ($IncludeIP) {

                $AllIPs = @()

                foreach ($IP in $DNS.IPv4) {
                    $AllIPs += $IP
                }

                foreach ($IP in $DNS.IPv6) {
                    $AllIPs += $IP
                }

                $AllIPs = @(
                    $AllIPs |
                        Sort-Object -Unique
                )


                if ($AllIPs.Count -eq 0) {
                    $AllIPs = @($null)
                }


                foreach ($IP in $AllIPs) {

                    $ProbeResults += [PSCustomObject]@{

                        Domain = $Name

                        Resolved = $DNS.Resolved

                        IPAddress = $IP

                        IPv4 = (
                            $DNS.IPv4 -join ";"
                        )

                        IPv6 = (
                            $DNS.IPv6 -join ";"
                        )

                        CNAME = (
                            $DNS.CNAME -join ";"
                        )

                        HTTP = $HTTP.Reachable

                        HTTPStatus = $HTTP.Status

                        HTTPServer = $HTTP.Server

                        HTTPTitle = $HTTP.Title

                        HTTPRedirect = $HTTP.Location

                        HTTPS = $HTTPS.Reachable

                        HTTPSStatus = $HTTPS.Status

                        HTTPSServer = $HTTPS.Server

                        HTTPSTitle = $HTTPS.Title

                        HTTPSRedirect = $HTTPS.Location

                        TLS = [bool]$TLS

                        TLSProtocol = if ($TLS) {
                            $TLS.Protocol
                        }
                        else {
                            $null
                        }

                        TLSSubject = if ($TLS) {
                            $TLS.Subject
                        }
                        else {
                            $null
                        }

                        TLSSubjectCN = if ($TLS) {
                            $TLS.SubjectCN
                        }
                        else {
                            $null
                        }

                        TLSIssuer = if ($TLS) {
                            $TLS.Issuer
                        }
                        else {
                            $null
                        }

                        TLSNotBefore = if ($TLS) {
                            $TLS.NotBefore
                        }
                        else {
                            $null
                        }

                        TLSNotAfter = if ($TLS) {
                            $TLS.NotAfter
                        }
                        else {
                            $null
                        }

                        TLSSHA256 = if ($TLS) {
                            $TLS.SHA256
                        }
                        else {
                            $null
                        }

                        TLSSAN = if ($TLS) {
                            $TLS.SAN -join ";"
                        }
                        else {
                            $null
                        }

                        CertificateMatchesCT = `
                            $CertificateMatchesCT
                    }
                }
            }
            else {

                $ProbeResults += [PSCustomObject]@{

                    Domain = $Name

                    Resolved = $DNS.Resolved

                    IPv4 = (
                        $DNS.IPv4 -join ";"
                    )

                    IPv6 = (
                        $DNS.IPv6 -join ";"
                    )

                    CNAME = (
                        $DNS.CNAME -join ";"
                    )

                    HTTP = $HTTP.Reachable

                    HTTPStatus = $HTTP.Status

                    HTTPServer = $HTTP.Server

                    HTTPTitle = $HTTP.Title

                    HTTPRedirect = $HTTP.Location

                    HTTPS = $HTTPS.Reachable

                    HTTPSStatus = $HTTPS.Status

                    HTTPSServer = $HTTPS.Server

                    HTTPSTitle = $HTTPS.Title

                    HTTPSRedirect = $HTTPS.Location

                    TLS = [bool]$TLS

                    TLSProtocol = if ($TLS) {
                        $TLS.Protocol
                    }
                    else {
                        $null
                    }

                    TLSSubject = if ($TLS) {
                        $TLS.Subject
                    }
                    else {
                        $null
                    }

                    TLSSubjectCN = if ($TLS) {
                        $TLS.SubjectCN
                    }
                    else {
                        $null
                    }

                    TLSIssuer = if ($TLS) {
                        $TLS.Issuer
                    }
                    else {
                        $null
                    }

                    TLSNotBefore = if ($TLS) {
                        $TLS.NotBefore
                    }
                    else {
                        $null
                    }

                    TLSNotAfter = if ($TLS) {
                        $TLS.NotAfter
                    }
                    else {
                        $null
                    }

                    TLSSHA256 = if ($TLS) {
                        $TLS.SHA256
                    }
                    else {
                        $null
                    }

                    TLSSAN = if ($TLS) {
                        $TLS.SAN -join ";"
                    }
                    else {
                        $null
                    }

                    CertificateMatchesCT = `
                        $CertificateMatchesCT
                }
            }
        }


        Write-Progress `
            -Activity "Probing CT discovered hosts" `
            -Completed


        $ProbeResults = @(
            $ProbeResults |
                Sort-Object Domain, IPAddress
        )


        if ($ExportCsv) {

            $ProbeResults |
                Export-Csv `
                    -Path $ExportCsv `
                    -NoTypeInformation `
                    -Encoding UTF8
        }


        return @($ProbeResults)
    }


    # ==============================================================
    # RESOLVE ONLY
    # ==============================================================

    if (
        $PSCmdlet.ParameterSetName -eq "Domain" -and
        $Resolve
    ) {

        $ResolveNames = @(
            $Names |
                ForEach-Object {

                    $N = [string]$_

                    if ($N.StartsWith("*.")) {
                        $N = $N.Substring(2)
                    }

                    $N

                } |
                Where-Object { $_ } |
                Sort-Object -Unique
        )


        $ResolvedResults = @()

        $Current = 0


        foreach ($Name in $ResolveNames) {

            $Current++


            Write-Progress `
                -Activity "Resolving CT discovered domains" `
                -Status (
                    "{0} / {1} - {2}" -f
                    $Current,
                    $ResolveNames.Count,
                    $Name
                ) `
                -PercentComplete (
                    ($Current / $ResolveNames.Count) * 100
                )


            $DNS = Resolve-DBCTName -Name $Name


            if ($IncludeIP) {

                $AllIPs = @()

                $AllIPs += @($DNS.IPv4)
                $AllIPs += @($DNS.IPv6)

                $AllIPs = @(
                    $AllIPs |
                        Where-Object { $_ } |
                        Sort-Object -Unique
                )


                if ($AllIPs.Count -gt 0) {

                    foreach ($IP in $AllIPs) {

                        $ResolvedResults += [PSCustomObject]@{

                            Domain = $Name

                            Resolved = $true

                            IPAddress = $IP

                            CNAME = (
                                $DNS.CNAME -join ";"
                            )
                        }
                    }
                }
                else {

                    $ResolvedResults += [PSCustomObject]@{

                        Domain = $Name

                        Resolved = $false

                        IPAddress = $null

                        CNAME = (
                            $DNS.CNAME -join ";"
                        )
                    }
                }
            }
            else {

                $ResolvedResults += [PSCustomObject]@{

                    Domain = $Name

                    Resolved = $DNS.Resolved

                    IPv4 = (
                        $DNS.IPv4 -join ";"
                    )

                    IPv6 = (
                        $DNS.IPv6 -join ";"
                    )

                    CNAME = (
                        $DNS.CNAME -join ";"
                    )
                }
            }
        }


        Write-Progress `
            -Activity "Resolving CT discovered domains" `
            -Completed


        if ($ExportCsv) {

            $ResolvedResults |
                Export-Csv `
                    -Path $ExportCsv `
                    -NoTypeInformation `
                    -Encoding UTF8
        }


        return @($ResolvedResults)
    }


    # ==============================================================
    # NORMAL SEARCH OUTPUT
    # ==============================================================

    $FinalResults = @(
        $Processed |
            Sort-Object CertificateId, Domain -Unique
    )


    if ($ExportCsv) {

        $FinalResults |
            Select-Object * |
            Export-Csv `
                -Path $ExportCsv `
                -NoTypeInformation `
                -Encoding UTF8
    }


    return @($FinalResults)
}