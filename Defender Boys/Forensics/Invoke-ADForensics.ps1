function Invoke-ADForensicChanges {
    <#
    .SYNOPSIS
        Read-only Active Directory forensic collection to normalized and per-type CSV files.

    .DESCRIPTION
        Always exports separate CSV files for all users, all computers, and all groups.
        Also exports one normalized CSV containing every row with a Type column.

        Every row includes ExecutionGuid and CollectionServer so data can be compared
        between DCs, restored images, and repeated script executions.

        GPO collection is skipped unless -CollectGPOs is set.
        Local C:\Users file inventory is optional with -IncludeUserProfileFileInventory.
    .EXAMPLE
        Invoke-ADForensicChanges -OutputPath C:\Temp\ADCase
        Invoke-ADForensicChanges -OutputPath "C:\Exports\AD-Forensic" -CollectGPOs -IncludeGpoXmlReports -IncludeSysvolScan -IncludeAclDetails -IncludeDeletedObjects -IncludeUserProfileFileInventory -UserProfilePath "C:\Users" -UserProfileFileDepth 3 -IncludeUserProfileFileHashes
    .NOTES
        Author: Defender Boys
        @MattiasBorg82
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$OutputPath = ".\AD-Forensic-Export",

        [Parameter(Mandatory = $false)]
        [datetime]$ChangedSince,

        [Parameter(Mandatory = $false)]
        [string]$Server,

        [Parameter(Mandatory = $false)]
        [switch]$CollectGPOs,

        [Parameter(Mandatory = $false)]
        [switch]$IncludeGpoXmlReports,

        [Parameter(Mandatory = $false)]
        [switch]$IncludeSysvolScan,

        [Parameter(Mandatory = $false)]
        [switch]$IncludeAclDetails,

        [Parameter(Mandatory = $false)]
        [switch]$IncludeDeletedObjects,

        [Parameter(Mandatory = $false)]
        [switch]$IncludeUserProfileFileInventory,

        [Parameter(Mandatory = $false)]
        [string]$UserProfilePath = "C:\Users",

        [Parameter(Mandatory = $false)]
        [int]$UserProfileFileDepth = 3,

        [Parameter(Mandatory = $false)]
        [switch]$IncludeUserProfileFileHashes,

        [Parameter(Mandatory = $false)]
        [int]$LargeValueLimit = 32767,

        [Parameter(Mandatory = $false)]
        [string]$ExecutionGuid = ([guid]::NewGuid().Guid)
    )

    begin {
        Set-StrictMode -Version 2.0
        $ErrorActionPreference = "Stop"

        $script:ExecutionGuid = $ExecutionGuid
        $script:CollectionServer = $env:COMPUTERNAME
        $script:Rows = New-Object System.Collections.Generic.List[object]
        $script:Warnings = New-Object System.Collections.Generic.List[string]

        function Write-Stage {
            param([string]$Message)
            Write-Host ("[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message) -ForegroundColor Cyan
        }

        function Write-Ok {
            param([string]$Message)
            Write-Host ("[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message) -ForegroundColor Green
        }

        function Write-WarnLocal {
            param([string]$Message)
            Write-Host ("[{0}] WARNING: {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message) -ForegroundColor Yellow
            $script:Warnings.Add($Message) | Out-Null
            Add-Row -Type "Warnings" -Name "Warning" -Finding $Message -Severity "Info" -Source "Script"
        }

        function ConvertTo-FlatString {
            param([object]$Value)
            if ($null -eq $Value) { return "" }
            if ($Value -is [string]) { return $Value }
            if ($Value -is [System.Collections.IEnumerable]) {
                return (($Value | ForEach-Object { [string]$_ }) -join ";")
            }
            return [string]$Value
        }

        function ConvertTo-IsoString {
            param([object]$Value)
            try {
                if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return "" }
                if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString("o") }
                return ([datetime]$Value).ToUniversalTime().ToString("o")
            }
            catch { return ConvertTo-FlatString $Value }
        }

        function ConvertTo-FileTimeDateString {
            param([object]$Value)
            try {
                if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return "" }
                $i = [int64]$Value
                if ($i -le 0) { return "" }
                return ([datetime]::FromFileTimeUtc($i)).ToString("o")
            }
            catch { return "" }
        }

        function ConvertTo-UacFlags {
            param([int]$Uac)
            $flags = New-Object System.Collections.Generic.List[string]
            $map = @{
                0x00000002 = "ACCOUNTDISABLE"
                0x00000010 = "LOCKOUT"
                0x00000020 = "PASSWD_NOTREQD"
                0x00000080 = "ENCRYPTED_TEXT_PWD_ALLOWED"
                0x00000200 = "NORMAL_ACCOUNT"
                0x00001000 = "WORKSTATION_TRUST_ACCOUNT"
                0x00002000 = "SERVER_TRUST_ACCOUNT"
                0x00010000 = "DONT_EXPIRE_PASSWORD"
                0x00040000 = "SMARTCARD_REQUIRED"
                0x00080000 = "TRUSTED_FOR_DELEGATION"
                0x00100000 = "NOT_DELEGATED"
                0x00200000 = "USE_DES_KEY_ONLY"
                0x00400000 = "DONT_REQ_PREAUTH"
                0x00800000 = "PASSWORD_EXPIRED"
                0x01000000 = "TRUSTED_TO_AUTH_FOR_DELEGATION"
                0x04000000 = "PARTIAL_SECRETS_ACCOUNT"
            }
            foreach ($key in $map.Keys) {
                if (($Uac -band [int]$key) -ne 0) { $flags.Add($map[$key]) | Out-Null }
            }
            return ($flags | Sort-Object) -join ";"
        }

        function ConvertTo-EncryptionTypes {
            param([object]$Value)
            if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) {
                return "Not set - domain defaults may apply; RC4 may be possible depending on policy"
            }
            $v = [int]$Value
            $types = New-Object System.Collections.Generic.List[string]
            if (($v -band 0x1) -ne 0) { $types.Add("DES_CBC_CRC") | Out-Null }
            if (($v -band 0x2) -ne 0) { $types.Add("DES_CBC_MD5") | Out-Null }
            if (($v -band 0x4) -ne 0) { $types.Add("RC4_HMAC") | Out-Null }
            if (($v -band 0x8) -ne 0) { $types.Add("AES128_CTS_HMAC_SHA1_96") | Out-Null }
            if (($v -band 0x10) -ne 0) { $types.Add("AES256_CTS_HMAC_SHA1_96") | Out-Null }
            if (($v -band 0x20) -ne 0) { $types.Add("FAST_SUPPORTED") | Out-Null }
            if (($v -band 0x40) -ne 0) { $types.Add("COMPOUND_IDENTITY_SUPPORTED") | Out-Null }
            if (($v -band 0x80) -ne 0) { $types.Add("CLAIMS_SUPPORTED") | Out-Null }
            if (($v -band 0x100) -ne 0) { $types.Add("RESOURCE_SID_COMPRESSION_DISABLED") | Out-Null }
            return ($types -join ";")
        }

        function Test-DescriptionSecret {
            param([string]$Text)
            if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
            return ($Text -match "passw(or)?d\s*[:=]|pwd\s*[:=]|secret\s*[:=]|token\s*[:=]|api[_ -]?key|client[_ -]?secret|credential|login\s*[:=]")
        }

        function Get-RiskForAccount {
            param(
                [int]$Uac,
                [object]$EncTypes,
                [object[]]$Spns,
                [string]$Description,
                [bool]$AdminCount
            )
            $risk = New-Object System.Collections.Generic.List[string]
            if (($Uac -band 0x20) -ne 0) { $risk.Add("PasswordNotRequired") | Out-Null }
            if (($Uac -band 0x80) -ne 0) { $risk.Add("ReversiblePasswordEncryptionAllowed") | Out-Null }
            if (($Uac -band 0x10000) -ne 0) { $risk.Add("PasswordNeverExpires") | Out-Null }
            if (($Uac -band 0x200000) -ne 0) { $risk.Add("DESOnly") | Out-Null }
            if (($Uac -band 0x400000) -ne 0) { $risk.Add("DoesNotRequirePreauth") | Out-Null }
            if (($Uac -band 0x80000) -ne 0) { $risk.Add("UnconstrainedDelegation") | Out-Null }
            if (($Uac -band 0x1000000) -ne 0) { $risk.Add("ConstrainedDelegationProtocolTransition") | Out-Null }
            if ($Spns -and $Spns.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace((ConvertTo-FlatString $Spns))) { $risk.Add("HasSPN") | Out-Null }
            if (Test-DescriptionSecret -Text $Description) { $risk.Add("DescriptionMayContainSecret") | Out-Null }
            if ($AdminCount) { $risk.Add("AdminCount1") | Out-Null }
            $enc = ConvertTo-EncryptionTypes -Value $EncTypes
            if ($enc -match "RC4" -or $enc -match "Not set") { $risk.Add("RC4Possible") | Out-Null }
            if ($enc -notmatch "AES128" -and $enc -notmatch "AES256") { $risk.Add("AESNotExplicitlyEnabled") | Out-Null }
            return ($risk | Sort-Object -Unique) -join ";"
        }

        function Get-SeverityFromFinding {
            param([string]$Finding)
            if ([string]::IsNullOrWhiteSpace($Finding)) { return "Info" }
            if ($Finding -match "DescriptionMayContainSecret|DoesNotRequirePreauth|UnconstrainedDelegation|ReversiblePasswordEncryptionAllowed|DESOnly|GPPPassword|AdminSDHolderDangerousAcl|PotentiallyDangerous") { return "High" }
            if ($Finding -match "PasswordNeverExpires|PasswordNotRequired|RC4Possible|AESNotExplicitlyEnabled|HasSPN|AdminCount1|Delegation|ACL|Privileged") { return "Medium" }
            return "Info"
        }

        function Get-SafeJson {
            param([object]$InputObject)
            try { return ($InputObject | ConvertTo-Json -Depth 6 -Compress) }
            catch { return "" }
        }

        function Add-Row {
            param(
                [string]$Type,
                [string]$Name = "",
                [string]$SamAccountName = "",
                [string]$DistinguishedName = "",
                [string]$ObjectClass = "",
                [string]$ObjectGuid = "",
                [string]$Sid = "",
                [string]$WhenCreated = "",
                [string]$WhenChanged = "",
                [string]$LastLogonTimestamp = "",
                [string]$LastLogonDate = "",
                [string]$Enabled = "",
                [string]$Description = "",
                [string]$UserAccountControl = "",
                [string]$UserAccountControlFlags = "",
                [string]$ServicePrincipalNames = "",
                [string]$MemberOf = "",
                [string]$Members = "",
                [string]$PrimaryGroupId = "",
                [string]$AdminCount = "",
                [string]$PasswordLastSet = "",
                [string]$PasswordNeverExpires = "",
                [string]$DoesNotRequirePreAuth = "",
                [string]$TrustedForDelegation = "",
                [string]$TrustedToAuthForDelegation = "",
                [string]$AllowedToDelegateTo = "",
                [string]$AllowedToActOnBehalfOfOtherIdentity = "",
                [string]$SupportedEncryptionTypesRaw = "",
                [string]$SupportedEncryptionTypes = "",
                [string]$IPv4Address = "",
                [string]$OperatingSystem = "",
                [string]$OperatingSystemVersion = "",
                [string]$DnsHostName = "",
                [string]$GpoId = "",
                [string]$GpoDisplayName = "",
                [string]$GpoStatus = "",
                [string]$GpoOwner = "",
                [string]$GpoPath = "",
                [string]$GpoLinks = "",
                [string]$FilePath = "",
                [string]$FileName = "",
                [string]$FileExtension = "",
                [string]$FileLength = "",
                [string]$FileCreationTimeUtc = "",
                [string]$FileLastWriteTimeUtc = "",
                [string]$FileLastAccessTimeUtc = "",
                [string]$FileAttributes = "",
                [string]$FileOwner = "",
                [string]$FileSha256 = "",
                [string]$AclIdentity = "",
                [string]$AclRights = "",
                [string]$AclAccessType = "",
                [string]$AclInherited = "",
                [string]$AclObjectType = "",
                [string]$AclInheritanceType = "",
                [string]$Finding = "",
                [string]$Severity = "",
                [string]$Source = "",
                [string]$Raw = ""
            )

            if ([string]::IsNullOrWhiteSpace($Severity)) { $Severity = Get-SeverityFromFinding -Finding $Finding }

            $script:Rows.Add([pscustomobject]@{
                    ExecutionGuid                       = $script:ExecutionGuid
                    CollectionServer                    = $script:CollectionServer
                    Type                                = $Type
                    Name                                = $Name
                    SamAccountName                      = $SamAccountName
                    DistinguishedName                   = $DistinguishedName
                    ObjectClass                         = $ObjectClass
                    ObjectGuid                          = $ObjectGuid
                    Sid                                 = $Sid
                    WhenCreated                         = $WhenCreated
                    WhenChanged                         = $WhenChanged
                    LastLogonTimestamp                  = $LastLogonTimestamp
                    LastLogonDate                       = $LastLogonDate
                    Enabled                             = $Enabled
                    Description                         = $Description
                    UserAccountControl                  = $UserAccountControl
                    UserAccountControlFlags             = $UserAccountControlFlags
                    ServicePrincipalNames               = $ServicePrincipalNames
                    MemberOf                            = $MemberOf
                    Members                             = $Members
                    PrimaryGroupId                      = $PrimaryGroupId
                    AdminCount                          = $AdminCount
                    PasswordLastSet                     = $PasswordLastSet
                    PasswordNeverExpires                = $PasswordNeverExpires
                    DoesNotRequirePreAuth               = $DoesNotRequirePreAuth
                    TrustedForDelegation                = $TrustedForDelegation
                    TrustedToAuthForDelegation          = $TrustedToAuthForDelegation
                    AllowedToDelegateTo                 = $AllowedToDelegateTo
                    AllowedToActOnBehalfOfOtherIdentity = $AllowedToActOnBehalfOfOtherIdentity
                    SupportedEncryptionTypesRaw         = $SupportedEncryptionTypesRaw
                    SupportedEncryptionTypes            = $SupportedEncryptionTypes
                    IPv4Address                         = $IPv4Address
                    OperatingSystem                     = $OperatingSystem
                    OperatingSystemVersion              = $OperatingSystemVersion
                    DnsHostName                         = $DnsHostName
                    GpoId                               = $GpoId
                    GpoDisplayName                      = $GpoDisplayName
                    GpoStatus                           = $GpoStatus
                    GpoOwner                            = $GpoOwner
                    GpoPath                             = $GpoPath
                    GpoLinks                            = $GpoLinks
                    FilePath                            = $FilePath
                    FileName                            = $FileName
                    FileExtension                       = $FileExtension
                    FileLength                          = $FileLength
                    FileCreationTimeUtc                 = $FileCreationTimeUtc
                    FileLastWriteTimeUtc                = $FileLastWriteTimeUtc
                    FileLastAccessTimeUtc               = $FileLastAccessTimeUtc
                    FileAttributes                      = $FileAttributes
                    FileOwner                           = $FileOwner
                    FileSha256                          = $FileSha256
                    AclIdentity                         = $AclIdentity
                    AclRights                           = $AclRights
                    AclAccessType                       = $AclAccessType
                    AclInherited                        = $AclInherited
                    AclObjectType                       = $AclObjectType
                    AclInheritanceType                  = $AclInheritanceType
                    Finding                             = $Finding
                    Severity                            = $Severity
                    Source                              = $Source
                    Raw                                 = $Raw
                }) | Out-Null
        }

        function Get-AdParams {
            $params = @{}
            if (-not [string]::IsNullOrWhiteSpace($Server)) { $params.Server = $Server }
            return $params
        }

        function Invoke-TypeCsv {
            param(
                [string]$Type,
                [string]$Path
            )
            $items = @($script:Rows | Where-Object { $_.Type -eq $Type })
            if ($items.Count -gt 0) {
                $items | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
            }
            else {
                @([pscustomobject]@{
                        ExecutionGuid    = $script:ExecutionGuid
                        CollectionServer = $script:CollectionServer
                        Type             = $Type
                        Name             = ""
                        Finding          = "No rows collected"
                        Severity         = "Info"
                        Source           = "Invoke-TypeCsv"
                    }) | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
            }
        }

        Write-Stage "Starting AD forensic export"
        Write-Host "ExecutionGuid: $script:ExecutionGuid" -ForegroundColor Gray
        Write-Host "CollectionServer: $script:CollectionServer" -ForegroundColor Gray
        Write-Host "OutputPath: $OutputPath" -ForegroundColor Gray
        if ($CollectGPOs) { Write-Host "GPO collection: enabled" -ForegroundColor Gray } else { Write-Host "GPO collection: skipped. Use -CollectGPOs to enable." -ForegroundColor Gray }

        if (-not (Test-Path -LiteralPath $OutputPath)) {
            New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
        }

        try { Import-Module ActiveDirectory -ErrorAction Stop }
        catch { throw "ActiveDirectory PowerShell module is required. Install RSAT AD tools or run on a DC. Error: $($_.Exception.Message)" }

        $adParams = Get-AdParams
        $script:Domain = Get-ADDomain @adParams
        $script:Forest = Get-ADForest @adParams
        $script:DomainDn = $script:Domain.DistinguishedName
        $script:ConfigDn = $script:Forest.PartitionsContainer -replace '^CN=Partitions,', ''

        Add-Row -Type "Domain" -Name $script:Domain.DNSRoot -DistinguishedName $script:DomainDn -ObjectGuid (ConvertTo-FlatString $script:Domain.ObjectGUID) -Sid (ConvertTo-FlatString $script:Domain.DomainSID) -Source "Get-ADDomain" -Raw (Get-SafeJson $script:Domain)
    }

    process {
        
        $baseProps = @(
            "whenCreated",
            "whenChanged",
            "description",
            "adminCount",
            "memberOf",
            "member",
            "servicePrincipalName",
            "lastLogonTimestamp",
            "lastLogonDate",
            "userAccountControl",
            "msDS-SupportedEncryptionTypes",
            "msDS-AllowedToDelegateTo",
            "msDS-AllowedToActOnBehalfOfOtherIdentity",
            "primaryGroupID",
            "pwdLastSet",
            "objectSid",
            "objectGUID",
            "sAMAccountName",
            "distinguishedName"
        )

        $userProps = @(
            $baseProps +
            @(
                "Enabled",
                "PasswordLastSet",
                "PasswordNeverExpires",
                "DoesNotRequirePreAuth",
                "TrustedForDelegation",
                "TrustedToAuthForDelegation"
            )
        )

        $computerProps = @(
            $baseProps +
            @(
                "Enabled",
                "OperatingSystem",
                "OperatingSystemVersion",
                "DNSHostName",
                "IPv4Address",
                "PasswordLastSet",
                "TrustedForDelegation",
                "TrustedToAuthForDelegation",
                "PrincipalsAllowedToDelegateToAccount"
            )
        )

        $groupProps = @(
            $baseProps
        )

        $adParams = Get-AdParams

        if ($PSBoundParameters.ContainsKey("ChangedSince")) {

            $ldapDate = $ChangedSince.ToUniversalTime().ToString("yyyyMMddHHmmss.0Z")

            Write-Host "ChangedSince filter: $($ChangedSince.ToUniversalTime().ToString('o'))" -ForegroundColor Gray
          

            $users = Get-ADUser @adParams `
                -LDAPFilter "(whenChanged>=$ldapDate)" `
                -Properties $userProps
        }
        else {

            $users = Get-ADUser @adParams `
                -Filter * `
                -Properties $userProps
        }

  

        Write-Stage "Collecting all users"
        try {
            $userProps = @($baseProps + @("Enabled", "PasswordLastSet", "PasswordNeverExpires", "DoesNotRequirePreAuth", "TrustedForDelegation", "TrustedToAuthForDelegation"))
            $users = Get-ADUser @adParams -Filter * -Properties $userProps
            foreach ($u in $users) {
                $uac = 0
                if ($null -ne $u.userAccountControl) { $uac = [int]$u.userAccountControl }
                $finding = Get-RiskForAccount -Uac $uac -EncTypes $u.'msDS-SupportedEncryptionTypes' -Spns @($u.servicePrincipalName) -Description $u.Description -AdminCount ([string]$u.AdminCount -eq "1")
                Add-Row -Type "Users" -Name $u.Name -SamAccountName $u.SamAccountName -DistinguishedName $u.DistinguishedName -ObjectClass "user" -ObjectGuid (ConvertTo-FlatString $u.ObjectGUID) -Sid (ConvertTo-FlatString $u.SID) -WhenCreated (ConvertTo-IsoString $u.WhenCreated) -WhenChanged (ConvertTo-IsoString $u.WhenChanged) -LastLogonTimestamp (ConvertTo-FileTimeDateString $u.lastLogonTimestamp) -LastLogonDate (ConvertTo-IsoString $u.LastLogonDate) -Enabled (ConvertTo-FlatString $u.Enabled) -Description $u.Description -UserAccountControl (ConvertTo-FlatString $u.userAccountControl) -UserAccountControlFlags (ConvertTo-UacFlags -Uac $uac) -ServicePrincipalNames (ConvertTo-FlatString $u.servicePrincipalName) -MemberOf (ConvertTo-FlatString $u.MemberOf) -PrimaryGroupId (ConvertTo-FlatString $u.primaryGroupID) -AdminCount (ConvertTo-FlatString $u.AdminCount) -PasswordLastSet (ConvertTo-IsoString $u.PasswordLastSet) -PasswordNeverExpires (ConvertTo-FlatString $u.PasswordNeverExpires) -DoesNotRequirePreAuth (ConvertTo-FlatString $u.DoesNotRequirePreAuth) -TrustedForDelegation (ConvertTo-FlatString $u.TrustedForDelegation) -TrustedToAuthForDelegation (ConvertTo-FlatString $u.TrustedToAuthForDelegation) -AllowedToDelegateTo (ConvertTo-FlatString $u.'msDS-AllowedToDelegateTo') -AllowedToActOnBehalfOfOtherIdentity (ConvertTo-FlatString $u.'msDS-AllowedToActOnBehalfOfOtherIdentity') -SupportedEncryptionTypesRaw (ConvertTo-FlatString $u.'msDS-SupportedEncryptionTypes') -SupportedEncryptionTypes (ConvertTo-EncryptionTypes -Value $u.'msDS-SupportedEncryptionTypes') -Finding $finding -Source "Get-ADUser" -Raw (Get-SafeJson $u)
            }
            Write-Ok "Collected users: $($users.Count)"
        }
        catch { Write-WarnLocal "User collection failed: $($_.Exception.Message)" }

        Write-Stage "Collecting all computers"
        try {
            $computerProps = $baseProps + @("Enabled", "OperatingSystem", "OperatingSystemVersion", "DNSHostName", "IPv4Address", "PasswordLastSet", "TrustedForDelegation", "TrustedToAuthForDelegation")
            $computers = Get-ADComputer @adParams -Filter * -Properties $computerProps
            foreach ($c in $computers) {
                $uac = 0
                if ($null -ne $c.userAccountControl) { $uac = [int]$c.userAccountControl }
                $finding = Get-RiskForAccount -Uac $uac -EncTypes $c.'msDS-SupportedEncryptionTypes' -Spns @($c.servicePrincipalName) -Description $c.Description -AdminCount ([string]$c.AdminCount -eq "1")
                Add-Row -Type "Computers" -Name $c.Name -SamAccountName $c.SamAccountName -DistinguishedName $c.DistinguishedName -ObjectClass "computer" -ObjectGuid (ConvertTo-FlatString $c.ObjectGUID) -Sid (ConvertTo-FlatString $c.SID) -WhenCreated (ConvertTo-IsoString $c.WhenCreated) -WhenChanged (ConvertTo-IsoString $c.WhenChanged) -LastLogonTimestamp (ConvertTo-FileTimeDateString $c.lastLogonTimestamp) -LastLogonDate (ConvertTo-IsoString $c.LastLogonDate) -Enabled (ConvertTo-FlatString $c.Enabled) -Description $c.Description -UserAccountControl (ConvertTo-FlatString $c.userAccountControl) -UserAccountControlFlags (ConvertTo-UacFlags -Uac $uac) -ServicePrincipalNames (ConvertTo-FlatString $c.servicePrincipalName) -MemberOf (ConvertTo-FlatString $c.MemberOf) -PrimaryGroupId (ConvertTo-FlatString $c.primaryGroupID) -AdminCount (ConvertTo-FlatString $c.AdminCount) -PasswordLastSet (ConvertTo-IsoString $c.PasswordLastSet) -TrustedForDelegation (ConvertTo-FlatString $c.TrustedForDelegation) -TrustedToAuthForDelegation (ConvertTo-FlatString $c.TrustedToAuthForDelegation) -AllowedToDelegateTo (ConvertTo-FlatString $c.'msDS-AllowedToDelegateTo') -AllowedToActOnBehalfOfOtherIdentity (ConvertTo-FlatString $c.'msDS-AllowedToActOnBehalfOfOtherIdentity') -SupportedEncryptionTypesRaw (ConvertTo-FlatString $c.'msDS-SupportedEncryptionTypes') -SupportedEncryptionTypes (ConvertTo-EncryptionTypes -Value $c.'msDS-SupportedEncryptionTypes') -IPv4Address (ConvertTo-FlatString $c.IPv4Address) -OperatingSystem (ConvertTo-FlatString $c.OperatingSystem) -OperatingSystemVersion (ConvertTo-FlatString $c.OperatingSystemVersion) -DnsHostName (ConvertTo-FlatString $c.DNSHostName) -Finding $finding -Source "Get-ADComputer" -Raw (Get-SafeJson $c)
            }
            Write-Ok "Collected computers: $($computers.Count)"
        }
        catch { Write-WarnLocal "Computer collection failed: $($_.Exception.Message)" }

        Write-Stage "Collecting all groups"
        try {
            $groupProps = @("whenCreated", "whenChanged", "description", "adminCount", "memberOf", "member", "servicePrincipalName", "objectSid", "objectGUID", "sAMAccountName", "distinguishedName")
            $groups = Get-ADGroup @adParams -Filter * -Properties $groupProps
            foreach ($g in $groups) {
                $finding = ""
                if ([string]$g.AdminCount -eq "1") { $finding = "AdminCount1" }
                if (Test-DescriptionSecret -Text $g.Description) {
                    if ($finding) { $finding += ";" }
                    $finding += "DescriptionMayContainSecret"
                }
                Add-Row -Type "Groups" -Name $g.Name -SamAccountName $g.SamAccountName -DistinguishedName $g.DistinguishedName -ObjectClass "group" -ObjectGuid (ConvertTo-FlatString $g.ObjectGUID) -Sid (ConvertTo-FlatString $g.SID) -WhenCreated (ConvertTo-IsoString $g.WhenCreated) -WhenChanged (ConvertTo-IsoString $g.WhenChanged) -Description $g.Description -ServicePrincipalNames (ConvertTo-FlatString $g.servicePrincipalName) -MemberOf (ConvertTo-FlatString $g.MemberOf) -Members (ConvertTo-FlatString $g.Member) -AdminCount (ConvertTo-FlatString $g.AdminCount) -Finding $finding -Source "Get-ADGroup" -Raw (Get-SafeJson $g)
            }
            Write-Ok "Collected groups: $($groups.Count)"
        }
        catch { Write-WarnLocal "Group collection failed: $($_.Exception.Message)" }

        Write-Stage "Collecting privileged group membership"
        try {
            $privGroups = @("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Server Operators", "Backup Operators", "Print Operators", "DnsAdmins", "Group Policy Creator Owners", "Protected Users", "Key Admins", "Enterprise Key Admins")
            foreach ($pg in $privGroups) {
                try {
                    $group = Get-ADGroup @adParams -Identity $pg -ErrorAction Stop
                    $members = @(Get-ADGroupMember @adParams -Identity $group.DistinguishedName -Recursive -ErrorAction Stop)
                    foreach ($m in $members) {
                        Add-Row -Type "PrivilegedGroupMembers" -Name $m.Name -SamAccountName (ConvertTo-FlatString $m.SamAccountName) -DistinguishedName $m.DistinguishedName -ObjectClass $m.ObjectClass -ObjectGuid (ConvertTo-FlatString $m.ObjectGUID) -Members $pg -Finding "MemberOfPrivilegedGroup" -Severity "High" -Source "Get-ADGroupMember"
                    }
                }
                catch { }
            }
            Write-Ok "Collected privileged group membership"
        }
        catch { Write-WarnLocal "Privileged group member collection failed: $($_.Exception.Message)" }

        Write-Stage "Collecting AdminSDHolder metadata"
        try {
            $adminSdHolderDn = "CN=AdminSDHolder,CN=System,$script:DomainDn"
            $adminSdHolderProps = @("whenCreated", "whenChanged")
            $adminSdHolder = Get-ADObject @adParams -Identity $adminSdHolderDn -Properties $adminSdHolderProps
            Add-Row -Type "AdminSDHolder" -Name "AdminSDHolder" -DistinguishedName $adminSdHolderDn -ObjectClass "container" -WhenCreated (ConvertTo-IsoString $adminSdHolder.whenCreated) -WhenChanged (ConvertTo-IsoString $adminSdHolder.whenChanged) -Finding "ReviewAdminSDHolderForPersistence" -Severity "High" -Source "Get-ADObject"

            if ($IncludeAclDetails) {
                $acl = Get-Acl -Path ("AD:\" + $adminSdHolderDn)
                foreach ($ace in $acl.Access) {
                    $finding = "AdminSDHolderAcl"
                    if (($ace.ActiveDirectoryRights -match "GenericAll|WriteDacl|WriteOwner|CreateChild|DeleteChild|ExtendedRight|WriteProperty") -and $ace.AccessControlType -eq "Allow") { $finding = "AdminSDHolderDangerousAcl" }
                    Add-Row -Type "AdminSDHolderAcl" -Name "AdminSDHolder" -DistinguishedName $adminSdHolderDn -AclIdentity (ConvertTo-FlatString $ace.IdentityReference) -AclRights (ConvertTo-FlatString $ace.ActiveDirectoryRights) -AclAccessType (ConvertTo-FlatString $ace.AccessControlType) -AclInherited (ConvertTo-FlatString $ace.IsInherited) -AclObjectType (ConvertTo-FlatString $ace.ObjectType) -AclInheritanceType (ConvertTo-FlatString $ace.InheritanceType) -Finding $finding -Source "Get-Acl AD AdminSDHolder" -Raw (Get-SafeJson $ace)
                }
            }
            Write-Ok "Collected AdminSDHolder"
        }
        catch { Write-WarnLocal "AdminSDHolder collection failed: $($_.Exception.Message)" }

        if ($IncludeAclDetails) {
            Write-Stage "Collecting high-value AD ACLs"
            try {
                $targets = @(
                    @{ Name = "DomainRoot"; Dn = $script:DomainDn },
                    @{ Name = "Configuration"; Dn = $script:ConfigDn },
                    @{ Name = "System"; Dn = "CN=System,$script:DomainDn" },
                    @{ Name = "Users"; Dn = "CN=Users,$script:DomainDn" },
                    @{ Name = "Computers"; Dn = "CN=Computers,$script:DomainDn" },
                    @{ Name = "DomainControllers"; Dn = "OU=Domain Controllers,$script:DomainDn" }
                )
                foreach ($target in $targets) {
                    try {
                        $acl = Get-Acl -Path ("AD:\" + $target.Dn)
                        foreach ($ace in $acl.Access) {
                            if ($ace.IsInherited) { continue }
                            $finding = "ExplicitAcl"
                            if ($ace.AccessControlType -eq "Allow" -and [string]$ace.ActiveDirectoryRights -match "GenericAll|WriteDacl|WriteOwner|AllExtendedRights|ExtendedRight|WriteProperty|CreateChild|DeleteChild") { $finding = "PotentiallyDangerousExplicitAcl" }
                            Add-Row -Type "DirectoryAcl" -Name $target.Name -DistinguishedName $target.Dn -AclIdentity (ConvertTo-FlatString $ace.IdentityReference) -AclRights (ConvertTo-FlatString $ace.ActiveDirectoryRights) -AclAccessType (ConvertTo-FlatString $ace.AccessControlType) -AclInherited (ConvertTo-FlatString $ace.IsInherited) -AclObjectType (ConvertTo-FlatString $ace.ObjectType) -AclInheritanceType (ConvertTo-FlatString $ace.InheritanceType) -Finding $finding -Source "Get-Acl AD HighValueContainer" -Raw (Get-SafeJson $ace)
                        }
                    }
                    catch { Write-WarnLocal "ACL collection failed for $($target.Name): $($_.Exception.Message)" }
                }
                Write-Ok "Collected high-value ACLs"
            }
            catch { Write-WarnLocal "High-value ACL collection failed: $($_.Exception.Message)" }
        }

        if ($CollectGPOs) {
            Write-Stage "Collecting GPO AD objects and links"
            try {
                $gpoContainer = "CN=Policies,CN=System,$script:DomainDn"
                $gpoProps = @("displayName", "whenCreated", "whenChanged", "gPCFileSysPath", "gPCMachineExtensionNames", "gPCUserExtensionNames", "versionNumber", "flags")
                $gpoObjects = @(Get-ADObject @adParams -SearchBase $gpoContainer -LDAPFilter "(objectClass=groupPolicyContainer)" -Properties $gpoProps)
                foreach ($gpo in $gpoObjects) {
                    $finding = ""
                    if (($gpo.gPCMachineExtensionNames -match "cpassword") -or ($gpo.gPCUserExtensionNames -match "cpassword")) { $finding = "PossibleGppPasswordReference" }
                    Add-Row -Type "GpoAdObjects" -Name $gpo.DisplayName -DistinguishedName $gpo.DistinguishedName -ObjectClass "groupPolicyContainer" -ObjectGuid (ConvertTo-FlatString $gpo.ObjectGUID) -WhenCreated (ConvertTo-IsoString $gpo.whenCreated) -WhenChanged (ConvertTo-IsoString $gpo.whenChanged) -GpoId $gpo.Name -GpoDisplayName $gpo.DisplayName -GpoPath (ConvertTo-FlatString $gpo.gPCFileSysPath) -Finding $finding -Source "Get-ADObject groupPolicyContainer" -Raw (Get-SafeJson $gpo)
                }
                $gpoLinkProps = @("gPLink", "gPOptions", "whenChanged", "whenCreated")
                $linked = @(Get-ADObject @adParams -LDAPFilter "(|(objectClass=organizationalUnit)(objectClass=domainDNS)(objectClass=site))" -Properties $gpoLinkProps)
                foreach ($obj in $linked) {
                    if ([string]::IsNullOrWhiteSpace([string]$obj.gPLink)) { continue }
                    Add-Row -Type "GpoLinks" -Name $obj.Name -DistinguishedName $obj.DistinguishedName -ObjectClass $obj.ObjectClass -WhenCreated (ConvertTo-IsoString $obj.whenCreated) -WhenChanged (ConvertTo-IsoString $obj.whenChanged) -GpoLinks (ConvertTo-FlatString $obj.gPLink) -Finding "ReviewGpoLinks" -Source "Get-ADObject gPLink" -Raw (Get-SafeJson $obj)
                }
                Write-Ok "Collected GPO AD objects: $($gpoObjects.Count)"
            }
            catch { Write-WarnLocal "GPO AD object or link collection failed: $($_.Exception.Message)" }

            if ($IncludeGpoXmlReports) {
                Write-Stage "Collecting GPO XML reports"
                try {
                    Import-Module GroupPolicy -ErrorAction Stop
                    $gpoReportPath = Join-Path $OutputPath "GPO-XML-Reports"
                    if (-not (Test-Path -LiteralPath $gpoReportPath)) { New-Item -ItemType Directory -Path $gpoReportPath -Force | Out-Null }
                    $gpos = @(Get-GPO -All -Domain $script:Domain.DNSRoot)
                    foreach ($gpo in $gpos) {
                        try {
                            $safeName = ($gpo.DisplayName -replace '[\\/:*?"<>|]', '_')
                            $xmlPath = Join-Path $gpoReportPath ("{0}_{1}.xml" -f $safeName, $gpo.Id)
                            Get-GPOReport -Guid $gpo.Id -ReportType Xml -Path $xmlPath -Domain $script:Domain.DNSRoot
                            $xmlText = Get-Content -LiteralPath $xmlPath -Raw
                            $findings = New-Object System.Collections.Generic.List[string]
                            if ($xmlText -match "cpassword") { $findings.Add("GPPPasswordCPasswordFound") | Out-Null }
                            if ($xmlText -match "SeDebugPrivilege|SeImpersonatePrivilege|SeAssignPrimaryTokenPrivilege|SeTcbPrivilege") { $findings.Add("SensitiveUserRightAssignment") | Out-Null }
                            if ($xmlText -match "AutoLogon|DefaultPassword|password") { $findings.Add("PasswordStringInGpoReport") | Out-Null }
                            Add-Row -Type "GpoReports" -Name $gpo.DisplayName -GpoId (ConvertTo-FlatString $gpo.Id) -GpoDisplayName $gpo.DisplayName -GpoStatus (ConvertTo-FlatString $gpo.GpoStatus) -GpoOwner (ConvertTo-FlatString $gpo.Owner) -WhenCreated (ConvertTo-IsoString $gpo.CreationTime) -WhenChanged (ConvertTo-IsoString $gpo.ModificationTime) -GpoPath $xmlPath -Finding (($findings | Sort-Object -Unique) -join ";") -Source "Get-GPOReport" -Raw (Get-SafeJson $gpo)
                        }
                        catch { Write-WarnLocal "GPO XML report failed for $($gpo.DisplayName): $($_.Exception.Message)" }
                    }
                    Write-Ok "Collected GPO XML reports: $($gpos.Count)"
                }
                catch { Write-WarnLocal "GroupPolicy module not available or GPO report collection failed: $($_.Exception.Message)" }
            }

            if ($IncludeSysvolScan) {
                Write-Stage "Scanning SYSVOL policy files"
                try {
                    $sysvolPath = "\\$($script:Domain.DNSRoot)\SYSVOL\$($script:Domain.DNSRoot)\Policies"
                    if (Test-Path -LiteralPath $sysvolPath) {
                        $files = @(Get-ChildItem -LiteralPath $sysvolPath -Recurse -File -ErrorAction SilentlyContinue)
                        foreach ($file in $files) {
                            if ($file.Name -notmatch "Groups.xml|Services.xml|ScheduledTasks.xml|DataSources.xml|Printers.xml|Drives.xml|Registry.xml|Files.xml|Shortcuts.xml|.*\.inf|.*\.pol|.*\.xml|.*\.ini|.*\.txt|.*\.ps1|.*\.bat|.*\.cmd|.*\.vbs") { continue }
                            $finding = "SysvolPolicyFile"
                            $raw = ""
                            try {
                                if ($file.Length -le $LargeValueLimit) {
                                    $content = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop
                                    if ($content -match "cpassword") { $finding = "GPPPasswordCPasswordFound" }
                                    elseif ($content -match "password|DefaultPassword|AutoLogon|secret|token|apikey|api_key|client_secret") { $finding = "PossibleSecretInSysvolPolicyFile" }
                                    elseif ($file.Name -match "Groups.xml|Services.xml|ScheduledTasks.xml") { $finding = "InterestingGpoPreferenceFile" }
                                    $raw = $content
                                }
                            }
                            catch { }
                            Add-Row -Type "SysvolGpoFiles" -Name $file.Name -GpoPath $file.FullName -WhenCreated (ConvertTo-IsoString $file.CreationTimeUtc) -WhenChanged (ConvertTo-IsoString $file.LastWriteTimeUtc) -Finding $finding -Source "SYSVOL scan" -Raw $raw
                        }
                        Write-Ok "Scanned SYSVOL files"
                    }
                    else { Write-WarnLocal "SYSVOL path not reachable: $sysvolPath" }
                }
                catch { Write-WarnLocal "SYSVOL scan failed: $($_.Exception.Message)" }
            }
        }
        else {
            if ($IncludeGpoXmlReports -or $IncludeSysvolScan) {
                Write-WarnLocal "-IncludeGpoXmlReports or -IncludeSysvolScan was set, but -CollectGPOs was not set. Skipping all GPO collections."
            }
        }

        if ($IncludeUserProfileFileInventory) {
            Write-Stage "Collecting local user profile file inventory from $UserProfilePath"
            try {
                if (Test-Path -LiteralPath $UserProfilePath) {
                    $profileRoot = Get-Item -LiteralPath $UserProfilePath -ErrorAction Stop
                    $rootDepth = ($profileRoot.FullName.TrimEnd('\') -split '\\').Count
                    $files = @(Get-ChildItem -LiteralPath $profileRoot.FullName -Force -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
                            $currentDepth = ($_.FullName.TrimEnd('\') -split '\\').Count - $rootDepth
                            $currentDepth -le $UserProfileFileDepth
                        })
                    foreach ($file in $files) {
                        $owner = ""
                        $sha256 = ""
                        $finding = "UserProfileFile"
                        try { $owner = (Get-Acl -LiteralPath $file.FullName -ErrorAction Stop).Owner } catch { }
                        if ($IncludeUserProfileFileHashes) {
                            try { $sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
                        }
                        if ($file.FullName -match '\\Desktop\\|\\Downloads\\|\\Documents\\|\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\') { $finding = "InterestingUserProfileFileLocation" }
                        if ($file.Name -match '\.(ps1|bat|cmd|vbs|js|jse|wsf|hta|lnk|url|rdp|kdbx|config|xml|ini|txt)$') {
                            if ($finding -ne "UserProfileFile") { $finding += ";InterestingUserProfileFileType" } else { $finding = "InterestingUserProfileFileType" }
                        }
                        Add-Row -Type "UserProfileFiles" -Name $file.Name -FilePath $file.FullName -FileName $file.Name -FileExtension $file.Extension -FileLength (ConvertTo-FlatString $file.Length) -FileCreationTimeUtc (ConvertTo-IsoString $file.CreationTimeUtc) -FileLastWriteTimeUtc (ConvertTo-IsoString $file.LastWriteTimeUtc) -FileLastAccessTimeUtc (ConvertTo-IsoString $file.LastAccessTimeUtc) -FileAttributes (ConvertTo-FlatString $file.Attributes) -FileOwner $owner -FileSha256 $sha256 -Finding $finding -Source "Local filesystem user profile inventory"
                    }
                    Write-Ok "Collected user profile files: $($files.Count)"
                }
                else { Write-WarnLocal "User profile path not found: $UserProfilePath" }
            }
            catch { Write-WarnLocal "User profile file inventory failed: $($_.Exception.Message)" }
        }

        Write-Stage "Collecting findings of interest"
        try {
            $findingsLdap = "(|(adminCount=1)(servicePrincipalName=*)(userAccountControl:1.2.840.113556.1.4.803:=4194304)(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=8388608)(userAccountControl:1.2.840.113556.1.4.803:=128)(userAccountControl:1.2.840.113556.1.4.803:=32)(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))"
            $findingsProps = @("whenCreated", "whenChanged", "description", "adminCount", "servicePrincipalName", "userAccountControl", "msDS-SupportedEncryptionTypes", "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity", "sAMAccountName", "objectSid")
            $findings = @(Get-ADObject @adParams -LDAPFilter $findingsLdap -Properties $findingsProps)
            foreach ($o in $findings) {
                $uac = 0
                if ($null -ne $o.userAccountControl) { $uac = [int]$o.userAccountControl }
                $finding = Get-RiskForAccount -Uac $uac -EncTypes $o.'msDS-SupportedEncryptionTypes' -Spns @($o.servicePrincipalName) -Description $o.Description -AdminCount ([string]$o.AdminCount -eq "1")
                Add-Row -Type "FindingsOfInterest" -Name $o.Name -SamAccountName (ConvertTo-FlatString $o.sAMAccountName) -DistinguishedName $o.DistinguishedName -ObjectClass $o.ObjectClass -ObjectGuid (ConvertTo-FlatString $o.ObjectGUID) -Sid (ConvertTo-FlatString $o.objectSid) -WhenCreated (ConvertTo-IsoString $o.whenCreated) -WhenChanged (ConvertTo-IsoString $o.whenChanged) -Description $o.Description -UserAccountControl (ConvertTo-FlatString $o.userAccountControl) -UserAccountControlFlags (ConvertTo-UacFlags -Uac $uac) -ServicePrincipalNames (ConvertTo-FlatString $o.servicePrincipalName) -AdminCount (ConvertTo-FlatString $o.AdminCount) -AllowedToDelegateTo (ConvertTo-FlatString $o.'msDS-AllowedToDelegateTo') -AllowedToActOnBehalfOfOtherIdentity (ConvertTo-FlatString $o.'msDS-AllowedToActOnBehalfOfOtherIdentity') -SupportedEncryptionTypesRaw (ConvertTo-FlatString $o.'msDS-SupportedEncryptionTypes') -SupportedEncryptionTypes (ConvertTo-EncryptionTypes -Value $o.'msDS-SupportedEncryptionTypes') -Finding $finding -Source "Get-ADObject forensic findings LDAP" -Raw (Get-SafeJson $o)
            }
            Write-Ok "Collected findings of interest: $($findings.Count)"
        }
        catch { Write-WarnLocal "Findings of interest collection failed: $($_.Exception.Message)" }

        if ($IncludeDeletedObjects) {
            Write-Stage "Collecting deleted AD objects"
            try {
                $deletedProps = @("lastKnownParent", "whenCreated", "whenChanged", "isDeleted", "objectSid", "sAMAccountName")
                $deleted = @(Get-ADObject @adParams -LDAPFilter "(isDeleted=TRUE)" -IncludeDeletedObjects -Properties $deletedProps)
                foreach ($d in $deleted) {
                    Add-Row -Type "DeletedObjects" -Name $d.Name -SamAccountName (ConvertTo-FlatString $d.sAMAccountName) -DistinguishedName $d.DistinguishedName -ObjectClass $d.ObjectClass -ObjectGuid (ConvertTo-FlatString $d.ObjectGUID) -Sid (ConvertTo-FlatString $d.objectSid) -WhenCreated (ConvertTo-IsoString $d.whenCreated) -WhenChanged (ConvertTo-IsoString $d.whenChanged) -Finding "DeletedADObject" -Severity "Medium" -Source "Get-ADObject IncludeDeletedObjects" -Raw (Get-SafeJson $d)
                }
                Write-Ok "Collected deleted objects: $($deleted.Count)"
            }
            catch { Write-WarnLocal "Deleted object collection failed: $($_.Exception.Message)" }
        }
    }

    end {
        Write-Stage "Writing CSV files"
        $timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss")
        $normalizedPath = Join-Path $OutputPath ("AD-Forensic-Normalized-{0}.csv" -f $timestamp)
        $usersPath = Join-Path $OutputPath ("Users-{0}.csv" -f $timestamp)
        $computersPath = Join-Path $OutputPath ("Computers-{0}.csv" -f $timestamp)
        $groupsPath = Join-Path $OutputPath ("Groups-{0}.csv" -f $timestamp)
        $findingsPath = Join-Path $OutputPath ("FindingsOfInterest-{0}.csv" -f $timestamp)
        $warningsPath = Join-Path $OutputPath ("Warnings-{0}.txt" -f $timestamp)
        $perTypePath = Join-Path $OutputPath "Per-Type"

        $script:Rows | Sort-Object Type, Severity, WhenChanged, Name | Export-Csv -LiteralPath $normalizedPath -NoTypeInformation -Encoding UTF8
        Invoke-TypeCsv -Type "Users" -Path $usersPath
        Invoke-TypeCsv -Type "Computers" -Path $computersPath
        Invoke-TypeCsv -Type "Groups" -Path $groupsPath
        Invoke-TypeCsv -Type "FindingsOfInterest" -Path $findingsPath

        if (-not (Test-Path -LiteralPath $perTypePath)) { New-Item -ItemType Directory -Path $perTypePath -Force | Out-Null }
        $script:Rows | Group-Object Type | ForEach-Object {
            $typeSafe = $_.Name -replace '[\\/:*?"<>|]', '_'
            $_.Group | Export-Csv -LiteralPath (Join-Path $perTypePath ("{0}-{1}.csv" -f $typeSafe, $timestamp)) -NoTypeInformation -Encoding UTF8
        }

        $script:Warnings | Set-Content -LiteralPath $warningsPath -Encoding UTF8

        Write-Ok "Normalized CSV: $normalizedPath"
        Write-Ok "Users CSV: $usersPath"
        Write-Ok "Computers CSV: $computersPath"
        Write-Ok "Groups CSV: $groupsPath"
        Write-Ok "Findings CSV: $findingsPath"
        Write-Ok "Per-type CSV folder: $perTypePath"
        Write-Ok "Warnings file: $warningsPath"
        Write-Host "ExecutionGuid: $script:ExecutionGuid" -ForegroundColor Gray
        Write-Host "CollectionServer: $script:CollectionServer" -ForegroundColor Gray
                    
        [pscustomobject]@{
            ExecutionGuid                   = $script:ExecutionGuid
            CollectionServer                = $script:CollectionServer
            OutputPath                      = (Resolve-Path -LiteralPath $OutputPath).Path
            GPOXmlReportPath                = if([bool]$IncludeGpoXmlReports){(Resolve-Path -LiteralPath $gpoReportPath).Path}else{[bool]$IncludeGpoXmlReports}
            NormalizedCsv                   = $normalizedPath
            UsersCsv                        = $usersPath
            ComputersCsv                    = $computersPath
            GroupsCsv                       = $groupsPath
            FindingsOfInterestCsv           = $findingsPath
            WarningsFile                    = $warningsPath
            PerTypeCsvFolder                = $perTypePath
            RowCount                        = $script:Rows.Count
            WarningCount                    = $script:Warnings.Count
            CollectGPOs                     = [bool]$CollectGPOs
            IncludeGpoXmlReports            = [bool]$IncludeGpoXmlReports
            IncludeSysvolScan               = [bool]$IncludeSysvolScan
            IncludeAclDetails               = [bool]$IncludeAclDetails
            IncludeDeletedObjects           = [bool]$IncludeDeletedObjects
            IncludeUserProfileFileInventory = [bool]$IncludeUserProfileFileInventory
            UserProfilePath                 = $UserProfilePath
            UserProfileFileDepth            = $UserProfileFileDepth
            IncludeUserProfileFileHashes    = [bool]$IncludeUserProfileFileHashes
        }
    }
}

#Invoke-ADForensicChanges -OutputPath "C:\Exports\AD-ForensicTest" -CollectGPOs -IncludeGpoXmlReports -IncludeSysvolScan -IncludeUserProfileFileInventory -UserProfilePath "C:\Users" -UserProfileFileDepth 3
#Invoke-ADForensicChanges -OutputPath "C:\Exports\AD-ForensicTest" -CollectGPOs -IncludeGpoXmlReports -IncludeSysvolScan -IncludeUserProfileFileInventory -UserProfilePath "C:\Users" -UserProfileFileDepth 3 -ChangedSince ((get-date).AddDays(-100)) -IncludeAclDetails -IncludeDeletedObjects
#Invoke-ADForensicChanges -OutputPath "C:\Exports\AD-ForensicTest"

