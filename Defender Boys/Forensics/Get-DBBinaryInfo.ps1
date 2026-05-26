function Get-DBBinaryInfo {
    <#
.SYNOPSIS
    Forensic PE/binary triage helper for Windows executables.

.DESCRIPTION
    Get-DBBinaryInfo parses PE headers, sections, entropy, imports, .NET indicators,
    packer hints, embedded strings, URLs, IPs, domains, named pipes, certificates,
    base64-like data, and common malware/exfiltration/tooling indicators.

    This script uses native PowerShell and .NET only. No external binaries required.

.EXAMPLE
    . .\Get-DBBinaryInfo.ps1
    Get-DBBinaryInfo -Path C:\Temp\foo.exe -ExtractStrings -Analyze

.EXAMPLE
    Get-DBBinaryInfo -Path C:\Temp\foo_unpacked.exe -ExtractStrings -Analyze | ConvertTo-Json -Depth 8 | Out-File .\analysis.json
.NOTES
    Author: Defender Boys
    @MattiasBorg82 2025
    https://github.com/mattiasborg82/
    https://www.DefenderBoys.com
#>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        [switch]$ExtractStrings,

        [switch]$Analyze,

        [int]$MinimumStringLength = 4,

        [switch]$NoProgress
    )

    function Write-DBProgress {
        param(
            [string]$Activity,
            [string]$Status,
            [int]$PercentComplete
        )

        if (-not $NoProgress) {
            Write-Progress -Activity $Activity -Status $Status -PercentComplete $PercentComplete
        }
    }

    function Complete-DBProgress {
        param([string]$Activity)
        if (-not $NoProgress) {
            Write-Progress -Activity $Activity -Completed
        }
    }

    function Read-U16 {
        param([byte[]]$Bytes, [int]$Offset)
        if ($Offset -lt 0 -or ($Offset + 2) -gt $Bytes.Length) { return 0 }
        [BitConverter]::ToUInt16($Bytes, $Offset)
    }

    function Read-U32 {
        param([byte[]]$Bytes, [int]$Offset)
        if ($Offset -lt 0 -or ($Offset + 4) -gt $Bytes.Length) { return 0 }
        [BitConverter]::ToUInt32($Bytes, $Offset)
    }

    function Read-U64 {
        param([byte[]]$Bytes, [int]$Offset)
        if ($Offset -lt 0 -or ($Offset + 8) -gt $Bytes.Length) { return 0 }
        [BitConverter]::ToUInt64($Bytes, $Offset)
    }

    function Get-Entropy {
        param([byte[]]$Data)

        if ($null -eq $Data -or $Data.Length -eq 0) { return 0 }

        $counts = New-Object int[] 256
        foreach ($b in $Data) { $counts[$b]++ }

        $entropy = 0.0
        foreach ($count in $counts) {
            if ($count -gt 0) {
                $p = $count / $Data.Length
                $entropy -= $p * [Math]::Log($p, 2)
            }
        }

        [Math]::Round($entropy, 4)
    }

    function Get-AsciiStrings {
        param(
            [byte[]]$Bytes,
            [int]$MinimumLength = 4
        )

        $results = New-Object System.Collections.Generic.List[string]
        $sb = New-Object System.Text.StringBuilder
        $total = [Math]::Max($Bytes.Length, 1)
        $lastPercent = -1

        for ($i = 0; $i -lt $Bytes.Length; $i++) {
            if (($i % 65536) -eq 0) {
                $percent = [int](($i / $total) * 100)
                if ($percent -ne $lastPercent) {
                    Write-DBProgress -Activity "Extracting ASCII strings" -Status "$percent percent" -PercentComplete $percent
                    $lastPercent = $percent
                }
            }

            $b = $Bytes[$i]
            if ($b -ge 32 -and $b -le 126) {
                [void]$sb.Append([char]$b)
            }
            else {
                if ($sb.Length -ge $MinimumLength) { $results.Add($sb.ToString()) }
                [void]$sb.Clear()
            }
        }

        if ($sb.Length -ge $MinimumLength) { $results.Add($sb.ToString()) }
        Complete-DBProgress -Activity "Extracting ASCII strings"
        $results
    }

    function Get-UnicodeStrings {
        param(
            [byte[]]$Bytes,
            [int]$MinimumLength = 4
        )

        $results = New-Object System.Collections.Generic.List[string]
        $sb = New-Object System.Text.StringBuilder
        $total = [Math]::Max($Bytes.Length, 1)
        $lastPercent = -1
        $i = 0

        while ($i -lt ($Bytes.Length - 1)) {
            if (($i % 65536) -eq 0) {
                $percent = [int](($i / $total) * 100)
                if ($percent -ne $lastPercent) {
                    Write-DBProgress -Activity "Extracting Unicode strings" -Status "$percent percent" -PercentComplete $percent
                    $lastPercent = $percent
                }
            }

            $c = [BitConverter]::ToUInt16($Bytes, $i)
            if ($c -ge 32 -and $c -le 126) {
                [void]$sb.Append([char]$c)
            }
            else {
                if ($sb.Length -ge $MinimumLength) { $results.Add($sb.ToString()) }
                [void]$sb.Clear()
            }
            $i += 2
        }

        if ($sb.Length -ge $MinimumLength) { $results.Add($sb.ToString()) }
        Complete-DBProgress -Activity "Extracting Unicode strings"
        $results
    }

    function Convert-RvaToOffset {
        param(
            [uint32]$Rva,
            [array]$Sections
        )

        foreach ($section in $Sections) {
            $va = [uint32]$section.VirtualAddressRaw
            $vs = [uint32]$section.VirtualSizeRaw
            $rs = [uint32]$section.RawSizeRaw
            $size = [Math]::Max($vs, $rs)
            if ($Rva -ge $va -and $Rva -lt ($va + $size)) {
                return [int]($section.RawPointerRaw + ($Rva - $va))
            }
        }
        return $null
    }

    function Get-NullTerminatedAscii {
        param(
            [byte[]]$Bytes,
            [int]$Offset
        )

        if ($Offset -lt 0 -or $Offset -ge $Bytes.Length) { return $null }
        $sb = New-Object System.Text.StringBuilder

        for ($i = $Offset; $i -lt $Bytes.Length; $i++) {
            if ($Bytes[$i] -eq 0) { break }
            if ($Bytes[$i] -ge 32 -and $Bytes[$i] -le 126) {
                [void]$sb.Append([char]$Bytes[$i])
            }
            else { break }
        }
        $sb.ToString()
    }

    function Get-HashInfo {
        param([string]$FilePath)

        Write-DBProgress -Activity "Hashing file" -Status "MD5" -PercentComplete 10
        $md5 = (Get-FileHash -LiteralPath $FilePath -Algorithm MD5).Hash
        Write-DBProgress -Activity "Hashing file" -Status "SHA1" -PercentComplete 50
        $sha1 = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA1).Hash
        Write-DBProgress -Activity "Hashing file" -Status "SHA256" -PercentComplete 80
        $sha256 = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash
        Complete-DBProgress -Activity "Hashing file"

        [PSCustomObject]@{
            MD5    = $md5
            SHA1   = $sha1
            SHA256 = $sha256
        }
    }

    function Test-StringMatch {
        param(
            [string[]]$Strings,
            [string]$Needle
        )

        @($Strings | Where-Object { $_ -like "*$Needle*" })
    }

    $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    $file = Get-Item -LiteralPath $resolved.Path -ErrorAction Stop

    Write-DBProgress -Activity "Reading file" -Status $file.FullName -PercentComplete 10
    $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
    Write-DBProgress -Activity "Reading file" -Status "Loaded $($bytes.Length) bytes" -PercentComplete 100
    Complete-DBProgress -Activity "Reading file"

    $result = [ordered]@{
        Path             = $file.FullName
        FileName         = $file.Name
        SizeBytes        = $file.Length
        Hashes           = Get-HashInfo -FilePath $file.FullName
        IsPE             = $false
        PEType           = $null
        Architecture     = $null
        Subsystem        = $null
        ImageBase        = $null
        EntryPointRVA    = $null
        EntryPointVA     = $null
        WinDbgEntryPoint = $null
        TimeDateStampRaw = $null
        TimeDateStampUTC = $null
        Characteristics  = $null
        Sections         = @()
        Imports          = @()
        DataDirectories  = @()
        IsDotNet         = $false
        DotNetEvidence   = @()
        Packing          = @()
        Interesting      = @()
        ExtractedStrings = $null
        Analysis         = $null
    }

    Write-DBProgress -Activity "Parsing PE" -Status "Checking DOS header" -PercentComplete 5

    if ($bytes.Length -lt 0x100 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        Complete-DBProgress -Activity "Parsing PE"
        return [PSCustomObject]$result
    }

    $peOffset = Read-U32 $bytes 0x3C
    if ($peOffset -le 0 -or $peOffset -gt ($bytes.Length - 4)) {
        Complete-DBProgress -Activity "Parsing PE"
        return [PSCustomObject]$result
    }

    Write-DBProgress -Activity "Parsing PE" -Status "Checking NT headers" -PercentComplete 15
    if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
        Complete-DBProgress -Activity "Parsing PE"
        return [PSCustomObject]$result
    }

    $result.IsPE = $true

    $coff = $peOffset + 4
    $machine = Read-U16 $bytes $coff
    $sectionCount = Read-U16 $bytes ($coff + 2)
    $timestamp = Read-U32 $bytes ($coff + 4)
    $optionalHeaderSize = Read-U16 $bytes ($coff + 16)
    $characteristics = Read-U16 $bytes ($coff + 18)
    $optional = $coff + 20
    $magic = Read-U16 $bytes $optional
    $is64 = $magic -eq 0x20B

    if ($magic -eq 0x10B) {
        $peType = "PE32"
    }
    elseif ($magic -eq 0x20B) {
        $peType = "PE32+"
    }
    else {
        throw "Unknown PE optional header magic: 0x{0:X}" -f $magic
    }

    $result.PEType = $peType

    $result.Architecture = switch ($machine) {
        0x14c { "x86" }
        0x8664 { "x64" }
        0x1c0 { "ARM" }
        0xaa64 { "ARM64" }
        default { "Unknown machine 0x{0:X}" -f $machine }
    }

    $result.Characteristics = "0x{0:X4}" -f $characteristics
    $result.TimeDateStampRaw = "0x{0:X8}" -f $timestamp
    if ($timestamp -ne 0) {
        $epoch = [DateTimeOffset]::FromUnixTimeSeconds([int64]$timestamp).UtcDateTime
        $result.TimeDateStampUTC = $epoch.ToString("yyyy-MM-dd HH:mm:ss")
    }
    else {
        $result.TimeDateStampUTC = "Zero timestamp"
    }

    Write-DBProgress -Activity "Parsing PE" -Status "Optional header" -PercentComplete 30

    $entryRva = Read-U32 $bytes ($optional + 16)
    $imageBase = if ($is64) { Read-U64 $bytes ($optional + 24) } else { Read-U32 $bytes ($optional + 28) }
    $subsystemOffset = if ($is64) { $optional + 0x5C } else { $optional + 0x44 }
    $subsystem = Read-U16 $bytes $subsystemOffset

    $result.ImageBase = "0x{0:X}" -f $imageBase
    $result.EntryPointRVA = "0x{0:X8}" -f $entryRva
    $result.EntryPointVA = "0x{0:X8}" -f ($imageBase + $entryRva)
    $result.WinDbgEntryPoint = "u {0:X8}" -f ($imageBase + $entryRva)

    $result.Subsystem = switch ($subsystem) {
        2 { "Windows GUI" }
        3 { "Windows CUI" }
        9 { "Windows CE GUI" }
        10 { "EFI Application" }
        default { "Unknown subsystem $subsystem" }
    }

    $dataDirectoryOffset = if ($is64) { $optional + 0x70 } else { $optional + 0x60 }
    $directoryNames = @(
        "Export", "Import", "Resource", "Exception", "Security", "BaseRelocation", "Debug", "Architecture",
        "GlobalPtr", "TLS", "LoadConfig", "BoundImport", "IAT", "DelayImport", "CLR", "Reserved"
    )

    $directories = @()
    for ($i = 0; $i -lt 16; $i++) {
        $dirOffset = $dataDirectoryOffset + ($i * 8)
        if (($dirOffset + 8) -le $bytes.Length) {
            $directories += [PSCustomObject]@{
                Index = $i
                Name  = $directoryNames[$i]
                RVA   = Read-U32 $bytes $dirOffset
                Size  = Read-U32 $bytes ($dirOffset + 4)
            }
        }
    }
    $result.DataDirectories = $directories

    Write-DBProgress -Activity "Parsing PE" -Status "Sections" -PercentComplete 45

    $sectionOffset = $optional + $optionalHeaderSize
    $sections = @()

    for ($i = 0; $i -lt $sectionCount; $i++) {
        $percent = 45 + [int](($i / [Math]::Max($sectionCount, 1)) * 25)
        Write-DBProgress -Activity "Parsing PE" -Status "Section $($i + 1) of $sectionCount" -PercentComplete $percent

        $offset = $sectionOffset + ($i * 40)
        if (($offset + 40) -gt $bytes.Length) { break }

        $nameBytes = $bytes[$offset..($offset + 7)]
        $name = ([System.Text.Encoding]::ASCII.GetString($nameBytes)).Trim([char]0)
        $virtualSize = Read-U32 $bytes ($offset + 8)
        $virtualAddress = Read-U32 $bytes ($offset + 12)
        $rawSize = Read-U32 $bytes ($offset + 16)
        $rawPointer = Read-U32 $bytes ($offset + 20)
        $flags = Read-U32 $bytes ($offset + 36)

        $sectionBytes = [byte[]]@()
        if ($rawPointer -lt $bytes.Length -and $rawSize -gt 0) {
            $end = [Math]::Min($bytes.Length, [int64]$rawPointer + [int64]$rawSize)
            if ($end -gt $rawPointer) {
                $sectionBytes = $bytes[$rawPointer..($end - 1)]
            }
        }

        $sections += [PSCustomObject]@{
            Name              = $name
            VirtualAddress    = "0x{0:X8}" -f $virtualAddress
            VirtualAddressRaw = $virtualAddress
            VirtualSize       = "0x{0:X8}" -f $virtualSize
            VirtualSizeRaw    = $virtualSize
            RawPointer        = "0x{0:X8}" -f $rawPointer
            RawPointerRaw     = $rawPointer
            RawSize           = "0x{0:X8}" -f $rawSize
            RawSizeRaw        = $rawSize
            Entropy           = Get-Entropy -Data $sectionBytes
            Readable          = [bool]($flags -band 0x40000000)
            Writable          = [bool]($flags -band 0x80000000)
            Executable        = [bool]($flags -band 0x20000000)
            Flags             = "0x{0:X8}" -f $flags
        }
    }

    $result.Sections = $sections

    Write-DBProgress -Activity "Parsing PE" -Status "Imports" -PercentComplete 75

    $imports = New-Object System.Collections.Generic.List[object]
    $importDir = $directories | Where-Object { $_.Index -eq 1 }

    if ($importDir -and $importDir.RVA -ne 0) {
        $importOffset = Convert-RvaToOffset -Rva ([uint32]$importDir.RVA) -Sections $sections
        if ($null -ne $importOffset) {
            $descOffset = $importOffset
            $guard = 0
            while (($descOffset + 20) -lt $bytes.Length -and $guard -lt 1024) {
                $originalFirstThunk = Read-U32 $bytes $descOffset
                $nameRva = Read-U32 $bytes ($descOffset + 12)
                $firstThunk = Read-U32 $bytes ($descOffset + 16)
                if ($originalFirstThunk -eq 0 -and $nameRva -eq 0 -and $firstThunk -eq 0) { break }

                $nameOffset = Convert-RvaToOffset -Rva ([uint32]$nameRva) -Sections $sections
                $dllName = if ($null -ne $nameOffset) { Get-NullTerminatedAscii -Bytes $bytes -Offset $nameOffset } else { $null }
                if ($dllName) { $imports.Add([PSCustomObject]@{ DllName = $dllName }) }

                $descOffset += 20
                $guard++
            }
        }
    }

    $result.Imports = @($imports | Sort-Object DllName -Unique)

    Write-DBProgress -Activity "Parsing PE" -Status "Heuristics" -PercentComplete 90

    $packingEvidence = New-Object System.Collections.Generic.List[object]
    $sectionNames = @($sections | ForEach-Object { $_.Name })

    if ($sectionNames -contains "UPX0" -or $sectionNames -contains "UPX1" -or $sectionNames -contains "UPX2") {
        $packingEvidence.Add([PSCustomObject]@{ Type = "Packer"; Name = "UPX"; Evidence = "UPX section names found" })
    }

    foreach ($section in $sections) {
        if ($section.Executable -and $section.Writable) {
            $packingEvidence.Add([PSCustomObject]@{ Type = "SuspiciousSection"; Name = $section.Name; Evidence = "Section is executable and writable" })
        }
        if ($section.Entropy -ge 7.2) {
            $packingEvidence.Add([PSCustomObject]@{ Type = "HighEntropy"; Name = $section.Name; Evidence = "Section entropy is $($section.Entropy)" })
        }
        if ($section.Name -match "UPX|MPRESS|ASPack|Themida|VMProtect|Petite|FSG|PECompact|Enigma") {
            $packingEvidence.Add([PSCustomObject]@{ Type = "Packer"; Name = $section.Name; Evidence = "Known or suspicious packer section name" })
        }
    }

    if ($timestamp -eq 0) {
        $packingEvidence.Add([PSCustomObject]@{ Type = "Anomaly"; Name = "Timestamp"; Evidence = "PE timestamp is zero" })
    }
    if ($result.Imports.Count -le 3 -and $sections.Count -le 4) {
        $packingEvidence.Add([PSCustomObject]@{ Type = "Anomaly"; Name = "Sparse imports"; Evidence = "Very small import table combined with few sections" })
    }

    $clrDir = $directories | Where-Object { $_.Index -eq 14 }
    if ($clrDir -and $clrDir.RVA -ne 0 -and $clrDir.Size -ne 0) {
        $result.IsDotNet = $true
        $result.DotNetEvidence += "CLR data directory is present"
    }

    Complete-DBProgress -Activity "Parsing PE"

    $allStrings = @()
    if ($ExtractStrings -or $Analyze) {
        $asciiStrings = @(Get-AsciiStrings -Bytes $bytes -MinimumLength $MinimumStringLength)
        $unicodeStrings = @(Get-UnicodeStrings -Bytes $bytes -MinimumLength $MinimumStringLength)
        Write-DBProgress -Activity "Normalizing strings" -Status "Sorting unique strings" -PercentComplete 50
        $allStrings = @($asciiStrings + $unicodeStrings | Sort-Object -Unique)
        Complete-DBProgress -Activity "Normalizing strings"

        if ($allStrings -match "mscoree.dll|_CorExeMain|BSJB|System\.Reflection|System\.Runtime|mscorlib") {
            $result.IsDotNet = $true
            $result.DotNetEvidence += "DotNet strings found"
        }

        $knownPackerStrings = [ordered]@{
            UPX       = "UPX"
            MPRESS    = "MPRESS"
            ASPack    = "ASPack"
            Themida   = "Themida"
            VMProtect = "VMProtect"
            PECompact = "PECompact"
            Petite    = "Petite"
            FSG       = "FSG"
            Enigma    = "Enigma Protector"
        }

        foreach ($k in $knownPackerStrings.Keys) {
            $hits = @($allStrings | Where-Object { $_ -match [Regex]::Escape($k) } | Select-Object -First 5)
            if ($hits.Count -gt 0) {
                $packingEvidence.Add([PSCustomObject]@{ Type = "PackerString"; Name = $knownPackerStrings[$k]; Evidence = ($hits -join "; ") })
            }
        }

        if ($ExtractStrings) {
            $result.ExtractedStrings = [PSCustomObject]@{
                Count        = $allStrings.Count
                AsciiCount   = $asciiStrings.Count
                UnicodeCount = $unicodeStrings.Count
                Strings      = $allStrings
            }
        }
    }

    $result.Packing = $packingEvidence

    if ($Analyze) {
        Write-DBProgress -Activity "Analyzing indicators" -Status "Regex indicators" -PercentComplete 10

        $patterns = [ordered]@{
            Urls       = 'https?://[A-Za-z0-9\.\-_/:%#\?\=&]+'
            Domains    = '\b(?:[A-Za-z0-9-]+\.)+(?:com|net|org|io|ru|cn|co|uk|se|de|fr|nl|info|biz|xyz|top|site|online|cloud|dev|local|internal)\b'
            IPv4       = '\b(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\b'
            Email      = '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
            NamedPipes = '\\\\.\\pipe\\[A-Za-z0-9_\.\-]+'
            Registry   = 'HKLM\\|HKCU\\|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|Software\\Microsoft\\Windows\\CurrentVersion\\Run'
            Base64Like = '\b[A-Za-z0-9+/]{40,}={0,2}\b'
            CertPem    = '-----BEGIN CERTIFICATE-----|-----BEGIN RSA PRIVATE KEY-----|-----BEGIN PRIVATE KEY-----'
            Onion      = '\b[a-z2-7]{16,56}\.onion\b'
        }

        $hits = [ordered]@{}
        $patternIndex = 0
        foreach ($key in $patterns.Keys) {
            $patternIndex++
            $percent = 10 + [int](($patternIndex / [Math]::Max($patterns.Count, 1)) * 30)
            Write-DBProgress -Activity "Analyzing indicators" -Status $key -PercentComplete $percent

            $regex = [Regex]::new($patterns[$key], [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            $found = New-Object System.Collections.Generic.List[string]
            foreach ($s in $allStrings) {
                foreach ($m in $regex.Matches($s)) { $found.Add($m.Value) }
            }
            $hits[$key] = @($found | Sort-Object -Unique | Select-Object -First 200)
        }

        Write-DBProgress -Activity "Analyzing indicators" -Status "Category matching" -PercentComplete 50

        $categories = [ordered]@{
            Rclone           = @("rclone", "github.com/rclone", "--config", "--transfers", "--bwlimit", "cryptcheck", "dedupe", "backend/")
            CloudStorage     = @("mega", "dropbox", "onedrive", "google drive", "drive.google", "webdav", "sftp", "ftp", "azureblob", "s3", "b2", "box.com")
            Exfiltration     = @("upload", "download", "sync", "copy", "transfer", "exfil", "archive", "compress", "7z", "zip")
            Network          = @("WinHttp", "WinInet", "InternetOpen", "HttpSendRequest", "socket", "connect", "User-Agent", "http://", "https://")
            Persistence      = @("CurrentVersion\Run", "schtasks", "Task Scheduler", "Startup", "ServiceMain", "CreateService", "RegSetValue")
            CredentialAccess = @("password", "passwd", "token", "secret", "client_secret", "client_id", "access_token", "refresh_token", "credential")
            Ransomware       = @("ransom", "decrypt", "encrypted", "restore", "recover", "payment", "bitcoin", ".onion")
            GoBinary         = @("goroutine", "runtime.", "Go build", "GODEBUG", "main.main", "go.itab")
            DotNet           = @("mscoree.dll", "_CorExeMain", "BSJB", "System.Reflection", "System.Runtime", "mscorlib")
            NamedPipe        = @("\\.\pipe\", "CreateNamedPipe", "ConnectNamedPipe")
            RemoteAccess     = @("AnyDesk", "ScreenConnect", "ConnectWise", "LogMeIn", "TeamViewer", "Atera", "Splashtop", "RustDesk")
            Discovery        = @("net view", "nltest", "whoami", "ipconfig", "net group", "net user", "dsquery", "ldap")
            LateralMovement  = @("psexec", "wmic", "WinRM", "PowerShell Remoting", "CreateRemoteThread", "WNetAddConnection")
        }

        $categoryHits = New-Object System.Collections.Generic.List[object]
        $catIndex = 0
        foreach ($category in $categories.Keys) {
            $catIndex++
            $percent = 50 + [int](($catIndex / [Math]::Max($categories.Count, 1)) * 25)
            Write-DBProgress -Activity "Analyzing indicators" -Status $category -PercentComplete $percent

            $evidence = New-Object System.Collections.Generic.List[string]
            foreach ($needle in $categories[$category]) {
                $matches = @($allStrings | Where-Object { $_ -like "*$needle*" } | Select-Object -First 20)
                foreach ($match in $matches) { $evidence.Add($match) }
            }

            if ($evidence.Count -gt 0) {
                $categoryHits.Add([PSCustomObject]@{
                        Category = $category
                        Count    = $evidence.Count
                        Evidence = @($evidence | Sort-Object -Unique | Select-Object -First 50)
                    })
            }
        }

        Write-DBProgress -Activity "Analyzing indicators" -Status "Base64 decode attempts" -PercentComplete 80

        $decodedBase64 = New-Object System.Collections.Generic.List[object]
        foreach ($candidate in @($hits["Base64Like"] | Select-Object -First 100)) {
            try {
                $decodedBytes = [Convert]::FromBase64String($candidate)
                $decodedText = [System.Text.Encoding]::ASCII.GetString($decodedBytes)
                if ($decodedText -match '[ -~]{6,}') {
                    $decodedBase64.Add([PSCustomObject]@{ Encoded = $candidate; Decoded = $decodedText })
                }
            }
            catch { }
        }

        $importsOfInterest = @(
            $result.Imports | Where-Object {
                $_.DllName -match "winhttp|wininet|ws2_32|crypt32|bcrypt|advapi32|shell32|taskschd|netapi32|wtsapi32|urlmon|dnsapi|iphlpapi|secur32|samlib|ntdsapi"
            }
        )

        $result.Analysis = [PSCustomObject]@{
            Indicators        = $hits
            CategoryMatches   = $categoryHits
            DecodedBase64     = $decodedBase64
            ImportsOfInterest = $importsOfInterest
        }

        Write-DBProgress -Activity "Analyzing indicators" -Status "Done" -PercentComplete 100
        Complete-DBProgress -Activity "Analyzing indicators"
    }

    [PSCustomObject]$result
}

