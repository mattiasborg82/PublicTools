<#

MFTECmd.exe -f F:\C\$Extend\$J -m F:\C\$MFT --csv "c:\temp\output" --csvf usnjrnl.csv

Invoke-RegHiveToCsvForUsers -UsersRoot E:\C\Users\ -ToolPath "C:\Temp\DefenderBoys-HiveParser\RegHiveToCsv.exe" -OutputFolder C:\Temp\Foo\server-xxxx\


##Create timelines for a single user:

Convert-RegHiveCsvToUserTimeline `
    -CsvPath "D:\KAPE\ParsedRegistry\user-registry.csv" `
    -OutputFolder "D:\KAPE\ParsedRegistry\Timeline"


###Create timelines for all users:

Get-ChildItem "D:\KAPE\ParsedRegistry" -Filter "*-registry.csv" | ForEach-Object {
    Convert-RegHiveCsvToUserTimeline `
        -CsvPath $_.FullName `
        -OutputFolder "D:\KAPE\ParsedRegistry\Timeline"
}



Join-UserTimelineWithMftUsn `
    -UserTimelineCsv "D:\KAPE\ParsedRegistry\Timeline\user-registry-FullTimeline.csv" `
    -MftUsnCsv "D:\KAPE\MFT-USN\usn.csv" `
    -OutputCsv "D:\KAPE\Timeline\user-merged-timeline.csv"


Find-SensitiveTimelineActions `
    -MergedTimelineCsv "D:\KAPE\Timeline\user-merged-timeline.csv" `
    -OutputCsv "D:\KAPE\Timeline\user-sensitive-actions.csv"

#>
function Invoke-RegHiveToCsvForUsers {
    param(
        [Parameter(Mandatory)]
        [string]$UsersRoot,

        [Parameter(Mandatory)]
        [string]$ToolPath,

        [Parameter(Mandatory)]
        [string]$OutputFolder
    )

    if (!(Test-Path $UsersRoot)) {
        throw "UsersRoot does not exist: $UsersRoot"
    }

    if (!(Test-Path $ToolPath)) {
        throw "ToolPath does not exist: $ToolPath"
    }

    if (!(Test-Path $OutputFolder)) {
        New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
    }

    Get-ChildItem -Path $UsersRoot -Directory | ForEach-Object {
        $userFolder = $_.FullName
        $userName   = $_.Name

        $ntUserPath = Join-Path $userFolder "NTUSER.DAT"
        $usrClassPath = Join-Path $userFolder "AppData\Local\Microsoft\Windows\UsrClass.dat"

        if (!(Test-Path $ntUserPath)) {
            Write-Warning "Skipping $userName - NTUSER.DAT not found"
            return
        }

        if (!(Test-Path $usrClassPath)) {
            Write-Warning "UsrClass.dat not found for $userName - running with NTUSER.DAT only"
            $usrClassPath = $null
        }

        $safeUserName = $userName -replace '[\\/:*?"<>|]', '_'
        $outCsv = Join-Path $OutputFolder "$safeUserName-registry.csv"

        Write-Host "Processing $userName..."

        if ($usrClassPath) {
            & $ToolPath `
                -i $ntUserPath `
                -u $usrClassPath `
                -o $outCsv
        }
        else {
            & $ToolPath `
                -i $ntUserPath `
                -o $outCsv
        }

        if ($LASTEXITCODE -eq 0) {
            Write-Host "Saved: $outCsv"
        }
        else {
            Write-Warning "Tool failed for $userName with exit code $LASTEXITCODE"
        }
    }
}

function Convert-RegHiveCsvToUserTimeline {
    param(
        [Parameter(Mandatory)]
        [string]$CsvPath,

        [Parameter(Mandatory)]
        [string]$OutputFolder
    )

    if (!(Test-Path $CsvPath)) {
        throw "CSV not found: $CsvPath"
    }

    if (!(Test-Path $OutputFolder)) {
        New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
    }

    $rows = Import-Csv -Path $CsvPath

    $timeline = foreach ($row in $rows) {
        $keyPath = [string]$row.KeyPath
        $valueName = [string]$row.ValueName
        $decodedValueName = [string]$row.DecodedValueName
        $valueData = [string]$row.ValueData
        $decodedData = [string]$row.DecodedData
        $timestamp = [string]$row.TimestampUtc
        $hivePath = [string]$row.HivePath
        $hiveType = [string]$row.HiveType

        $category = "OtherUserActions"
        $action = "Registry activity"
        $artifact = "Registry"
        $item = $null
        $details = $decodedData

        if ($keyPath -match "\\UserAssist\\.*\\Count") {
            $category = "ApplicationStarts"
            $artifact = "UserAssist"
            $action = "Application executed"
            $item = if ($decodedValueName) { $decodedValueName } else { $valueName }

            if ($decodedData -match "RunCount=([^;]+)") {
                $runCount = $matches[1].Trim()
                $details = "RunCount=$runCount; $decodedData"
            }
        }
        elseif ($keyPath -match "\\Shell\\BagMRU") {
            $category = "FileAndFolderActivity"
            $artifact = "ShellBags"
            $action = "Folder browsed"

            if ($decodedData -match "ShellBagNames=([^;]+)") {
                $item = $matches[1].Trim()
            }
            elseif ($decodedData -match "UnicodeStrings=([^;]+)") {
                $item = $matches[1].Trim()
            }
            else {
                $item = $valueName
            }
        }
        elseif ($keyPath -match "\\RecentDocs") {
            $category = "FileAndFolderActivity"
            $artifact = "RecentDocs"
            $action = "Recent document/file reference"

            if ($decodedData -match "Rot13DecodedStrings=([^;]+)") {
                $item = $matches[1].Trim()
            }
            elseif ($decodedData -match "UnicodeStrings=([^;]+)") {
                $item = $matches[1].Trim()
            }
            else {
                $item = $decodedValueName
            }
        }
        elseif ($keyPath -match "\\ComDlg32\\OpenSavePidlMRU|\\ComDlg32\\LastVisitedPidlMRU") {
            $category = "FileAndFolderActivity"
            $artifact = "ComDlg32"
            $action = "File dialog activity"

            if ($decodedData -match "Rot13DecodedStrings=([^;]+)") {
                $item = $matches[1].Trim()
            }
            elseif ($decodedData -match "UnicodeStrings=([^;]+)") {
                $item = $matches[1].Trim()
            }
            else {
                $item = $valueName
            }
        }
        elseif ($keyPath -match "\\RunMRU") {
            $category = "ApplicationStarts"
            $artifact = "RunMRU"
            $action = "Run dialog command"

            $item = if ($valueData) { $valueData } else { $decodedValueName }
        }
        elseif ($keyPath -match "\\TypedPaths") {
            $category = "FileAndFolderActivity"
            $artifact = "TypedPaths"
            $action = "Explorer path typed"

            $item = $valueData
        }
        elseif ($keyPath -match "\\TypedURLs|\\TypedURLsTime") {
            $category = "OtherUserActions"
            $artifact = "TypedURLs"
            $action = "URL typed"

            $item = $valueData
        }
        elseif ($keyPath -match "\\TrayNotify") {
            $category = "ApplicationStarts"
            $artifact = "TrayNotify"
            $action = "Tray application observed"

            if ($decodedData -match "Rot13DecodedStrings=([^;]+)") {
                $item = $matches[1].Trim()
            }
            elseif ($decodedData -match "UnicodeStrings=([^;]+)") {
                $item = $matches[1].Trim()
            }
            else {
                $item = $valueName
            }
        }
        elseif ($keyPath -match "\\MountPoints2") {
            $category = "OtherUserActions"
            $artifact = "MountPoints2"
            $action = "Mounted device or network location"

            $item = if ($decodedValueName) { $decodedValueName } else { $valueName }
        }
        else {
            if (-not $timestamp -and -not $decodedData) {
                continue
            }

            $item = if ($decodedValueName) { $decodedValueName } elseif ($valueData) { $valueData } else { $valueName }
        }

        [pscustomobject]@{
            TimestampUtc = $timestamp
            Category     = $category
            Action       = $action
            Artifact     = $artifact
            Item         = $item
            Details      = $details
            HiveType     = $hiveType
            HivePath     = $hivePath
            KeyPath      = $keyPath
            ValueName    = $valueName
        }
    }

    $timeline = $timeline |
        Where-Object { $_.Item -or $_.TimestampUtc -or $_.Details } |
        Sort-Object TimestampUtc, Category, Artifact

    $baseName = [IO.Path]::GetFileNameWithoutExtension($CsvPath)

    $timeline | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutputFolder "$baseName-FullTimeline.csv")

    $timeline |
        Where-Object Category -eq "ApplicationStarts" |
        Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutputFolder "$baseName-ApplicationStarts.csv")

    $timeline |
        Where-Object Category -eq "FileAndFolderActivity" |
        Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutputFolder "$baseName-FileAndFolderActivity.csv")

    $timeline |
        Where-Object Category -eq "OtherUserActions" |
        Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutputFolder "$baseName-OtherUserActions.csv")

    $timeline
}

function Join-UserTimelineWithMftUsn {
    param(
        [Parameter(Mandatory)]
        [string]$UserTimelineCsv,

        [Parameter(Mandatory)]
        [string]$MftUsnCsv,

        [Parameter(Mandatory)]
        [string]$OutputCsv,

        [int]$CorrelationWindowSeconds = 120
    )

    if (!(Test-Path $UserTimelineCsv)) {
        throw "User timeline CSV not found: $UserTimelineCsv"
    }

    if (!(Test-Path $MftUsnCsv)) {
        throw "MFT/USN CSV not found: $MftUsnCsv"
    }

    $userEvents = Import-Csv $UserTimelineCsv | ForEach-Object {
        [pscustomobject]@{
            TimestampUtc = $_.TimestampUtc
            Source       = "Registry"
            Category     = $_.Category
            Action       = $_.Action
            Artifact     = $_.Artifact
            Item         = $_.Item
            Path         = ""
            Details      = $_.Details
            KeyPath      = $_.KeyPath
            ValueName    = $_.ValueName
            SourceFile   = $_.HivePath
        }
    }

    $fsEvents = Import-Csv $MftUsnCsv | ForEach-Object {
        $fullPath = if ($_.ParentPath) {
            ($_.ParentPath.TrimEnd('\') + "\" + $_.Name)
        }
        else {
            $_.Name
        }

        $action = "File system activity"

        if ($_.UpdateReasons -match "FileCreate") {
            $action = "File created"
        }
        elseif ($_.UpdateReasons -match "FileDelete") {
            $action = "File deleted"
        }
        elseif ($_.UpdateReasons -match "Rename") {
            $action = "File renamed"
        }
        elseif ($_.UpdateReasons -match "DataOverwrite|DataExtend|DataTruncation") {
            $action = "File modified"
        }
        elseif ($_.UpdateReasons -match "Close") {
            $action = "File closed"
        }

        [pscustomobject]@{
            TimestampUtc = ([datetime]$_.UpdateTimestamp).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ")
            Source       = "MFT/USN"
            Category     = "FileSystemActivity"
            Action       = $action
            Artifact     = "USN Journal"
            Item         = $_.Name
            Path         = $fullPath
            Details      = "Reasons=$($_.UpdateReasons); Attributes=$($_.FileAttributes); Entry=$($_.EntryNumber)-$($_.SequenceNumber); Parent=$($_.ParentEntryNumber)-$($_.ParentSequenceNumber); USN=$($_.UpdateSequenceNumber)"
            KeyPath      = ""
            ValueName    = ""
            SourceFile   = $_.SourceFile
        }
    }

    $combined = @($userEvents) + @($fsEvents)

    $combined |
        Sort-Object {
            if ($_.TimestampUtc) { [datetime]$_.TimestampUtc } else { [datetime]::MinValue }
        } |
        Export-Csv -NoTypeInformation -Encoding UTF8 -Path $OutputCsv

    Write-Host "Saved merged timeline: $OutputCsv"
}

function Find-SensitiveTimelineActions {
    param(
        [Parameter(Mandatory)]
        [string]$MergedTimelineCsv,

        [Parameter(Mandatory)]
        [string]$OutputCsv,

        [int]$ContextMinutes = 5
    )

    if (!(Test-Path $MergedTimelineCsv)) {
        throw "Merged timeline CSV not found: $MergedTimelineCsv"
    }

    $rules = @(
        @{
            Category = "ExfiltrationTool"
            Severity = "High"
            Pattern = "rclone|winscp|filezilla|megasync|dropbox|googledrive|onedrive|azcopy|aws|s3|gdrive|restic|duplicati|syncthing|curl|wget|bitsadmin|certutil"
            Reason = "Known or commonly abused transfer/exfiltration tooling"
        },
        @{
            Category = "RemoteAccessOrC2"
            Severity = "High"
            Pattern = "anydesk|teamviewer|screenconnect|connectwise|splashtop|logmein|gotomypc|rustdesk|dwagent|meshagent|ngrok|cloudflared|tailscale|zerotier|nps\.exe|frpc|frps|plink|putty|ssh|vnc|ultravnc|tightvnc|realvnc"
            Reason = "Remote access, tunneling, proxy, or C2-capable tooling"
        },
        @{
            Category = "CredentialOrDiscoveryTool"
            Severity = "High"
            Pattern = "mimikatz|sekurlsa|nanodump|procdump|lsass|lazagne|seatbelt|sharpup|sharphound|bloodhound|adfind|netwrix|pingcastle|ldapdomaindump|kerbrute|rubeus|certify"
            Reason = "Credential access, AD discovery, or privilege escalation tooling"
        },
        @{
            Category = "SysinternalsOrAdminTool"
            Severity = "Medium"
            Pattern = "psexec|psservice|psshutdown|pssuspend|procexp|procmon|autoruns|tcpview|handle\.exe|accesschk|du\.exe|streams\.exe|sdelete|sysinternals"
            Reason = "Sysinternals/admin tool observed"
        },
        @{
            Category = "RansomwareStaging"
            Severity = "High"
            Pattern = "vssadmin|wbadmin|bcdedit|wevtutil|cipher\.exe|fsutil|recoveryenabled|delete shadows|shadowcopy|wmic.*shadowcopy|icacls|takeown"
            Reason = "Common ransomware preparation or defense evasion command/tool"
        },
        @{
            Category = "ScriptOrPayloadStaging"
            Severity = "Medium"
            Pattern = "\.ps1|\.bat|\.cmd|\.vbs|\.js|\.jse|\.hta|\.wsf|\.scr|\.dll|\.iso|\.7z|\.rar|\.zip|\.tar|\.gz"
            Reason = "Script, archive, ISO, DLL, or staged payload file activity"
        },
        @{
            Category = "SuspiciousTempExecution"
            Severity = "High"
            Pattern = "\\windows\\temp|\\appdata\\local\\temp|\\programdata\\|\\users\\public\\|\\temp\\|\\downloads\\"
            Reason = "Execution or file activity from common staging location"
        },
        @{
            Category = "SecurityToolTampering"
            Severity = "High"
            Pattern = "defender|windefend|sense|mde|mdatp|crowdstrike|falcon|sentinelone|sophos|eset|veeam|backup|carbonblack|tanium|sysmon"
            Reason = "Security, EDR, AV, or backup tooling referenced"
        },
        @{
            Category = "Reconnaissance"
            Severity = "Medium"
            Pattern = "netscan|advanced ip scanner|angry ip|nmap|masscan|nltest|net view|net group|net user|whoami|ipconfig|arp\.exe|route\.exe|quser|qwinsta"
            Reason = "Host, network, domain, or session discovery activity"
        }
    )

    $rows = Import-Csv $MergedTimelineCsv

    $hits = foreach ($row in $rows) {
        $searchText = @(
            $row.TimestampUtc
            $row.Source
            $row.Category
            $row.Action
            $row.Artifact
            $row.Item
            $row.Path
            $row.Details
            $row.KeyPath
            $row.ValueName
            $row.SourceFile
        ) -join " "

        foreach ($rule in $rules) {
            if ($searchText -match $rule.Pattern) {
                [pscustomobject]@{
                    TimestampUtc       = $row.TimestampUtc
                    Severity           = $rule.Severity
                    DetectionCategory  = $rule.Category
                    DetectionReason    = $rule.Reason
                    Source             = $row.Source
                    OriginalCategory   = $row.Category
                    Action             = $row.Action
                    Artifact           = $row.Artifact
                    Item               = $row.Item
                    Path               = $row.Path
                    Details            = $row.Details
                    KeyPath            = $row.KeyPath
                    ValueName          = $row.ValueName
                    SourceFile         = $row.SourceFile
                }
            }
        }
    }

    $hits = $hits | Sort-Object {
        if ($_.TimestampUtc) { [datetime]$_.TimestampUtc } else { [datetime]::MinValue }
    }, Severity, DetectionCategory

    $hits | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $OutputCsv

    $summaryCsv = [IO.Path]::Combine(
        [IO.Path]::GetDirectoryName($OutputCsv),
        ([IO.Path]::GetFileNameWithoutExtension($OutputCsv) + "-Summary.csv")
    )

    $hits |
        Group-Object Severity, DetectionCategory |
        ForEach-Object {
            [pscustomobject]@{
                Count = $_.Count
                Group = $_.Name
            }
        } |
        Sort-Object Count -Descending |
        Export-Csv -NoTypeInformation -Encoding UTF8 -Path $summaryCsv

    Write-Host "Saved sensitive actions: $OutputCsv"
    Write-Host "Saved summary: $summaryCsv"

    $hits
}

