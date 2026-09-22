function Export-SensitiveTimelineActions {
    param(
        [Parameter(Mandatory)][string]$InputCsv,
        [Parameter(Mandatory)][string]$OutputCsv,
        [string]$SourceLabel = ""
    )

    $rules = @(
        @{Severity="High";Category="ExfiltrationTool";Pattern="(?i)rclone|winscp|filezilla|megasync|azcopy|aws|s3|gdrive|curl|wget|bitsadmin|certutil";Reason="Transfer/exfiltration tool"},
        @{Severity="High";Category="RemoteAccessOrC2";Pattern="(?i)anydesk|teamviewer|screenconnect|connectwise|splashtop|logmein|rustdesk|ngrok|cloudflared|tailscale|zerotier|plink|putty|ssh|vnc";Reason="Remote access/tunnel/C2-capable tool"},
        @{Severity="High";Category="CredentialOrDiscoveryTool";Pattern="(?i)mimikatz|procdump|lsass|lazagne|sharphound|bloodhound|adfind|rubeus|seatbelt|nanodump";Reason="Credential/AD discovery tool"},
        @{Severity="Medium";Category="SysinternalsOrAdminTool";Pattern="(?i)psexec|psservice|psshutdown|procexp|procmon|autoruns|tcpview|handle\.exe|accesschk|sdelete|sysinternals";Reason="Admin/Sysinternals tool"},
        @{Severity="High";Category="RansomwareStaging";Pattern="(?i)vssadmin|wbadmin|bcdedit|wevtutil|cipher\.exe|shadowcopy|delete shadows|recoveryenabled";Reason="Ransomware prep/defense evasion"},
        @{Severity="Medium";Category="ScriptOrPayloadStaging";Pattern="(?i)\.ps1|\.bat|\.cmd|\.vbs|\.js|\.jse|\.hta|\.wsf|\.scr|\.dll|\.iso|\.7z|\.rar|\.zip";Reason="Script/archive/payload staging"},
        @{Severity="High";Category="SuspiciousTempExecution";Pattern="(?i)\\windows\\temp|\\appdata\\local\\temp|\\programdata\\|\\users\\public\\|\\temp\\|\\downloads\\";Reason="Common staging path"},
        @{Severity="High";Category="SecurityOrBackupTool";Pattern="(?i)defender|windefend|sense|mde|crowdstrike|sentinelone|sophos|eset|veeam|backup|sysmon";Reason="Security/backup tool referenced"},
        @{Severity="Medium";Category="Reconnaissance";Pattern="(?i)netscan|advanced ip scanner|nmap|masscan|nltest|net view|net user|whoami|ipconfig|arp\.exe|route\.exe|quser|qwinsta";Reason="Recon/discovery activity"}
    )

    if (Test-Path $OutputCsv) { Remove-Item $OutputCsv -Force }

    $first = $true

    Import-Csv $InputCsv | ForEach-Object {
        $row = $_
        $text = ($row.PSObject.Properties.Value -join " ")

        foreach ($rule in $rules) {
            if ($text -match $rule.Pattern) {
                $hit = [pscustomobject]@{
                    TimestampUtc      = $row.TimestampUtc
                    Severity          = $rule.Severity
                    DetectionCategory = $rule.Category
                    DetectionReason   = $rule.Reason
                    SourceLabel       = $SourceLabel
                    Source            = $row.Source
                    Category          = $row.Category
                    Action            = $row.Action
                    Artifact          = $row.Artifact
                    Item              = $row.Item
                    Path              = $row.Path
                    Details           = $row.Details
                    KeyPath           = $row.KeyPath
                    ValueName         = $row.ValueName
                    SourceFile        = $row.SourceFile
                }

                $hit | Export-Csv $OutputCsv -NoTypeInformation -Encoding UTF8 -Append:(!$first)
                $first = $false
            }
        }
    }
}

function Merge-CsvFiles {
    param(
        [Parameter(Mandatory)][string[]]$InputCsvs,
        [Parameter(Mandatory)][string]$OutputCsv,
        [switch]$SortByTimestamp
    )

    if (Test-Path $OutputCsv) { Remove-Item $OutputCsv -Force }

    if ($SortByTimestamp) {
        Import-Csv $InputCsvs |
            Sort-Object { if ($_.TimestampUtc) { [datetime]$_.TimestampUtc } else { [datetime]::MinValue } } |
            Export-Csv $OutputCsv -NoTypeInformation -Encoding UTF8
        return
    }

    $first = $true
    foreach ($csv in $InputCsvs) {
        Import-Csv $csv | Export-Csv $OutputCsv -NoTypeInformation -Encoding UTF8 -Append:(!$first)
        $first = $false
    }
}

function Convert-UsnCsvToTimeline {
    param(
        [Parameter(Mandatory)][string]$UsnCsv,
        [Parameter(Mandatory)][string]$OutputCsv
    )

    if (Test-Path $OutputCsv) { Remove-Item $OutputCsv -Force }

    $first = $true

    Import-Csv $UsnCsv | ForEach-Object {
        $fullPath = if ($_.ParentPath) { $_.ParentPath.TrimEnd('\') + "\" + $_.Name } else { $_.Name }

        $action = "File system activity"
        if ($_.UpdateReasons -match "FileCreate") { $action = "File created" }
        elseif ($_.UpdateReasons -match "FileDelete") { $action = "File deleted" }
        elseif ($_.UpdateReasons -match "Rename") { $action = "File renamed" }
        elseif ($_.UpdateReasons -match "DataOverwrite|DataExtend|DataTruncation") { $action = "File modified" }

        [pscustomobject]@{
            TimestampUtc = ([datetime]$_.UpdateTimestamp).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ")
            Source       = "MFT/USN"
            Category     = "FileSystemActivity"
            Action       = $action
            Artifact     = "USN Journal"
            Item         = $_.Name
            Path         = $fullPath
            Details      = "Reasons=$($_.UpdateReasons); Attributes=$($_.FileAttributes); Entry=$($_.EntryNumber)-$($_.SequenceNumber); USN=$($_.UpdateSequenceNumber)"
            KeyPath      = ""
            ValueName    = ""
            SourceFile   = $_.SourceFile
        } | Export-Csv $OutputCsv -NoTypeInformation -Encoding UTF8 -Append:(!$first)

        $first = $false
    }
}

# merge per user Timelines
$TimelineFolder = "C:\Temp\SHellbags\DC3"
$OutFolder = "C:\Temp\SHellbags\DC3\MergeTimelines\"
New-Item -ItemType Directory -Path $OutFolder -Force | Out-Null

$userTimelineCsvs = Get-ChildItem $TimelineFolder -Filter "*-FullTimeline.csv" |
    Where-Object { $_.Name -notlike "AllUsersTimeline.csv" } |
    Select-Object -ExpandProperty FullName

Import-Csv $userTimelineCsvs |
    Sort-Object {
        if ($_.TimestampUtc) { [datetime]$_.TimestampUtc } else { [datetime]::MinValue }
    } |
    Export-Csv (Join-Path $OutFolder "AllUsersTimeline.csv") -NoTypeInformation -Encoding UTF8


$TimelineFolder = "C:\Temp\SHellbags\DC3\MergeTimelines\AllUsersTimeline.csv"
$UsnCsv         = "C:\Temp\MFTECmd\DC3\usnjrnl.csv"
$OutFolder      = "C:\Temp\MFTECmd\DC3\Merged\"

New-Item -ItemType Directory -Path $OutFolder -Force | Out-Null

$allUsersTimeline = Join-Path $OutFolder "AllUsersTimeline.csv"
$usersSensitive   = Join-Path $OutFolder "UsersSensitiveActions.csv"
$usnTimeline      = Join-Path $OutFolder "USNTimeline.csv"
$usnSensitive     = Join-Path $OutFolder "USNSensitiveActions.csv"
$mergedTimeline   = Join-Path $OutFolder "Merged-AllUsers-USN-Timeline.csv"
$mergedSensitive  = Join-Path $OutFolder "Merged-SensitiveActions.csv"

$userTimelineCsvs = Get-ChildItem $TimelineFolder -Filter "*-FullTimeline.csv" | Select-Object -ExpandProperty FullName

Merge-CsvFiles `
    -InputCsvs $userTimelineCsvs `
    -OutputCsv $allUsersTimeline `
    -SortByTimestamp

Export-SensitiveTimelineActions `
    -InputCsv $allUsersTimeline `
    -OutputCsv $usersSensitive `
    -SourceLabel "RegistryUsers"

Convert-UsnCsvToTimeline `
    -UsnCsv $UsnCsv `
    -OutputCsv $usnTimeline

Export-SensitiveTimelineActions `
    -InputCsv $usnTimeline `
    -OutputCsv $usnSensitive `
    -SourceLabel "USN"

Merge-CsvFiles `
    -InputCsvs @($allUsersTimeline, $usnTimeline) `
    -OutputCsv $mergedTimeline `
    -SortByTimestamp

Merge-CsvFiles `
    -InputCsvs @($usersSensitive, $usnSensitive) `
    -OutputCsv $mergedSensitive `
    -SortByTimestamp