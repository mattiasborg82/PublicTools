<#
.SYNOPSIS
Audits the local Defender configuration using a local or public GitHub JSON file.
.EXAMPLE
.\Invoke-DefenderBaselineCheck.ps1 -Config .\DefenderBaseline-Full.json -OnlyIssues
.EXAMPLE
.\Invoke-DefenderBaselineCheck.ps1 -Config https://raw.githubusercontent.com/mattiasborg82/PublicTools/refs/heads/main/Defender%20Boys/Defender/Config/Test-DefenderBaseline.json
.DESCRIPTION
Checks Microsoft Defender settings against a JSON baseline.

Add properties under Get-MpPreference or Get-MpComputerStatus
using their original PowerShell property names.

Supported configuration examples:

    "DisableRealtimeMonitoring": false       # Exact value
    "CloudBlockLevel": ">= 2"                # Minimum value
    "AMProductVersion": null                 # Information only
    "ExclusionPath": []                      # Must be empty

Use "in" to accept any listed scalar value. Text ignores case.
    "ComputerState": {"in":[0,1,2]}
    "TamperProtectionSource": {"in":["Intune","ATP"]}

Time-based comparisons:

    "QuickScanEndTime": {"unit":"age","expected":"=< 7d"}
    "CloudExtendedTimeout": {"unit":"s","expected":">= 30s"}
    "SignatureUpdateInterval": {"unit":"h","min":1,"expected":"=< 3h"}

Supported units:
    s = Seconds, m = Minutes, h = Hours, d = Days, w = Weeks
    age = Time elapsed since a timestamp

Optional properties:

    "ExclusionPath": {"optional":true,"expected":null}

Optional properties are skipped if unavailable or access is restricted.
Use null to collect information without checking compliance.

Supported operators: <, <=, =<, >, >=, =>, =, ==, !=

Use -OnlyIssues to display deviations, errors and unavailable
required properties.
#>
[CmdletBinding()]
param(
    [Parameter()][string]$Config="https://raw.githubusercontent.com/mattiasborg82/PublicTools/refs/heads/main/Defender%20Boys/Defender/Config/Test-DefenderBaseline.json",
    [switch]$OnlyIssues
)
$ErrorActionPreference = 'Stop'
if ($Config -match '^https://raw\.githubusercontent\.com/') {
    $response = Invoke-WebRequest -Uri $Config -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 30 -Headers @{'Cache-Control'='no-cache'}
    $json = $response.Content
    if ($json -is [byte[]]) { $json = [Text.Encoding]::UTF8.GetString($json) }
} elseif ($Config -match '^\w+://') {
    throw 'Use an HTTPS raw.githubusercontent.com URL or a local JSON path.'
} else {
    $json = Get-Content -LiteralPath $Config -Raw -Encoding UTF8
}
$policy = ConvertFrom-Json -InputObject ($json.TrimStart([char]0xfeff))
if ($policy -isnot [pscustomobject] -or !$policy.PSObject.Properties.Name) { throw 'Empty or invalid baseline.' }
foreach ($section in $policy.PSObject.Properties) {
    if ($section.Name -notin 'Get-MpPreference','Get-MpComputerStatus' -or
        $section.Value -isnot [pscustomobject] -or !$section.Value.PSObject.Properties.Name) {
        throw "Unknown or empty section: $($section.Name)"
    }
}

function ConvertTo-BaselineNumber($Value) {
    if ($null -eq $Value -or $Value -is [bool] -or $Value -is [array]) { throw 'Expected a number.' }
    return [Convert]::ToDecimal($Value,[cultureinfo]::InvariantCulture)
}

function Test-BaselineValue($Value,$Rule) {
    $scale = @{s=1;m=60;h=3600;d=86400;w=604800}
    $unit = ''
    $target = $Rule
    if ($Rule -is [pscustomobject]) {
        if ($Rule.PSObject.Properties['in']) {
            $allowed = $Rule.'in'
            if (@($Rule.PSObject.Properties.Name).Count -ne 1 -or
                $allowed -isnot [array] -or $allowed.Count -eq 0) {
                throw 'Use "in" alone with a non-empty JSON array.'
            }
            if ($Value -is [array]) { throw 'The "in" operator expects a single property value.' }
            $found = $false
            foreach ($item in $allowed) {
                if ($null -eq $item -or $item -is [array] -or $item -is [pscustomobject]) {
                    throw 'Each "in" option must be a string, number or boolean.'
                }
                if ($item -is [string]) {
                    if ([string]$Value -ieq $item) { $found = $true }
                } elseif ($item -is [bool]) {
                    if ($Value -is [bool] -and $Value -eq $item) { $found = $true }
                } elseif ($Value -isnot [bool] -and $Value -isnot [string]) {
                    if ((ConvertTo-BaselineNumber $Value) -eq $item) { $found = $true }
                }
            }
            return $found
        }
        foreach ($key in $Rule.PSObject.Properties.Name) {
            if ($key -notin 'unit','expected','min') { throw "Unknown rule field: $key" }
        }
        $unit = [string]$Rule.unit
        $target = $Rule.expected
        if (!$scale.ContainsKey($unit) -and $unit -ne 'age') { throw 'Invalid source unit.' }
        if ($target -isnot [string]) { throw 'Duration expression required.' }
    }
    if ($null -eq $target) { throw 'Missing expected value.' }
    if ($target -is [array]) {
        if ($Value -isnot [array] -or $Value.Count -ne $target.Count) { return $false }
        for ($i=0; $i -lt $target.Count; $i++) {
            if ([string]$Value[$i] -ne [string]$target[$i]) { return $false }
        }
        return $true
    }
    if ($Value -is [array]) { throw 'Use a JSON array for this property.' }
    if ($target -is [bool]) { return ($Value -is [bool] -and $Value -eq $target) }
    if ($target -isnot [string]) { return ((ConvertTo-BaselineNumber $Value) -eq $target) }
    if ($target -notmatch '^\s*(<=|=<|>=|=>|==|!=|=|<|>)\s*(-?\d+(?:\.\d+)?)\s*([smhdw]?)\s*$') {
        if ($unit -or $target -match '^\s*[<>=!]') { throw 'Invalid comparison expression.' }
        return ([string]$Value -eq $target)
    }
    $op,$number,$suffix = $Matches[1],$Matches[2],$Matches[3]
    $limit = ConvertTo-BaselineNumber $number
    if ([bool]$unit -ne [bool]$suffix) { throw 'Durations require both a source unit and a target suffix.' }
    if ($unit -eq 'age') {
        if ($Value -isnot [datetime]) { throw 'Expected a DateTime.' }
        $actual = ($nowUtc - $Value.ToUniversalTime()).TotalSeconds
        if ($actual -lt 0) { throw 'Timestamp is in the future.' }
    } else {
        $actual = ConvertTo-BaselineNumber $Value
        if ($unit) { $actual *= $scale[$unit] }
    }
    if ($unit) {
        $limit *= $scale[$suffix]
        if ($Rule.PSObject.Properties['min']) {
            if ($unit -eq 'age') { throw 'min requires a numeric source unit.' }
            if ($actual -lt (ConvertTo-BaselineNumber $Rule.min) * $scale[$unit]) { return $false }
        }
    }
    switch ($op) {
        '<'  { return ($actual -lt $limit) }
        '>'  { return ($actual -gt $limit) }
        '!=' { return ($actual -ne $limit) }
        {$_ -in '<=','=<' } { return ($actual -le $limit) }
        {$_ -in '>=','=>' } { return ($actual -ge $limit) }
        default { return ($actual -eq $limit) }
    }
}

foreach ($section in $policy.PSObject.Properties) {
    $problem = $null
    try {
        if ($section.Name -eq 'Get-MpPreference') { $data = Get-MpPreference -ErrorAction Stop }
        else { $data = Get-MpComputerStatus -ErrorAction Stop }
        if ($null -eq $data) { throw 'No data returned.' }
    } catch { $problem = $_.Exception.Message }
    $nowUtc = [datetime]::UtcNow
    foreach ($entry in $section.Value.PSObject.Properties) {
        $expected = $entry.Value
        $optional = $false
        $display = $null
        $detail = $problem
        $status = 'Error'
        try {
            if ($problem) { throw $problem }
            if ($expected -is [pscustomobject] -and $expected.PSObject.Properties['optional']) {
                if ($expected.optional -isnot [bool] -or !$expected.PSObject.Properties['expected'] -or
                    @($expected.PSObject.Properties.Name | Where-Object { $_ -notin 'optional','expected' }).Count) {
                    throw 'Optional wrapper requires optional (boolean) and expected (rule or null).'
                }
                $optional = $expected.optional
                $expected = $expected.expected
            }
            $prop = $data.PSObject.Properties[$entry.Name]
            if ($null -eq $prop) { $status = 'Missing'; throw 'Property not returned.' }
            try { $value = $prop.Value } catch { $status = 'Unavailable'; throw }
            if ($null -eq $value -or ($value -is [string] -and [string]::IsNullOrWhiteSpace($value))) {
                $status = 'Unavailable'
                throw 'No value returned.'
            }
            if ($value -match '^\s*(?:N/A(?:\s*:|\s*$)|Access (?:is )?denied\b|Must be an administrator\b|Insufficient permissions\b)') {
                $status = 'Unavailable'
                throw 'Restricted or unavailable value.'
            }
            $display = $value
            if ($value -is [array]) { $display = ConvertTo-Json -InputObject $value -Compress }
            if ($null -eq $expected) {
                $label = $null
                $status = 'Info'
            } elseif ($expected -is [pscustomobject] -and $expected.PSObject.Properties['in']) {
                $label = 'in ' + (ConvertTo-Json -InputObject $expected.'in' -Compress)
            } elseif ($expected -is [pscustomobject]) {
                $unitName = $expected.unit
                if ($unitName -eq 'age' -and $value -is [datetime]) {
                    $display = '{0:u} ({1:N2}h old)' -f $value.ToUniversalTime(),($nowUtc-$value.ToUniversalTime()).TotalHours
                } else { $display = "$value$unitName" }
                $label = $expected.expected
                if ($expected.PSObject.Properties['min']) { $label = ">= $($expected.min)$unitName and $label" }
            } elseif ($expected -is [array]) { $label = ConvertTo-Json -InputObject $expected -Compress }
            else { $label = $expected }
            if ($status -ne 'Info') {
                if (Test-BaselineValue $value $expected) { $status = 'Pass' } else { $status = 'Fail' }
            }
        } catch {
            $detail = $_.Exception.Message
            $label = $null
            if ($null -ne $expected) { $label = ConvertTo-Json -InputObject $expected -Compress }
            if ($status -in 'Missing','Unavailable' -and ($optional -or $null -eq $expected)) {
                $status = 'Skipped'
            }
        }
        if (!$OnlyIssues -or $status -in 'Fail','Error','Missing','Unavailable') {
            [pscustomobject]@{
                ComputerName=$env:COMPUTERNAME
                Source=$section.Name
                Property=$entry.Name
                Actual=$display
                Expected=$label
                Status=$status
                Detail=$detail
            }
        }
    }
}
