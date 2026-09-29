function Get-DBDLPExclusions {
    <#
     Provided by Defender Boys https://www.defenderboys.com 
     Retrieves the DLP exclusions from the Windows Defender registry configuration.
     @mattiasborg82
    #>
    [CmdletBinding()]
    param(
        [string]$Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\DLP Configs',
        [string]$Name = 'DbVarBinaryConfigsBlob'
    )

    $bytes = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name

    if ($bytes -isnot [byte[]]) {
        throw "Unsupported registry value type: $($bytes.GetType().FullName). Expected REG_BINARY / byte[]."
    }

    $text = [System.Text.Encoding]::Unicode.GetString($bytes)

    $matches = [regex]::Matches(
        $text,
        '(%[A-Za-z0-9()]+%\\[^\x00-\x1f"]+?\.exe|\*\\[^\x00-\x1f"]+?\.exe|[A-Za-z0-9_.+-]+\.exe)',
        'IgnoreCase'
    )

    $seen = @{}
    $index = 0

    foreach ($match in $matches) {
        $value = $match.Value.Trim()

        # Clean common binary leftovers before env vars/wildcards.
        $value = $value -replace '^[^\%\*A-Za-z0-9]+', ''

        if ([string]::IsNullOrWhiteSpace($value)) {
            continue
        }

        if ($seen.ContainsKey($value.ToLowerInvariant())) {
            continue
        }

        $seen[$value.ToLowerInvariant()] = $true
        $index++

        $type = if ($value -like '%\*%') {
            'WildcardPath'
        }
        elseif ($value -like '*\*') {
            'Path'
        }
        elseif ($value -like '*.exe') {
            'ProcessName'
        }
        else {
            'Unknown'
        }

        [pscustomobject]@{
            Index = $index
            Type  = $type
            Value = $value
        }
    }
}
