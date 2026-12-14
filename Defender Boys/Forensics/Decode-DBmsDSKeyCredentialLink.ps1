function Decode-DBmsDSKeyCredentialLink {
    <#
    .SYNOPSIS
        Decodes a version 2 msDS-KeyCredentialLink DN-Binary value offline.
    .PARAMETER Blob
        The value as B:<hex count>:<hex payload>, optionally followed by :<object DN>.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [ValidateNotNullOrEmpty()]
        [string]$Blob
    )

    begin {
        function ConvertTo-KeyCredentialHex {
            param([byte[]]$Bytes)
            [BitConverter]::ToString($Bytes).Replace('-', '')
        }

        function Read-KeyCredentialTimestamp {
            param([byte[]]$Bytes, [bool]$EntraSource)

            if ($null -eq $Bytes -or $Bytes.Length -ne 8) { return }
            $raw = [BitConverter]::ToInt64($Bytes, 0)
            if ($raw -eq 0) { return }

            try {
                # The Entra samples use .NET's UTC DateTime binary representation.
                if ($EntraSource -and ($raw -shr 62) -eq 1) {
                    [datetime]::FromBinary($raw)
                }
                else {
                    [datetime]::FromFileTimeUtc($raw)
                }
            }
            catch {
                # Keep the original timestamp bytes in Entries if decoding fails.
                $null
            }
        }

        $fieldNames = @{
            1 = 'KeyID'
            2 = 'KeyHash'
            3 = 'KeyMaterial'
            4 = 'KeyUsage'
            5 = 'KeySource'
            6 = 'DeviceId'
            7 = 'CustomKeyInformation'
            8 = 'ApproximateLastLogonTime'
            9 = 'KeyCreationTime'
        }
        $usageNames = @{ 1 = 'NGC'; 7 = 'FIDO'; 8 = 'FEK' }
        $sourceNames = @{ 0 = 'AD'; 1 = 'Entra' }
    }

    process {
        try {
            $match = [regex]::Match($Blob.Trim(), '\A[Bb]:(?<count>[0-9]+):(?<hex>[0-9A-Fa-f]+)(?::(?<dn>.+))?\z')
            if (-not $match.Success) {
                throw 'Expected B:<hex count>:<hex payload>[:<object DN>].'
            }

            $hex = $match.Groups['hex'].Value
            $count = 0
            if (-not [int]::TryParse($match.Groups['count'].Value, [ref]$count) -or
                $count -ne $hex.Length -or ($count % 2) -ne 0) {
                throw "The declared hex count does not match a whole-byte payload of $($hex.Length) hex characters."
            }

            $bytes = [byte[]]::new($count / 2)
            for ($i = 0; $i -lt $bytes.Length; $i++) {
                $bytes[$i] = [Convert]::ToByte($hex.Substring(2 * $i, 2), 16)
            }
            if ($bytes.Length -lt 4) { throw 'The payload lacks the four-byte version header.' }

            $version = [BitConverter]::ToUInt32($bytes, 0)
            if ($version -ne 0x200) { throw ('Unsupported blob version 0x{0:X8}.' -f $version) }

            $values = @{}
            $entries = [System.Collections.Generic.List[object]]::new()
            $position = 4
            $hashEnd = $null
            while ($position -lt $bytes.Length) {
                if ($bytes.Length - $position -lt 3) {
                    throw "Truncated entry header at byte offset $position."
                }
                $length = [BitConverter]::ToUInt16($bytes, $position)
                $identifier = [int]$bytes[$position + 2]
                $position += 3
                if ($length -gt $bytes.Length - $position) {
                    throw ('Truncated value for entry 0x{0:X2}.' -f $identifier)
                }

                $value = [byte[]]::new($length)
                [Array]::Copy($bytes, $position, $value, 0, $length)
                $position += $length
                if ($values.ContainsKey($identifier)) {
                    throw ('Duplicate entry 0x{0:X2}.' -f $identifier)
                }
                $values[$identifier] = $value
                if ($identifier -eq 2) { $hashEnd = $position }
                $entries.Add([pscustomobject]@{
                    Identifier = '0x{0:X2}' -f $identifier
                    Name       = $fieldNames[$identifier]
                    ByteCount  = $length
                    Hex        = ConvertTo-KeyCredentialHex $value
                })
            }

            $usage = if ($values.ContainsKey(4) -and $values[4].Length -eq 1) { [int]$values[4][0] }
            $source = if ($values.ContainsKey(5) -and $values[5].Length -eq 1) { [int]$values[5][0] }
            $usageName = if ($null -ne $usage) {
                if ($usageNames.ContainsKey($usage)) { $usageNames[$usage] }
                else { 'Unknown (0x{0:X2})' -f $usage }
            }
            $sourceName = if ($null -ne $source) {
                if ($sourceNames.ContainsKey($source)) { $sourceNames[$source] }
                else { 'Unknown (0x{0:X2})' -f $source }
            }
            $deviceId = if ($values.ContainsKey(6) -and $values[6].Length -eq 16) { [guid]::new([byte[]]$values[6]) }

            $keyId = if ($values.ContainsKey(1)) { ConvertTo-KeyCredentialHex $values[1] }
            $keyHash = if ($values.ContainsKey(2)) { ConvertTo-KeyCredentialHex $values[2] }
            $keyHashMatches = $null
            $keyIdMatches = $null
            $sha256 = [System.Security.Cryptography.SHA256]::Create()
            try {
                if ($null -ne $hashEnd) {
                    $computed = $sha256.ComputeHash($bytes, $hashEnd, $bytes.Length - $hashEnd)
                    $keyHashMatches = $keyHash -eq (ConvertTo-KeyCredentialHex $computed)
                }
                if ($values.ContainsKey(1) -and $values[1].Length -eq 32 -and $values.ContainsKey(3) -and $source -ne 1) {
                    $computed = $sha256.ComputeHash([byte[]]$values[3])
                    $keyIdMatches = $keyId -eq (ConvertTo-KeyCredentialHex $computed)
                }
            }
            finally {
                $sha256.Dispose()
            }

            $keyMaterialFormat = $null
            $keyMaterialByteCount = $null
            $keyMaterialJson = $null
            $displayName = $null
            if ($values.ContainsKey(3)) {
                $keyMaterialByteCount = $values[3].Length
            }
            if ($keyMaterialByteCount -gt 0) {
                $material = $values[3]
                $keyMaterialFormat = 'Binary'
                if ($material[0] -eq 0x7B) {
                    $jsonText = [Text.Encoding]::UTF8.GetString($material)
                    try {
                        $keyMaterialJson = ConvertFrom-Json -InputObject $jsonText -ErrorAction Stop
                        $keyMaterialFormat = 'JSON'
                        if ($null -ne $keyMaterialJson -and $keyMaterialJson.PSObject.Properties['displayName']) {
                            $displayName = $keyMaterialJson.displayName
                        }
                    }
                    catch {
                        $keyMaterialFormat = 'Binary'
                    }
                }
                elseif ($material.Length -ge 4 -and [Text.Encoding]::ASCII.GetString($material, 0, 4) -eq 'RSA1') {
                    $keyMaterialFormat = 'CNG RSA public key'
                }
                elseif ($material[0] -eq 0x30) {
                    $keyMaterialFormat = 'ASN.1 sequence (candidate)'
                    # Recognize the 2048-bit PKCS#1 RSA layout in the supplied samples.
                    if ($material.Length -eq 270 -and
                        [BitConverter]::ToString($material, 0, 9) -eq '30-82-01-0A-02-82-01-01-00' -and
                        $material[9] -ge 0x80 -and
                        [BitConverter]::ToString($material, 265, 5) -eq '02-03-01-00-01') {
                        $keyMaterialFormat = 'DER RSA 2048 public key'
                    }
                }
            }

            $keyCreationTimeUtc = Read-KeyCredentialTimestamp $values[9] ($source -eq 1)
            $approximateLastLogonTimeUtc = Read-KeyCredentialTimestamp $values[8] ($source -eq 1)

            [pscustomobject]@{
                ObjectDN                      = $match.Groups['dn'].Value
                Version                       = '0x{0:X8}' -f $version
                HexCharacterCount             = $count
                BlobByteCount                 = $bytes.Length
                KeyUsage                      = $usageName
                KeySource                     = $sourceName
                DeviceId                      = $deviceId
                KeyId                         = $keyId
                KeyHash                       = $keyHash
                KeyIdMatchesSHA256            = $keyIdMatches
                KeyHashMatches                = $keyHashMatches
                KeyMaterialByteCount          = $keyMaterialByteCount
                KeyMaterialFormat             = $keyMaterialFormat
                DisplayName                   = $displayName
                KeyCreationTimeUtc            = $keyCreationTimeUtc
                ApproximateLastLogonTimeUtc   = $approximateLastLogonTimeUtc
                KeyMaterialJson               = $keyMaterialJson
                Entries                       = $entries.ToArray()
            }
        }
        catch {
            Write-Error -Message $_.Exception.Message -Category InvalidData
        }
    }
}
