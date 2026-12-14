function Get-DBZipPasswordHash {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ZipPath,

        # Optional path inside the archive. Use forward or backslashes.
        [string]$EntryPath,

        # Optional output file. Contains one hashcat record per line.
        [string]$OutputPath,

        # Hashcat mode 13600 has an inline-data limit.
        [ValidateRange(0, 8388607)]
        [long]$MaxDataBytes = 8388607
    )

    $ErrorActionPreference = 'Stop'
    $resolvedZip = (Resolve-Path -LiteralPath $ZipPath -ErrorAction Stop).Path

    $stream = [System.IO.File]::Open(
        $resolvedZip,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::Read
    )
    $reader = New-Object System.IO.BinaryReader($stream)

    try {
        if ($stream.Length -lt 22) {
            throw 'The file is too small to contain a ZIP end record.'
        }

        # Locate End of Central Directory in the final 65,557 bytes.
        $tailLength = [int][Math]::Min([long]65557, $stream.Length)
        $tailStart = $stream.Length - $tailLength
        $stream.Position = $tailStart
        $tail = $reader.ReadBytes($tailLength)

        $eocdIndex = -1
        for ($i = $tail.Length - 22; $i -ge 0; $i--) {
            if ([BitConverter]::ToUInt32($tail, $i) -eq 0x06054b50) {
                $commentLength = [BitConverter]::ToUInt16($tail, $i + 20)

                if (($i + 22 + $commentLength) -eq $tail.Length) {
                    $eocdIndex = $i
                    break
                }
            }
        }

        if ($eocdIndex -lt 0) {
            throw 'Could not find a valid ZIP End of Central Directory record.'
        }

        $eocdOffset = $tailStart + $eocdIndex
        $stream.Position = $eocdOffset + 4

        $diskNumber = $reader.ReadUInt16()
        $centralDirectoryDisk = $reader.ReadUInt16()
        $entriesOnDisk = $reader.ReadUInt16()
        $entryCount = $reader.ReadUInt16()
        $centralDirectorySize = $reader.ReadUInt32()
        $centralDirectoryOffset = $reader.ReadUInt32()
        $archiveCommentLength = $reader.ReadUInt16()

        if ($diskNumber -ne 0 -or
            $centralDirectoryDisk -ne 0 -or
            $entriesOnDisk -ne $entryCount) {
            throw 'Multi-disk ZIP archives are not supported.'
        }

        if ($entryCount -eq 65535 -or
            $centralDirectorySize -eq 4294967295 -or
            $centralDirectoryOffset -eq 4294967295) {
            throw 'ZIP64 archives are not supported.'
        }

        if (([long]$centralDirectoryOffset + [long]$centralDirectorySize) -gt $stream.Length) {
            throw 'The central directory extends beyond the ZIP file.'
        }

        # This archive's selected entry names are ASCII or UTF-8.
        $ascii = [System.Text.Encoding]::ASCII
        $utf8 = [System.Text.Encoding]::UTF8

        # Read central-directory metadata first. This keeps the stream position
        # independent of later seeks into each entry's encrypted data.
        $aesEntries = New-Object 'System.Collections.Generic.List[object]'
        $stream.Position = $centralDirectoryOffset

        for ($entryIndex = 0; $entryIndex -lt $entryCount; $entryIndex++) {
            if ($reader.ReadUInt32() -ne 0x02014b50) {
                throw "Invalid central directory record at entry $entryIndex."
            }

            $versionMadeBy = $reader.ReadUInt16()
            $versionNeeded = $reader.ReadUInt16()
            $flags = $reader.ReadUInt16()
            $method = $reader.ReadUInt16()
            $modifiedTime = $reader.ReadUInt16()
            $modifiedDate = $reader.ReadUInt16()
            $crc32 = $reader.ReadUInt32()
            $compressedSize = $reader.ReadUInt32()
            $uncompressedSize = $reader.ReadUInt32()
            $nameLength = $reader.ReadUInt16()
            $extraLength = $reader.ReadUInt16()
            $commentLength = $reader.ReadUInt16()
            $diskStart = $reader.ReadUInt16()
            $internalAttributes = $reader.ReadUInt16()
            $externalAttributes = $reader.ReadUInt32()
            $localHeaderOffset = $reader.ReadUInt32()

            if ($compressedSize -eq 4294967295 -or
                $uncompressedSize -eq 4294967295 -or
                $localHeaderOffset -eq 4294967295) {
                throw 'ZIP64 entry fields are not supported.'
            }

            $nameBytes = $reader.ReadBytes($nameLength)
            $extraBytes = $reader.ReadBytes($extraLength)

            if ($nameBytes.Length -ne $nameLength -or
                $extraBytes.Length -ne $extraLength) {
                throw 'Unexpected end of file while reading central directory.'
            }

            $reader.BaseStream.Position += $commentLength

            if (($flags -band 0x0001) -eq 0 -or $method -ne 99) {
                continue
            }

            $nameEncoding = if (($flags -band 0x0800) -ne 0) {
                $utf8
            } else {
                $ascii
            }

            $entryName = $nameEncoding.GetString($nameBytes)
            $normalizedName = $entryName.Replace('\', '/')

            if ($EntryPath) {
                $wantedName = $EntryPath.Replace('\', '/')
                if (-not [string]::Equals(
                    $normalizedName,
                    $wantedName,
                    [System.StringComparison]::OrdinalIgnoreCase
                )) {
                    continue
                }
            }

            # Find WinZip AES extra field 0x9901.
            $strength = 0
            for ($p = 0; $p + 4 -le $extraBytes.Length;) {
                $fieldId = [BitConverter]::ToUInt16($extraBytes, $p)
                $fieldLength = [BitConverter]::ToUInt16($extraBytes, $p + 2)
                $fieldData = $p + 4

                if (($fieldData + $fieldLength) -gt $extraBytes.Length) {
                    throw "Malformed extra field in '$entryName'."
                }

                if ($fieldId -eq 0x9901 -and $fieldLength -ge 7) {
                    $vendorId = [System.Text.Encoding]::ASCII.GetString(
                        $extraBytes, $fieldData + 2, 2
                    )

                    if ($vendorId -eq 'AE') {
                        $strength = [int]$extraBytes[$fieldData + 4]
                        break
                    }
                }

                $p = $fieldData + $fieldLength
            }

            if ($strength -lt 1 -or $strength -gt 3) {
                continue
            }

            $aesEntries.Add([pscustomobject]@{
                Name              = $entryName
                Strength          = $strength
                CompressedSize    = [long]$compressedSize
                LocalHeaderOffset = [long]$localHeaderOffset
            })
        }

        if ($EntryPath -and $aesEntries.Count -eq 0) {
            throw "No WinZip AES entry matched '$EntryPath'."
        }

        $results = New-Object 'System.Collections.Generic.List[object]'
        $skippedLarge = New-Object 'System.Collections.Generic.List[string]'

        foreach ($entry in $aesEntries) {
            $saltLength = 4 + (4 * $entry.Strength)
            $overhead = $saltLength + 2 + 10
            $dataLength = $entry.CompressedSize - $overhead

            if ($dataLength -lt 0) {
                throw "Invalid AES data length in '$($entry.Name)'."
            }

            if ($dataLength -gt $MaxDataBytes) {
                if ($EntryPath) {
                    throw "Entry '$($entry.Name)' has $dataLength encrypted data bytes, exceeding MaxDataBytes ($MaxDataBytes)."
                }

                $skippedLarge.Add($entry.Name)
                continue
            }

            # Locate the encrypted data after the local file header.
            $stream.Position = $entry.LocalHeaderOffset

            if ($reader.ReadUInt32() -ne 0x04034b50) {
                throw "Invalid local file header for '$($entry.Name)'."
            }

            $localVersion = $reader.ReadUInt16()
            $localFlags = $reader.ReadUInt16()
            $localMethod = $reader.ReadUInt16()
            $localTime = $reader.ReadUInt16()
            $localDate = $reader.ReadUInt16()
            $localCrc32 = $reader.ReadUInt32()
            $localCompressedSize = $reader.ReadUInt32()
            $localUncompressedSize = $reader.ReadUInt32()
            $localNameLength = $reader.ReadUInt16()
            $localExtraLength = $reader.ReadUInt16()

            $dataOffset = $stream.Position + $localNameLength + $localExtraLength

            if (($dataOffset + $entry.CompressedSize) -gt $stream.Length) {
                throw "Encrypted data for '$($entry.Name)' extends beyond the ZIP file."
            }

            $stream.Position = $dataOffset

            $salt = $reader.ReadBytes($saltLength)
            $verifier = $reader.ReadBytes(2)
            $encryptedData = $reader.ReadBytes([int]$dataLength)
            $authCode = $reader.ReadBytes(10)

            if ($salt.Length -ne $saltLength -or
                $verifier.Length -ne 2 -or
                $encryptedData.Length -ne $dataLength -or
                $authCode.Length -ne 10) {
                throw "Unexpected end of AES data in '$($entry.Name)'."
            }

            $saltHex = [BitConverter]::ToString($salt).Replace('-', '').ToLowerInvariant()
            $verifierHex = [BitConverter]::ToString($verifier).Replace('-', '').ToLowerInvariant()
            $dataHex = [BitConverter]::ToString($encryptedData).Replace('-', '').ToLowerInvariant()
            $authHex = [BitConverter]::ToString($authCode).Replace('-', '').ToLowerInvariant()
            $dataLengthHex = $dataLength.ToString('x', [Globalization.CultureInfo]::InvariantCulture)

            $hash = '$zip2$*0*{0}*0*{1}*{2}*{3}*{4}*{5}*$/zip2$' -f `
                $entry.Strength,
                $saltHex,
                $verifierHex,
                $dataLengthHex,
                $dataHex,
                $authHex

            $results.Add([pscustomobject]@{
                EntryPath    = $entry.Name
                StrengthBits = 128 + (64 * ($entry.Strength - 1))
                HashcatMode  = 13600
                Hash         = $hash
            })
        }

        if ($results.Count -eq 0) {
            throw 'No eligible small WinZip AES entries were found.'
        }

        if ($OutputPath) {
            $fullOutputPath = [System.IO.Path]::GetFullPath($OutputPath)

            if ([string]::Equals(
                $fullOutputPath,
                $resolvedZip,
                [System.StringComparison]::OrdinalIgnoreCase
            )) {
                throw 'OutputPath cannot be the ZIP archive itself.'
            }

            $outputDirectory = [System.IO.Path]::GetDirectoryName($fullOutputPath)
            if (-not [System.IO.Directory]::Exists($outputDirectory)) {
                throw "Output directory does not exist: $outputDirectory"
            }

            $hashLines = [string[]]@($results | ForEach-Object { $_.Hash })
            [System.IO.File]::WriteAllLines(
                $fullOutputPath,
                $hashLines,
                (New-Object System.Text.UTF8Encoding($false))
            )
        }

        foreach ($result in $results) {
            $result
        }

        foreach ($name in $skippedLarge) {
            Write-Warning "Skipped '$name' because its encrypted payload exceeds MaxDataBytes."
        }
    }
    finally {
        $reader.Dispose()
        $stream.Dispose()
    }
}