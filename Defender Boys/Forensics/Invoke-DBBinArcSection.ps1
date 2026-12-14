function Invoke-DBBinArcSection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias('FullName', 'Path')]
        [string]$FilePath,

        [switch]$Raw
    )

    begin {
        function Test-MZ {
            param([byte[]]$Bytes)

            if ($Bytes.Length -lt 2) {
                return $false
            }

            return (
                $Bytes[0] -eq 0x4D -and
                $Bytes[1] -eq 0x5A
            )
        }
    }

    process {

        if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
            throw "File not found: $FilePath"
        }

        $fs = $null
        $br = $null

        try {

            $fs = [System.IO.File]::Open(
                $FilePath,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::ReadWrite
            )

            $br = New-Object System.IO.BinaryReader($fs)

            #
            # Validate MZ
            #
            $mz = $br.ReadBytes(2)

            if (-not (Test-MZ $mz)) {
                throw "File is not an MZ executable"
            }

            #
            # Read PE offset
            #
            $fs.Seek(0x3C, [System.IO.SeekOrigin]::Begin) | Out-Null
            $peOffset = $br.ReadUInt32()

            #
            # Validate PE signature
            #
            $fs.Seek($peOffset, [System.IO.SeekOrigin]::Begin) | Out-Null
            $peSig = $br.ReadBytes(4)

            if (
                $peSig[0] -ne 0x50 -or
                $peSig[1] -ne 0x45 -or
                $peSig[2] -ne 0x00 -or
                $peSig[3] -ne 0x00
            ) {
                throw "Invalid PE signature"
            }

            #
            # IMAGE_FILE_HEADER
            #
            $machine = $br.ReadUInt16()
            $sections = $br.ReadUInt16()
            $timeDateStamp = $br.ReadUInt32()
            $ptrToSymbols = $br.ReadUInt32()
            $numSymbols = $br.ReadUInt32()
            $optSize = $br.ReadUInt16()
            $chars = $br.ReadUInt16()

            #
            # Section table
            #
            $sectionOffset = $peOffset + 24 + $optSize
            $fs.Seek($sectionOffset, [System.IO.SeekOrigin]::Begin) | Out-Null

            $sectionList = @()

            for ($i = 0; $i -lt $sections; $i++) {

                $nameBytes = $br.ReadBytes(8)
                $name = ([Text.Encoding]::ASCII.GetString($nameBytes)).Trim([char]0)

                $virtualSize = $br.ReadUInt32()
                $virtualAddress = $br.ReadUInt32()
                $rawSize = $br.ReadUInt32()
                $rawPtr = $br.ReadUInt32()

                $ptrReloc = $br.ReadUInt32()
                $ptrLine = $br.ReadUInt32()

                $numReloc = $br.ReadUInt16()
                $numLine = $br.ReadUInt16()

                $secChars = $br.ReadUInt32()

                $sectionObj = [pscustomobject]@{
                    Name             = $name
                    VirtualAddress   = ('0x{0:X8}' -f $virtualAddress)
                    VirtualSize      = ('0x{0:X8}' -f $virtualSize)
                    RawSize          = ('0x{0:X8}' -f $rawSize)
                    RawPointer       = ('0x{0:X8}' -f $rawPtr)
                    Characteristics  = ('0x{0:X8}' -f $secChars)
                    RawOffset        = $rawPtr
                    Size             = $rawSize
                }

                $sectionList += $sectionObj
            }

            $result = [pscustomobject]@{
                FilePath        = (Resolve-Path $FilePath).Path
                Machine         = ('0x{0:X4}' -f $machine)
                Sections        = $sections
                Characteristics = ('0x{0:X4}' -f $chars)
                TimeDateStamp   = $timeDateStamp
                PEOffset        = ('0x{0:X8}' -f $peOffset)
                SectionTable    = $sectionList
            }

            if ($Raw) {
                return $result
            }

            Write-Host ""
            Write-Host ("File:            {0}" -f $result.FilePath)
            Write-Host ("Machine:         {0}" -f $result.Machine)
            Write-Host ("Sections:        {0}" -f $result.Sections)
            Write-Host ("Characteristics: {0}" -f $result.Characteristics)
            Write-Host ("PE Offset:       {0}" -f $result.PEOffset)
            Write-Host ""

            foreach ($s in $sectionList) {

                "{0,-8} VA={1} VSZ={2} RAW={3} PTR={4} CHR={5}" -f `
                    $s.Name,
                    $s.VirtualAddress,
                    $s.VirtualSize,
                    $s.RawSize,
                    $s.RawPointer,
                    $s.Characteristics
            }

            return $result
        }
        finally {

            if ($br) {
                $br.Close()
            }

            if ($fs) {
                $fs.Close()
            }
        }
    }
}