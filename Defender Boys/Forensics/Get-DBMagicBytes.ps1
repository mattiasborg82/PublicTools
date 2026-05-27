function Get-DBMagicBytes {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName, ValueFromPipeline)]
        [Alias('FullName', 'Path')]
        [string]$FilePath,

        [int]$MaxBytes = 40960,

        [switch]$Raw
    )

    function Get-BytesHex {
        param(
            [byte[]]$Bytes,
            [int]$Count = 32
        )

        if ($null -eq $Bytes -or $Bytes.Length -eq 0) {
            return ''
        }

        ($Bytes | Select-Object -First $Count | ForEach-Object {
            $_.ToString('X2')
        }) -join ' '
    }

    function Test-Sig {
        param(
            [byte[]]$Buffer,
            [byte[]]$Signature,
            [int]$Offset = 0
        )

        if ($null -eq $Buffer) { return $false }
        if ($null -eq $Signature) { return $false }
        if ($Offset -lt 0) { return $false }
        if ($Buffer.Length -lt ($Offset + $Signature.Length)) { return $false }

        for ($i = 0; $i -lt $Signature.Length; $i++) {
            if ($Buffer[$Offset + $i] -ne $Signature[$i]) {
                return $false
            }
        }

        return $true
    }

    function Read-UInt16LE {
        param(
            [byte[]]$Bytes,
            [int]$Offset
        )

        if ($Bytes.Length -lt ($Offset + 2)) {
            return $null
        }

        return [uint16]($Bytes[$Offset] -bor ($Bytes[$Offset + 1] -shl 8))
    }

    function Read-UInt32LE {
        param(
            [byte[]]$Bytes,
            [int]$Offset
        )

        if ($Bytes.Length -lt ($Offset + 4)) {
            return $null
        }

        return [uint32](
            $Bytes[$Offset] `
                -bor ($Bytes[$Offset + 1] -shl 8) `
                -bor ($Bytes[$Offset + 2] -shl 16) `
                -bor ($Bytes[$Offset + 3] -shl 24)
        )
    }

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw "File not found: $FilePath"
    }

    $fi = Get-Item -LiteralPath $FilePath -ErrorAction Stop

    if ($fi.Length -eq 0) {
        return [pscustomobject]@{
            FilePath   = $fi.FullName
            Type       = 'Empty'
            MagicBytes = ''
            BytesRead  = 0
            Details    = $null
        }
    }

    $bytesToRead = [Math]::Min($MaxBytes, $fi.Length)
    [byte[]]$buf = New-Object byte[] $bytesToRead

    $fs = [System.IO.File]::Open(
        $fi.FullName,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite
    )

    try {
        $read = $fs.Read($buf, 0, $buf.Length)
    }
    finally {
        $fs.Dispose()
    }

    if ($read -le 0) {
        return [pscustomobject]@{
            FilePath   = $fi.FullName
            Type       = 'Unreadable'
            MagicBytes = ''
            BytesRead  = 0
            Details    = $null
        }
    }

    if ($read -lt $buf.Length) {
        $tmp = New-Object byte[] $read
        [Array]::Copy($buf, $tmp, $read)
        $buf = $tmp
    }

    $type = 'Unknown'
    $details = $null

    if (Test-Sig $buf ([byte[]](0x4D, 0x5A)) 0) {
        $type = 'MZ/PE candidate'

        $e_lfanew = Read-UInt32LE $buf 0x3C

        if ($null -ne $e_lfanew -and ($e_lfanew + 4) -le $buf.Length) {
            if (Test-Sig $buf ([byte[]](0x50, 0x45, 0x00, 0x00)) ([int]$e_lfanew)) {
                $type = 'PE'

                $fileHeader = [int]$e_lfanew + 4
                $machine = Read-UInt16LE $buf $fileHeader

                $details = [pscustomobject]@{
                    PEOffset = $e_lfanew
                    Machine  = ('0x{0:X4}' -f $machine)
                }
            }
        }
    }
    elseif (Test-Sig $buf ([byte[]](0x7F, 0x45, 0x4C, 0x46)) 0) {
        $type = 'ELF'
    }
    elseif (Test-Sig $buf ([byte[]](0x50, 0x4B, 0x03, 0x04)) 0) {
        $type = 'ZIP/JAR/DOCX/XLSX'
    }
    elseif (Test-Sig $buf ([byte[]](0x25, 0x50, 0x44, 0x46)) 0) {
        $type = 'PDF'
    }
    elseif (Test-Sig $buf ([byte[]](0x89, 0x50, 0x4E, 0x47)) 0) {
        $type = 'PNG'
    }

    if ($Raw) {
        return $buf
    }

    [pscustomobject]@{
        FilePath   = $fi.FullName
        Type       = $type
        MagicBytes = Get-BytesHex -Bytes $buf -Count 32
        BytesRead  = $read
        Details    = $details
    }
}