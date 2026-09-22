function Search-DBLogFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string[]]$SearchStrings,

        [int]$ContextBytes = 128,

        [switch]$UnicodeOnly,

        [switch]$AsciiOnly
    )

    begin {

        if (-not (Test-Path -LiteralPath $Path)) {
            throw "File not found: $Path"
        }

        $encodings = @()

        if (-not $UnicodeOnly) {
            $encodings += @{
                Name = "ASCII"
                Encoding = [System.Text.Encoding]::ASCII
                Width = 1
            }
        }

        if (-not $AsciiOnly) {
            $encodings += @{
                Name = "UTF16"
                Encoding = [System.Text.Encoding]::Unicode
                Width = 2
            }
        }

        $patterns = @()

        foreach ($s in $SearchStrings) {

            foreach ($enc in $encodings) {

                $patterns += [PSCustomObject]@{
                    SearchString = $s
                    Encoding     = $enc.Name
                    Width        = $enc.Width
                    Bytes        = $enc.Encoding.GetBytes($s)
                }
            }
        }

        $stream = [System.IO.File]::Open(
            $Path,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )

        $fileSize = $stream.Length

        Write-Verbose "Opened file: $Path"
        Write-Verbose "Size: $fileSize bytes"
    }

    process {

        try {

            $bufferSize = 4MB
            $buffer = New-Object byte[] $bufferSize

            $globalOffset = 0L

            while (($bytesRead = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {

                foreach ($pattern in $patterns) {

                    $searchBytes = $pattern.Bytes
                    $searchLen = $searchBytes.Length

                    for ($i = 0; $i -le ($bytesRead - $searchLen); $i++) {

                        $match = $true

                        for ($j = 0; $j -lt $searchLen; $j++) {

                            if ($buffer[$i + $j] -ne $searchBytes[$j]) {
                                $match = $false
                                break
                            }
                        }

                        if ($match) {

                            $absoluteOffset = $globalOffset + $i

                            $contextStart = [Math]::Max(0, $absoluteOffset - $ContextBytes)
                            $contextEnd = [Math]::Min($fileSize - 1, $absoluteOffset + $searchLen + $ContextBytes)

                            $contextLength = $contextEnd - $contextStart + 1

                            $contextBuffer = New-Object byte[] $contextLength

                            $currentPos = $stream.Position

                            $stream.Seek($contextStart, [System.IO.SeekOrigin]::Begin) | Out-Null
                            $null = $stream.Read($contextBuffer, 0, $contextBuffer.Length)

                            $stream.Seek($currentPos, [System.IO.SeekOrigin]::Begin) | Out-Null

                            $asciiText = [System.Text.Encoding]::ASCII.GetString($contextBuffer)
                            $unicodeText = [System.Text.Encoding]::Unicode.GetString($contextBuffer)

                            [PSCustomObject]@{
                                SearchString = $pattern.SearchString
                                Encoding     = $pattern.Encoding
                                OffsetHex    = ('0x{0:X}' -f $absoluteOffset)
                                OffsetDec    = $absoluteOffset
                                ContextASCII = ($asciiText -replace '[^\x20-\x7E]', '.')
                                ContextUTF16 = ($unicodeText -replace '[^\x20-\x7E]', '.')
                            }
                        }
                    }
                }

                $globalOffset += $bytesRead
            }
        }
        finally {

            if ($stream) {
                $stream.Close()
                $stream.Dispose()
            }
        }
    }
}