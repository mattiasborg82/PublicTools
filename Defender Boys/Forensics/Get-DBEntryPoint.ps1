function Get-DBEntryPoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Address,

        [Parameter(Mandatory = $false)]
        [string]$ImageBase = "00400000"
    )

    $cleanAddress = $Address -replace "^0x", ""
    $cleanImageBase = $ImageBase -replace "^0x", ""

    $entryRva = [Convert]::ToUInt64($cleanAddress, 16)
    $base = [Convert]::ToUInt64($cleanImageBase, 16)
    $entryPoint = $base + $entryRva

    [PSCustomObject]@{
        ImageBase     = ('0x{0:X8}' -f $base)
        EntryPointRVA = ('0x{0:X8}' -f $entryRva)
        EntryPointVA  = ('0x{0:X8}' -f $entryPoint)
        WinDbgCommand = ('u {0:X8}' -f $entryPoint)
    }
}
