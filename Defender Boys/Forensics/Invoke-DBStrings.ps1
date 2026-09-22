Function Invoke-DBExtractStrings{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName, ValueFromPipeline)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$Out
    )


$bytes = [System.IO.File]::ReadAllBytes($Path)
$sb = New-Object System.Text.StringBuilder
$results = New-Object System.Collections.Generic.List[string]

foreach ($b in $bytes) {
    if ($b -ge 32 -and $b -le 126) {
        [void]$sb.Append([char]$b)
    } else {
        if ($sb.Length -ge 5) {
            $results.Add($sb.ToString())
        }
        $sb.Clear() | Out-Null
    }
}
if ($sb.Length -ge 5) { $results.Add($sb.ToString()) }
$results | Set-Content -Encoding ASCII $Out
}


Function Get-DBGOMarkers {
        [CmdletBinding()]
        param(
            [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName, ValueFromPipeline)]
            [string[]]$Path
        )
Select-String -Path $Path -Pattern `
"vmdk","vmx","vmfs","vswp","vmsn","esxcli","vim-cmd","hostd","vpxa","/vmfs/volumes","vmware","vssadmin","wbadmin","bcdedit","wevtutil","shadow","cmd.exe","powershell","http://","https://","User-Agent","POST","GET","Authorization","Bearer","socket","beacon","task","command","encrypt","ransom","onion","tor" `
-CaseSensitive:$false
}
