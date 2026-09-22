Function Get-DBGOMarkers {
        [CmdletBinding()]
        param(
            [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName, ValueFromPipeline)]
            [string[]]$Path
        )

$bytes = [System.IO.File]::ReadAllBytes($Path)
$text = [System.Text.Encoding]::ASCII.GetString($bytes)

"Go build marker: " + $text.Contains("Go buildinf:")
"pclntab marker:   " + $text.Contains("pclntab")
"runtime marker:   " + $text.Contains("runtime.")
"main marker:      " + $text.Contains("main.")
}