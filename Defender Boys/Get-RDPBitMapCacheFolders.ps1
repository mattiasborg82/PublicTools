function Get-RDPBitMapCacheFolders {
    [CmdletBinding()]
    param([SWITCH]$KAPEDump)

    $drives = Get-PSDrive -PSProvider FileSystem |
        Where-Object { $_.Name -ne "C" -and (Test-Path "$($_.Name):\") }

    foreach ($drive in $drives) {
        
            if($KAPEDump) {
              
            }
            else{
                $usersRoot = "$($drive.Name):\C\Users"
            }

        if (-not (Test-Path $usersRoot)) {
            continue
        }

        Get-ChildItem -Path $usersRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $userFolder = $_
        
            $cachePath = Join-Path $userFolder.FullName "AppData\Local\Microsoft\Terminal Server Client\Cache"

            if (-not (Test-Path $cachePath)) {
                return
            }

            $items = Get-ChildItem -Path $cachePath -Force -ErrorAction SilentlyContinue

            if ($items) {
                [pscustomobject]@{
                    Drive       = $drive.Name
                    Username    = $userFolder.Name
                    CacheFolder = $cachePath
                    FileCount   = ($items | Where-Object { -not $_.PSIsContainer }).Count
                    FolderCount = ($items | Where-Object { $_.PSIsContainer }).Count
                    TotalBytes  = ($items | Measure-Object -Property Length -Sum).Sum
                }
            }
        }
    }
}