# Unpack:
.\upx.exe -d -o c:\users\cybersoldier\downloads\LogmeIn_unpacked.exe c:\users\cybersoldier\downloads\LogmeIn.exe


```powershell
function Get-DBEntryPoint {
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
        ImageBase       = ('0x{0:X8}' -f $base)
        EntryPointRVA   = ('0x{0:X8}' -f $entryRva)
        EntryPointVA    = ('0x{0:X8}' -f $entryPoint)
        WinDbgCommand   = ('u {0:X8}' -f $entryPoint)
    }
}

```

# First WinDbg Commands for unpacked.exe
 
## Load symbols and refresh module info
```text
.symfix
.reload /f
```
Sets Microsoft symbol path and reloads symbols.

## List loaded modules
```text
lm
```
Shows all loaded modules and base/end addresses.

## Show detailed module information
```text
lmv m LogmeIn_unpacked

This gives the ImageBase:
Look for
Start End 00007ff7be5d0000 00007ff7be9f1000

```
Shows image path, size, version info, timestamp, and metadata.

## Show PE headers and sections
```text
!dh LogmeIn_unpacked
```
Shows PE header, entry point RVA, section names, and permissions.

## Show imports/exports and data directories
```text
!dh LogmeIn_unpacked -f

look for  18B060 address of entry point
```
Shows import directory, export directory, resources, and PE data directories.

## Calculate actual entry point manually
```text
? <ImageBase> + <AddressOfEntryPoint>

18B060
be5d0000
```
Adds image base and entry point RVA.
```text
Example:

? 00400000 + 02BABF90

```

## Disassemble entry point
```text
u <CalculatedEntryPoint>
```
Disassembles instructions at the real entry point.

## Disassemble full function at address
```text
uf <FunctionAddress>
```
Disassembles a complete function when WinDbg can identify it.

## Search for rclone strings
```text
s -sa <ImageBase> L?<ImageSize> "rclone"
```
Searches ASCII memory for rclone indicators.

## Search for Go runtime strings
```text
s -sa <ImageBase> L?<ImageSize> "goroutine"
s -sa <ImageBase> L?<ImageSize> "runtime."
s -sa <ImageBase> L?<ImageSize> "Go build"
```
Checks whether the binary is Go-based.

## Search for cloud backend strings
```text
s -sa <ImageBase> L?<ImageSize> "mega"
s -sa <ImageBase> L?<ImageSize> "sftp"
s -sa <ImageBase> L?<ImageSize> "webdav"
s -sa <ImageBase> L?<ImageSize> "dropbox"
s -sa <ImageBase> L?<ImageSize> "onedrive"
s -sa <ImageBase> L?<ImageSize> "s3"
s -sa <ImageBase> L?<ImageSize> "azureblob"
```
Looks for exfiltration backend support.

## Show process command line and PEB
```text
!peb
```
Shows command line, environment, image path, and loaded modules.

## Show all threads
```text
~
```
Lists process threads.

Show all thread stacks
```text
~* kv
```
Shows call stacks for all threads.

## Show handles
```text
!handle 0 3
```
Lists open file, registry, mutex, event, and process handles.

## Show memory layout
```text
!address -summary
```
Summarizes memory regions.

"" Find private executable memory
```text
!address -f:MEM_PRIVATE
```
Looks for unpacked or injected executable regions.

## Break on file creation/opening
```text
bp kernelbase!CreateFileW
```
Breaks when the process opens or creates files.

## Show CreateFileW filename on x86
```text
du poi(@esp+4)
```
Run after the breakpoint hits.

## Break on process creation
```text
bp kernelbase!CreateProcessW
```
Breaks if the binary launches child processes.

## Break on network connect
```text
bp ws2_32!connect
```
Breaks when the process makes socket connections.

## Break on WinHTTP request sending
```text
bp winhttp!WinHttpSendRequest
```
Breaks when WinHTTP sends an HTTP request.

## Continue execution
```text
g
```
Continues execution

# WinDbg commands to find packing / other binary things

## Show loaded modules
```text
lm
```
Lists loaded modules and base addresses.

## Show detailed module metadata
```text
lmv m LogmeIn
```
Shows image path, version info, image size, timestamp, and resources.

## Show PE headers and sections
```text
!dh LogmeIn
```
Shows PE header, entry point RVA, section names, permissions, and sizes.

## Show PE data directories
```text
!dh LogmeIn -f
```
Shows imports, exports, resources, relocations, debug, TLS, CLR, etc.

## Check for UPX-style section names
```text
!dh LogmeIn
```
Look for section names like UPX0, UPX1, UPX2.

## Calculate entry point VA
```text
? <ImageBase> + <AddressOfEntryPoint>
```
Example:
```text
? 00400000 + 02BABF90
```
## Disassemble entry point

```text
u <CalculatedEntryPoint>
```

## UPX packed

UPX often starts with pushad, unpacking loops, and jumps into unpacked code.
Search for packer strings

```text
s -sa <ImageBase> L?<ImageSize> "UPX"
s -sa <ImageBase> L?<ImageSize> "MPRESS"
s -sa <ImageBase> L?<ImageSize> "ASPack"
s -sa <ImageBase> L?<ImageSize> "Themida"
s -sa <ImageBase> L?<ImageSize> "VMProtect"
```
Finds obvious packer markers.

## Check for .NET indicators
```text
!dh LogmeIn -f
s -sa <ImageBase> L?<ImageSize> "mscoree.dll"
s -sa <ImageBase> L?<ImageSize> "_CorExeMain"
s -sa <ImageBase> L?<ImageSize> "BSJB"
```
Looks for CLR header and .NET metadata.

## Search for Go indicators
```text
s -sa <ImageBase> L?<ImageSize> "Go build"
s -sa <ImageBase> L?<ImageSize> "goroutine"
s -sa <ImageBase> L?<ImageSize> "runtime."
s -sa <ImageBase> L?<ImageSize> "main."
```
Useful for rclone and other Go binaries.

## Search for rclone indicators
```text
s -sa <ImageBase> L?<ImageSize> "rclone"
s -sa <ImageBase> L?<ImageSize> "github.com/rclone/rclone"
s -sa <ImageBase> L?<ImageSize> "--config"
s -sa <ImageBase> L?<ImageSize> "--transfers"
s -sa <ImageBase> L?<ImageSize> "--bwlimit"
```
Finds rclone-specific strings.

## Search for network and exfil indicators

```text
s -sa <ImageBase> L?<ImageSize> "http://"
s -sa <ImageBase> L?<ImageSize> "https://"
s -sa <ImageBase> L?<ImageSize> "sftp"
s -sa <ImageBase> L?<ImageSize> "webdav"
s -sa <ImageBase> L?<ImageSize> "mega"
s -sa <ImageBase> L?<ImageSize> "dropbox"
s -sa <ImageBase> L?<ImageSize> "onedrive"
s -sa <ImageBase> L?<ImageSize> "azureblob"
s -sa <ImageBase> L?<ImageSize> "s3"
```

## Sleeps

```text
bp kernel32!Sleep
bp kernelbase!Sleep
bp kernel32!SleepEx
bp kernelbase!SleepEx
bp kernel32!WaitForSingleObject
bp kernelbase!WaitForSingleObject
bp kernel32!WaitForMultipleObjects
bp kernelbase!WaitForMultipleObjectsw
bp ntdll!NtDelayExecution
bp ntdll!ZwDelayExecution
g
```


## When it hits
```text
k
r
dd @esp L10
```

For x86 Sleep(dwMilliseconds), inspect:
```text
? poi(@esp+4)
```


For NtDelayExecution, inspect delay pointer:
```text
dd poi(@esp+8) L2
```


```text

```

```powershell
Get-DBBinaryInfo -Path .\LogmeIn_unpacked.exe -ExtractStrings -Analyze |
Select-Object -ExpandProperty ExtractedStrings |
Select-Object -ExpandProperty Strings |
Where-Object {
    $_ -match 'Sleep|SleepEx|NtDelayExecution|ZwDelayExecution|WaitForSingleObject|WaitForMultipleObjects|CreateWaitableTimer|SetWaitableTimer|timeBeginPeriod'
}
```