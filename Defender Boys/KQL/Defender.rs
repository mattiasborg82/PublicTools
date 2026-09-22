// Axios compromise initial triage window
let startTime = datetime(2026-03-30 23:21:00);
let endTime = datetime(2026-03-31 04:29:00);
DeviceProcessEvents
| where Timestamp between (startTime .. endTime)
| where ProcessCommandLine has_any ("npm install", "npm ci", "yarn install", "pnpm install", "bun install")
   or FileName in~ ("npm.exe","npm","yarn.exe","yarn","pnpm.exe","pnpm","bun.exe","bun")
 
 
let startTime = datetime(2026-03-30 23:21:00);   // UTC
let endTime   = datetime(2026-03-31 04:29:00);   // UTC
let scopedDevices = materialize(
    DeviceProcessEvents
    | where Timestamp between (startTime .. endTime)
    | where ProcessCommandLine has_any ("npm install", "npm ci", "yarn install", "pnpm install", "bun install")
       or FileName in~ ("npm.exe","npm","yarn.exe","yarn","pnpm.exe","pnpm","bun.exe","bun")
    | summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp) by DeviceId, DeviceName
);
union
(
    DeviceProcessEvents
    | where Timestamp between (startTime .. endTime)
    | join kind=inner scopedDevices on DeviceId
    | where FileName in~ ("powershell.exe","pwsh.exe","cmd.exe","bash","sh","zsh","curl","wget","mshta.exe","wscript.exe","cscript.exe","python","python3")
       or ProcessCommandLine has_any ("-enc","base64","Invoke-WebRequest","iwr ","curl ","wget ")
    | project Timestamp, DeviceName, TableName="DeviceProcessEvents", FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
),
(
    DeviceNetworkEvents
    | where Timestamp between (startTime .. endTime)
    | join kind=inner scopedDevices on DeviceId
    | where InitiatingProcessFileName in~ ("node.exe","node","npm.exe","npm","powershell.exe","pwsh.exe","bash","sh","curl","wget","python","python3")
       or RemotePort == 8000
    | project Timestamp, DeviceName, TableName="DeviceNetworkEvents", FileName=InitiatingProcessFileName, ProcessCommandLine=InitiatingProcessCommandLine, RemoteUrl, RemoteIP, RemotePort
),
(
    DeviceFileEvents
    | where Timestamp between (startTime .. endTime)
    | join kind=inner scopedDevices on DeviceId
    | where FileName in~ ("wt.exe","ld.py","setup.js")
       or FolderPath has_any ("plain-crypto-js","/tmp/ld.py",@"\ProgramData\wt.exe","/Library/Caches/com.apple.act.mond")
    | project Timestamp, DeviceName, TableName="DeviceFileEvents", FileName, FolderPath, ActionType, InitiatingProcessFileName, InitiatingProcessCommandLine
)
| sort by Timestamp asc
 