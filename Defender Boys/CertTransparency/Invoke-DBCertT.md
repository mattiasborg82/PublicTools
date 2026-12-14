# Invoke-DBCertT

`Invoke-DBCertT` is a PowerShell Certificate Transparency (CT) reconnaissance tool for discovering certificates, hostnames, subdomains, organizations, and certificate metadata.

The tool supports recursive domain discovery, exact hostname searches, DNS resolution, certificate detail retrieval, organization searches, serial-number searches, SHA-256 lookups, filtering, and CSV export.

## Syntax

### Domain search

```powershell
Invoke-DBCertT
    -Domain <String>
    [-Exact]
    [-NamesOnly]
    [-Resolve]
    [-IncludeIP]
    [-ActiveOnly]
    [-IncludeWildcard]
    [-CertificateDetails]
    [-ApiKey <String>]
    [-MaxResults <Int32>]
    [-TimeoutSec <Int32>]
    [-ExportCsv <String>]
```

### Organization search

```powershell
Invoke-DBCertT
    -Organization <String>
    [-ActiveOnly]
    [-IncludeWildcard]
    [-CertificateDetails]
    [-ApiKey <String>]
    [-MaxResults <Int32>]
    [-TimeoutSec <Int32>]
    [-ExportCsv <String>]
```

### Serial-number search

```powershell
Invoke-DBCertT
    -SerialNumber <String>
    [-ActiveOnly]
    [-IncludeWildcard]
    [-CertificateDetails]
    [-ApiKey <String>]
    [-MaxResults <Int32>]
    [-TimeoutSec <Int32>]
    [-ExportCsv <String>]
```

### SHA-256 lookup

```powershell
Invoke-DBCertT
    -SHA256 <String>
    [-ActiveOnly]
    [-IncludeWildcard]
    [-CertificateDetails]
    [-ApiKey <String>]
    [-MaxResults <Int32>]
    [-TimeoutSec <Int32>]
    [-ExportCsv <String>]
```

---

# Arguments

## `-Domain`

Specifies the domain to search for.

By default, the search is recursive and returns certificates associated with the apex domain and discovered subdomains.

```powershell
Invoke-DBCertT -Domain "example.com"
```

The positional form can also be used:

```powershell
Invoke-DBCertT "example.com"
```

Input containing a URL is normalized before searching:

```powershell
Invoke-DBCertT -Domain "https://example.com/"
```

### Type

`String`

### Required

Yes, when using the Domain parameter set.

---

## `-Exact`

Performs an exact hostname search instead of recursive subdomain discovery.

Without `-Exact`:

```powershell
Invoke-DBCertT -Domain "example.com"
```

may discover:

```text
example.com
www.example.com
portal.example.com
vpn.example.com
api.dev.example.com
```

With `-Exact`:

```powershell
Invoke-DBCertT -Domain "portal.example.com" -Exact
```

only certificates matching the specified hostname are requested.

### Type

`Switch`

### Applies to

Domain searches only.

---

## `-NamesOnly`

Returns only unique discovered DNS names rather than certificate metadata.

```powershell
Invoke-DBCertT -Domain "example.com" -NamesOnly
```

Example output:

```text
api.example.com
example.com
mail.example.com
portal.example.com
vpn.example.com
www.example.com
```

The results are sorted and deduplicated.

This mode is useful when feeding CT-discovered hostnames into other reconnaissance tools:

```powershell
$Domains = Invoke-DBCertT -Domain "example.com" -NamesOnly

foreach ($Domain in $Domains) {
    Write-Host $Domain
}
```

### Type

`Switch`

### Applies to

Domain searches only.

---

## `-Resolve`

Attempts DNS resolution for every unique hostname discovered through Certificate Transparency.

```powershell
Invoke-DBCertT -Domain "example.com" -Resolve
```

Example output:

```text
Domain                 Resolved
------                 --------
api.example.com        True
example.com            True
old.example.com        False
portal.example.com     True
```

The tool first attempts to use `Resolve-DnsName`. If that command is unavailable or does not return an address, it falls back to `.NET` DNS resolution.

Wildcard prefixes are removed before DNS resolution.

### Type

`Switch`

### Applies to

Domain searches only.

---

## `-IncludeIP`

Includes resolved IPv4 addresses in DNS-resolution results.

`-IncludeIP` is intended to be combined with `-Resolve`.

```powershell
Invoke-DBCertT -Domain "example.com" -Resolve -IncludeIP
```

Example:

```text
Domain                 Resolved IPAddress
------                 -------- ---------
api.example.com        True     203.0.113.20
example.com            True     203.0.113.10
old.example.com        False
www.example.com        True     203.0.113.10
```

If a hostname resolves to multiple IPv4 addresses, the tool returns one row per domain/IP pair.

```text
Domain                 Resolved IPAddress
------                 -------- ---------
www.example.com        True     203.0.113.10
www.example.com        True     203.0.113.11
```

### Type

`Switch`

### Applies to

Domain searches only.

### Recommended usage

```powershell
Invoke-DBCertT example.com -Resolve -IncludeIP
```

---

## `-Organization`

Searches Certificate Transparency data using the organization (`O=`) contained in certificate subject information.

```powershell
Invoke-DBCertT -Organization "Example Corporation"
```

This can discover certificates and domains that would not necessarily be found by starting with a single known root domain.

Example:

```powershell
Invoke-DBCertT -Organization "Example Corporation" -ActiveOnly
```

Full certificate information can also be retrieved:

```powershell
Invoke-DBCertT -Organization "Example Corporation" -CertificateDetails
```

### Type

`String`

### Required

Yes, when using the Organization parameter set.

### Mutually exclusive with

- `-Domain`
- `-SerialNumber`
- `-SHA256`

---

## `-SerialNumber`

Searches for certificates by certificate serial number.

```powershell
Invoke-DBCertT -SerialNumber "0624d0ab311558780b7d5213b9631831"
```

Colon, dash, and whitespace separators are automatically removed, so this is also accepted:

```powershell
Invoke-DBCertT -SerialNumber "06:24:d0:ab:31:15:58:78:0b:7d:52:13:b9:63:18:31"
```

Certificate serial numbers are not globally unique. Multiple certificates may therefore be returned.

### Type

`String`

### Required

Yes, when using the Serial parameter set.

### Mutually exclusive with

- `-Domain`
- `-Organization`
- `-SHA256`

---

## `-SHA256`

Retrieves a certificate using its SHA-256 fingerprint.

The fingerprint must contain exactly 64 hexadecimal characters.

```powershell
Invoke-DBCertT -SHA256 "56b93a54c2e39fbba05ab14e7c959f37f2c951216cb098023dba22cff87f47d5"
```

Separators such as colons, dashes, and whitespace are removed before validation.

A SHA-256 lookup returns detailed certificate information directly.

Typical properties include:

```text
CertificateId
SubjectCN
Subject
Issuer
SerialNumber
SAN
SANCount
NotBefore
NotAfter
Active
SignatureAlgorithm
PublicKeySHA256
PreCertSHA256
CertificateSHA256
PreCertFirstSeen
CertificateFirstSeen
IsCA
ExtendedKeyUsage
PolicyOIDs
CTSightings
```

### Type

`String`

### Required

Yes, when using the SHA256 parameter set.

### Mutually exclusive with

- `-Domain`
- `-Organization`
- `-SerialNumber`

---

## `-ActiveOnly`

Filters the results to certificates that are currently within their validity period.

```powershell
Invoke-DBCertT -Domain "example.com" -ActiveOnly
```

The certificate is considered active when the current UTC time is between its `NotBefore` and `NotAfter` values.

This is useful when historical CT entries generate too much noise.

It can also be combined with other searches:

```powershell
Invoke-DBCertT -Organization "Example Corporation" -ActiveOnly
```

### Type

`Switch`

---

## `-IncludeWildcard`

Includes wildcard names such as:

```text
*.example.com
*.dev.example.com
```

By default, wildcard entries are excluded from normal domain results.

```powershell
Invoke-DBCertT -Domain "example.com" -NamesOnly -IncludeWildcard
```

Example output:

```text
*.example.com
*.dev.example.com
api.example.com
example.com
portal.example.com
```

### Type

`Switch`

---

## `-CertificateDetails`

Retrieves the complete certificate record for each unique certificate discovered by the initial search.

```powershell
Invoke-DBCertT -Domain "example.com" -CertificateDetails
```

Typical returned information includes:

| Property | Description |
|---|---|
| `CertificateId` | Certificate identifier in the CT index |
| `SubjectCN` | Certificate Subject Common Name |
| `Subject` | Complete certificate subject DN |
| `Issuer` | Complete issuer DN |
| `SerialNumber` | Certificate serial number |
| `SAN` | DNS Subject Alternative Names |
| `SANCount` | Number of DNS SAN entries |
| `NotBefore` | Beginning of certificate validity |
| `NotAfter` | End of certificate validity |
| `Active` | Whether the certificate is currently valid |
| `SignatureAlgorithm` | Certificate signature algorithm |
| `PublicKeySHA256` | SHA-256 value associated with the public key |
| `PreCertSHA256` | SHA-256 fingerprint of the precertificate |
| `CertificateSHA256` | SHA-256 fingerprint of the final certificate |
| `PreCertFirstSeen` | First observed precertificate timestamp |
| `CertificateFirstSeen` | First observed final certificate timestamp |
| `IsCA` | Whether the certificate is a CA certificate |
| `ExtendedKeyUsage` | Extended Key Usage values |
| `PolicyOIDs` | Certificate policy OIDs |
| `CTSightings` | CT-log sightings |

The tool deduplicates certificate IDs before retrieving details.

A progress bar is displayed while individual certificates are retrieved.

### Type

`Switch`

---

## `-ApiKey`

Specifies an API key for the CT backend.

```powershell
Invoke-DBCertT -Domain "example.com" -ApiKey $ApiKey
```

The key is sent using a Bearer authorization header.

For example:

```powershell
$ApiKey = "YOUR_API_KEY"

Invoke-DBCertT `
    -Domain "example.com" `
    -ApiKey $ApiKey
```

This is useful when authenticated API access provides higher request limits or concurrency.

### Type

`String`

---

## `-MaxResults`

Limits the number of search rows retrieved from the CT API.

```powershell
Invoke-DBCertT -Domain "example.com" -MaxResults 100
```

A value of:

```text
0
```

means no explicit tool-side result limit.

The tool automatically follows API pagination until either:

- no additional page exists, or
- `MaxResults` has been reached.

Example:

```powershell
Invoke-DBCertT `
    -Organization "Microsoft Corporation" `
    -MaxResults 500
```

### Type

`Int32`

### Default

`0`

---

## `-TimeoutSec`

Specifies the HTTP request timeout in seconds.

```powershell
Invoke-DBCertT -Domain "example.com" -TimeoutSec 60
```

### Type

`Int32`

### Default

`30`

The timeout applies to individual API requests rather than the complete operation.

The tool also retries HTTP `429` and `503` responses using exponential backoff.

---

## `-ExportCsv`

Exports the final results to a CSV file.

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -ExportCsv ".\example-ct.csv"
```

It can be combined with other modes.

### Export discovered names

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -NamesOnly `
    -ExportCsv ".\domains.csv"
```

### Export resolved attack surface

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -Resolve `
    -IncludeIP `
    -ExportCsv ".\attack-surface.csv"
```

### Export certificate details

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -CertificateDetails `
    -ExportCsv ".\certificates.csv"
```

Array properties such as SANs, EKUs, and policy OIDs are converted to semicolon-separated strings where required for CSV output.

### Type

`String`

---

# Common Usage

## Discover all certificate-derived hostnames

```powershell
Invoke-DBCertT -Domain "example.com" -NamesOnly
```

## Discover currently valid certificate names

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -NamesOnly `
    -ActiveOnly
```

## Include wildcard entries

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -NamesOnly `
    -IncludeWildcard
```

## Resolve discovered domains

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -Resolve
```

## Resolve domains and return their IPv4 addresses

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -Resolve `
    -IncludeIP
```

## Build a simple external attack-surface list

```powershell
$Surface = Invoke-DBCertT `
    -Domain "example.com" `
    -Resolve `
    -IncludeIP

$Surface |
    Where-Object Resolved |
    Format-Table -AutoSize
```

## Search an exact hostname

```powershell
Invoke-DBCertT `
    -Domain "vpn.example.com" `
    -Exact
```

## Retrieve complete certificate details

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -CertificateDetails
```

## Search by organization

```powershell
Invoke-DBCertT `
    -Organization "Example Corporation"
```

## Search active certificates for an organization

```powershell
Invoke-DBCertT `
    -Organization "Example Corporation" `
    -ActiveOnly
```

## Search by serial number

```powershell
Invoke-DBCertT `
    -SerialNumber "0624d0ab311558780b7d5213b9631831"
```

## Retrieve by SHA-256

```powershell
Invoke-DBCertT `
    -SHA256 "56b93a54c2e39fbba05ab14e7c959f37f2c951216cb098023dba22cff87f47d5"
```

## Export discovered domains

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -NamesOnly `
    -ExportCsv ".\domains.csv"
```

## Export resolved attack surface

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -Resolve `
    -IncludeIP `
    -ExportCsv ".\example-surface.csv"
```

---

# Parameter Combinations

| Goal | Command |
|---|---|
| Recursive CT search | `Invoke-DBCertT example.com` |
| Unique hostnames | `Invoke-DBCertT example.com -NamesOnly` |
| Exact hostname | `Invoke-DBCertT example.com -Exact` |
| Active certificates | `Invoke-DBCertT example.com -ActiveOnly` |
| Include wildcards | `Invoke-DBCertT example.com -IncludeWildcard` |
| Resolve discovered names | `Invoke-DBCertT example.com -Resolve` |
| Resolve and show IPs | `Invoke-DBCertT example.com -Resolve -IncludeIP` |
| Full certificate records | `Invoke-DBCertT example.com -CertificateDetails` |
| Organization discovery | `Invoke-DBCertT -Organization "Example Corp"` |
| Serial lookup | `Invoke-DBCertT -SerialNumber "<serial>"` |
| SHA-256 lookup | `Invoke-DBCertT -SHA256 "<sha256>"` |
| Limit API results | `Invoke-DBCertT example.com -MaxResults 100` |
| Export results | `Invoke-DBCertT example.com -ExportCsv .\results.csv` |

---

# Parameter Sets

`Invoke-DBCertT` uses PowerShell parameter sets to prevent incompatible primary search modes from being used simultaneously.

The four primary search modes are:

```text
Domain
Organization
SerialNumber
SHA256
```

For example, this is intentionally invalid:

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -Organization "Example Corporation"
```

Run them as separate searches instead.

---

# Output Types

Depending on the selected arguments, `Invoke-DBCertT` can return several forms of output.

## Standard domain search

```text
Domain
CertificateId
SerialNumber
Issuer
KeyAlgorithm
SANCount
NotBefore
NotAfter
Active
```

## `-NamesOnly`

Returns strings containing unique DNS names.

```text
api.example.com
portal.example.com
vpn.example.com
```

## `-Resolve`

```text
Domain
Resolved
```

## `-Resolve -IncludeIP`

```text
Domain
Resolved
IPAddress
```

## `-CertificateDetails`

Returns complete certificate objects containing subject, issuer, SAN, validity, fingerprints, EKUs, policy OIDs, and CT metadata.

---

# Notes

Certificate Transparency should be treated as a historical intelligence source.

A hostname appearing in CT does **not** necessarily mean that:

- the hostname still exists;
- DNS still resolves;
- the associated service is reachable;
- the certificate is currently valid;
- the hostname remains owned or operated by the same organization.

Combining CT discovery with:

```powershell
-ActiveOnly
-Resolve
-IncludeIP
```

can help distinguish historical certificate artifacts from currently resolvable infrastructure.

For example:

```powershell
Invoke-DBCertT `
    -Domain "example.com" `
    -ActiveOnly `
    -Resolve `
    -IncludeIP
```

`-Resolve` determines whether the hostname currently resolves; it does not prove that an HTTP or HTTPS service is reachable on the resolved address.

---

# Requirements

- Windows PowerShell 5.1 or later
- Internet connectivity to the configured CT API
- No additional PowerShell modules required

`Resolve-DnsName` is used when available, with `.NET` DNS resolution as a fallback.
