# Aang

Aang is a Windows OSINT CLI for PowerShell 7.2 or later. Use `check` to inspect identifiers and files, `lookup` to query a named source, `scan local` to inspect loopback ports, `import` to analyze an existing scan report, `report export` to package evidence, and `tools` to see which known OSINT utilities are available on this PC.

```powershell
.\aang.ps1 -Help
.\aang.ps1 tools
.\aang.ps1 check phone '+1 (202) 555-0146'
.\aang.ps1 check imei 490154203237518
.\aang.ps1 check vin 1G4AH59H45G118341
.\aang.ps1 check ip 2001:db8::1
.\aang.ps1 check email analyst@example.com
.\aang.ps1 check onion pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion
.\aang.ps1 check file 'C:\Evidence\photo.jpg'
.\aang.ps1 check hash 'C:\Evidence\download.zip'
.\aang.ps1 check signature 'C:\Evidence\installer.exe'
.\aang.ps1 scan local
.\aang.ps1 import nmap 'C:\Evidence\inventory.xml'
.\aang.ps1 lookup domain example.com -RecordType MX
.\aang.ps1 lookup footprint example.com
.\aang.ps1 lookup email analyst@example.com
.\aang.ps1 lookup username octocat
.\aang.ps1 check ig instagram
.\aang.ps1 lookup ip 140.78.90.50
.\aang.ps1 lookup geoip 140.78.90.50
.\aang.ps1 lookup rdap example.com
.\aang.ps1 lookup rdap 8.8.8.8
.\aang.ps1 lookup asn AS3333
.\aang.ps1 lookup vin 1G4AH59H45G118341 -Compact
```

| Type | Check | Lookup |
| --- | --- | --- |
| `domain` | Hostname syntax and internationalized domain normalization | One DNS record type via the Windows DNS Client. Types are `A` (default), `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, and `SOA`. |
| `vin` | Modern VIN format, manufacturer identifier, and U.S. check-digit match | Vehicle attributes from NHTSA vPIC. The source includes a status code and message for partial decodes. |
| `phone`, `phonenumber` | International number format and normalization | |
| `imei` | 15-digit format, type allocation code, and Luhn checksum | |
| `ip` | IPv4 or IPv6 format | Covering network prefix and announcing ASNs from RIPEstat |
| `asn` | Decimal autonomous system number, optionally prefixed with `AS` | Holder and announcement status from RIPEstat |
| `email` | Plain email address format | MX, SPF and DMARC records for the address's domain |
| `footprint` | | A, AAAA, NS, MX and TXT records at the supplied hostname |
| `username` | GitHub handle format and profile link | Public GitHub account type, creation date and repository count |
| `ig`, `instagram` | Instagram handle format and profile link | |
| `geoip` | | Estimated country codes from RIPEstat / MaxMind GeoLite |
| `rdap` | | Domain or IP registration records from the HTTPS service listed by IANA |
| `onion` | Bare Tor v3 hostname format and version bits | |
| `file` | Read metadata from one file with ExifTool | |
| `hash` | Calculate SHA-256 and optionally compare it against `-ExpectedHash` | |
| `signature` | Read Windows Authenticode status and signer details | |

Identifier checks run locally. A phone or email format check establishes syntax only. The VIN `valid` field describes the format and the separate `usCheckDigitMatches` field describes the U.S. check digit. The onion check covers format and version bits only. Domain lookups send the exact hostname to the configured DNS resolver, VIN lookups send the VIN to NHTSA, and routing and GeoIP lookups send the requested value to RIPEstat. Routing data reflects RIPE's observations. The `tools` command checks a list of known names on PATH and in the user's `.local/bin`. Its `integrated` field identifies installed executables or cmdlets used directly by Aang.

GitHub lookups call the public REST API for one username at a time. The Instagram check constructs a profile URL without checking account existence. Email lookup uses only the domain and its `_dmarc` DNS name. It provides no mailbox or deliverability information. DNS summaries report the status of each query, including missing records and resolver errors. GeoIP reports database estimates at country level.

RDAP lookups use IANA's domain, IPv4, or IPv6 bootstrap registry to find the service for a single name or address. Supply a registered domain such as `example.com` for domain registration data. Aang displays fields that the registry supplies, including registrar, status, and dates for domains and the allocated address range for IPs. A missing service or registration is reported with `found: false` and a status.

## Evidence reports

```powershell
.\aang.ps1 lookup rdap example.com | Set-Content -LiteralPath .\domain.json -Encoding utf8
.\aang.ps1 report export .\domain.json -OutputDirectory .\domain-evidence
```

Export accepts a JSON object or a nonempty array of objects up to 16 MiB. The output directory must be new and its parent must exist. Aang writes `report.md` with the UTC export time, result summary, and SHA-256. It saves the input bytes unchanged as `evidence.json`. Use `check hash` on the saved JSON to verify it against the printed checksum.

## Nmap scans and reports

`scan local` launches the installed Nmap executable for a TCP connect scan of 13 common ports on IPv4 loopback (`127.0.0.1`). The JSON includes port states and Nmap's port-based service labels. Those labels come from Nmap's service table. Have `nmap.exe` on PATH to use this command. The address and ports are fixed.

Pass a saved Nmap XML report to `import nmap` for a JSON summary of the recorded hosts, addresses, port states, services, and grouped port counts. Aang reads the provided report without fetching its DTD or stylesheet. Nmap itself is optional for import.

## ExifTool setup

Aang looks for `exiftool.exe` in `.tools/exiftool` inside the project, on PATH, and in the user's `.local/bin`. Follow the Windows portable install instructions and keep the executable beside its `exiftool_files` directory. Aang invokes ExifTool in read mode and returns its grouped metadata as JSON. [Official installation instructions](https://exiftool.org/install.html)

## Batch checks

Save a JSON array such as the following as `checks.json`.

```json
[
  { "type": "domain", "value": "example.com" },
  { "type": "phone", "value": "+12025550146" },
  { "type": "vin", "value": "1G4AH59H45G118341" }
]
```

```powershell
.\aang.ps1 batch .\checks.json -Compact
```

A batch accepts up to 100 identifier checks and a maximum file size of 256 KiB. Aang returns results in input order. File checks, report imports, and online lookups use their individual commands. Output is JSON. Exit code `0` means the operation completed, `1` means an identifier failed validation or an expected hash did not match, and `2` means a usage, tool, or connection error. Signature trust is reported in the returned `status` field.

## PowerShell API

```powershell
Import-Module .\Aang.psm1
Test-AangInput -Type imei -Value 490154203237518
Invoke-AangLookup -Type domain -Value example.com -RecordType MX
Get-AangTool | Where-Object Detected
Get-AangFileMetadata -Path 'C:\Evidence\photo.jpg'
Get-AangFileHash -Path 'C:\Evidence\download.zip'
Get-AangFileSignature -Path 'C:\Evidence\installer.exe'
Import-AangNmapReport -Path 'C:\Evidence\inventory.xml'
Invoke-AangLocalScan
Export-AangReport -Path .\domain.json -OutputDirectory .\domain-evidence
```

## Source documentation

- [Windows Resolve-DnsName syntax](https://learn.microsoft.com/en-us/powershell/module/dnsclient/resolve-dnsname)
- [NHTSA vPIC DecodeVinValues API](https://vpic.nhtsa.dot.gov/api/)
- [U.S. VIN check-digit rules](https://www.ecfr.gov/current/title-49/subtitle-B/chapter-V/part-565/subpart-B/section-565.15)
- [GSMA IMEI checksum](https://devicecheck.gsma.com/sg18/SG.18_v9.0#page=17)
- [Tor v3 address encoding](https://spec.torproject.org/rend-spec/encoding-onion-addresses.html)
- [ExifTool command-line documentation](https://exiftool.org/exiftool_pod.html)
- [Nmap XML format](https://nmap.org/book/output-formats-xml-output.html)
- [Nmap TCP connect scan](https://nmap.org/book/scan-methods-connect-scan.html)
- [RIPEstat Network Info](https://stat.ripe.net/docs/data-api/api-endpoints/network-info)
- [RIPEstat AS Overview](https://stat.ripe.net/docs/data-api/api-endpoints/as-overview)
- [RIPEstat MaxMind GeoLite](https://stat.ripe.net/docs/data-api/api-endpoints/maxmind-geo-lite)
- [GitHub public user API](https://docs.github.com/en/rest/users/users#get-a-user)
- [IANA authoritative RDAP service discovery](https://www.rfc-editor.org/rfc/rfc9224.html)
- [RDAP query format](https://www.rfc-editor.org/rfc/rfc9082.html)
- [RDAP response format](https://www.rfc-editor.org/rfc/rfc9083.html)
- [PowerShell file hashing](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-filehash)
- [Windows Authenticode inspection](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature)
