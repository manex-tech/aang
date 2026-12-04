# Aang

Aang is a Windows OSINT CLI for PowerShell 7.2 or later. Use `check` to inspect identifiers and files, `lookup` to query a named source, and `tools` to see which known OSINT utilities are available on this PC.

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
.\aang.ps1 lookup domain example.com -RecordType MX
.\aang.ps1 lookup vin 1G4AH59H45G118341 -Compact
```

| Type | Check | Lookup |
| --- | --- | --- |
| `domain` | Hostname syntax and internationalized domain normalization | One DNS record type via the Windows DNS Client. Types are `A` (default), `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, and `SOA`. |
| `vin` | Modern VIN format, manufacturer identifier, and U.S. check-digit match | Vehicle attributes from NHTSA vPIC. The source includes a status code and message for partial decodes. |
| `phone`, `phonenumber` | International number format and normalization | |
| `imei` | 15-digit format, type allocation code, and Luhn checksum | |
| `ip`, `email` | IPv4 or IPv6 format, or a plain email address | |
| `onion` | Bare Tor v3 hostname format and version bits | |
| `file` | Read metadata from one file with ExifTool | |

Identifier checks run locally. A phone or email format check establishes syntax only. The VIN `valid` field describes the format and the separate `usCheckDigitMatches` field describes the U.S. check digit. The onion check covers format and version bits only. Domain lookups send the exact hostname to the configured DNS resolver, and a VIN lookup sends the VIN to NHTSA. The `tools` command checks a list of known names on PATH and in the user's `.local/bin`. Its `integrated` field identifies installed executables or cmdlets used by Aang.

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

A batch accepts up to 100 identifier checks and a maximum file size of 256 KiB. Aang returns results in input order. File metadata extraction and online lookups use their individual commands. Output is JSON. Exit code `0` means the operation completed, `1` means at least one input failed validation, and `2` means a usage, tool, or connection error.

## PowerShell API

```powershell
Import-Module .\Aang.psm1
Test-AangInput -Type imei -Value 490154203237518
Invoke-AangLookup -Type domain -Value example.com -RecordType MX
Get-AangTool | Where-Object Detected
Get-AangFileMetadata -Path 'C:\Evidence\photo.jpg'
```

## Source documentation

- [Windows Resolve-DnsName syntax](https://learn.microsoft.com/en-us/powershell/module/dnsclient/resolve-dnsname)
- [NHTSA vPIC DecodeVinValues API](https://vpic.nhtsa.dot.gov/api/)
- [U.S. VIN check-digit rules](https://www.ecfr.gov/current/title-49/subtitle-B/chapter-V/part-565/subpart-B/section-565.15)
- [GSMA IMEI checksum](https://devicecheck.gsma.com/sg18/SG.18_v9.0#page=17)
- [Tor v3 address encoding](https://spec.torproject.org/rend-spec/encoding-onion-addresses.html)
- [ExifTool command-line documentation](https://exiftool.org/exiftool_pod.html)
