#Requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Action,
    [Parameter(Position = 1)][string]$Type,
    [Parameter(Position = 2)][string]$Value,
    [string]$RecordType,
    [string]$ExpectedHash,
    [string]$OutputDirectory,
    [switch]$Compact,
    [Alias('h')][switch]$Help
)

$ErrorActionPreference = 'Stop'
if ($Help -or -not $Action) {
    @'
Aang | OSINT CLI for PowerShell 7.2+

  .\aang.ps1 check <domain|phone|vin|imei|ip|asn|email|onion> <value>
  .\aang.ps1 check <username|instagram|ig> <handle>
  .\aang.ps1 lookup domain <name> [-RecordType <A|AAAA|CNAME|MX|NS|TXT|SOA>]
  .\aang.ps1 lookup <vin|ip|asn|geoip|username|footprint|email|rdap> <value>
  .\aang.ps1 check <file|signature> <path>
  .\aang.ps1 check hash <path> [-ExpectedHash <sha256>]
  .\aang.ps1 scan local
  .\aang.ps1 import nmap <report.xml>
  .\aang.ps1 report export <evidence.json> -OutputDirectory <new-directory>
  .\aang.ps1 tools
  .\aang.ps1 batch <checks.json>

Output is JSON. Add -Compact for single-line JSON.
'@
    exit 0
}

try {
    Import-Module (Join-Path $PSScriptRoot 'Aang.psm1') -ErrorAction Stop
    if ($PSBoundParameters.ContainsKey('RecordType') -and $Action -ne 'lookup') {
        throw 'RecordType is for domain lookups.'
    }
    if ($PSBoundParameters.ContainsKey('ExpectedHash') -and ($Action -ne 'check' -or $Type -ne 'hash')) {
        throw 'ExpectedHash is for check hash.'
    }
    if ($PSBoundParameters.ContainsKey('OutputDirectory') -and $Action -ne 'report') {
        throw 'OutputDirectory is for report export.'
    }

    $exitCode = 0
    switch ($Action) {
        'tools' {
            if ($PSBoundParameters.ContainsKey('Type')) { throw 'Usage: aang.ps1 tools' }
            $result = @(Get-AangTool)
        }
        'check' {
            if (-not $Type -or -not $PSBoundParameters.ContainsKey('Value')) { throw 'Usage: aang.ps1 check <type> <value>' }
            switch ($Type) {
                'file' { $result = Get-AangFileMetadata -Path $Value }
                'signature' { $result = Get-AangFileSignature -Path $Value }
                'hash' {
                    $options = @{ Path = $Value }
                    if ($PSBoundParameters.ContainsKey('ExpectedHash')) { $options.ExpectedHash = $ExpectedHash }
                    $result = Get-AangFileHash @options
                    if ($result.matches -eq $false) { $exitCode = 1 }
                }
                default {
                    $result = Test-AangInput -Type $Type -Value $Value
                    if (-not $result.valid) { $exitCode = 1 }
                }
            }
        }
        'import' {
            if ($Type -ne 'nmap' -or -not $Value) { throw 'Usage: aang.ps1 import nmap <report.xml>' }
            $result = Import-AangNmapReport -Path $Value
        }
        'scan' {
            if ($Type -ne 'local' -or $PSBoundParameters.ContainsKey('Value')) { throw 'Usage: aang.ps1 scan local' }
            $result = Invoke-AangLocalScan
        }
        'report' {
            if ($Type -ne 'export' -or -not $Value -or -not $OutputDirectory) {
                throw 'Usage: aang.ps1 report export <evidence.json> -OutputDirectory <new-directory>'
            }
            $result = Export-AangReport -Path $Value -OutputDirectory $OutputDirectory
        }
        'lookup' {
            if (-not $Type -or -not $PSBoundParameters.ContainsKey('Value')) { throw 'Usage: aang.ps1 lookup <type> <value>' }
            $options = @{ Type = $Type; Value = $Value }
            if ($PSBoundParameters.ContainsKey('RecordType')) { $options.RecordType = $RecordType }
            $result = Invoke-AangLookup @options
            if ($result.PSObject.Properties['valid'] -and -not $result.valid) { $exitCode = 1 }
        }
        'batch' {
            if (-not $Type -or $PSBoundParameters.ContainsKey('Value')) { throw 'Usage: aang.ps1 batch <checks.json>' }
            $file = Get-Item -LiteralPath $Type
            if ($file -isnot [IO.FileInfo] -or $file.Length -gt 262144) {
                throw 'Supply one JSON file of up to 256 KiB.'
            }
            $items = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json -AsHashtable -NoEnumerate
            if ($items -isnot [array] -or $items.Count -lt 1 -or $items.Count -gt 100) {
                throw 'The batch must be a JSON array of 1 to 100 checks.'
            }
            foreach ($item in $items) {
                if ($item -isnot [System.Collections.IDictionary] -or $item.Count -ne 2 -or
                    $item.type -isnot [string] -or $item.value -isnot [string] -or
                    $item.type -notin 'domain', 'phone', 'phonenumber', 'vin', 'imei', 'ip', 'asn',
                        'email', 'onion', 'username', 'instagram', 'ig') {
                    throw 'Each batch entry needs a supported offline check type and a string value.'
                }
            }
            $result = @(foreach ($item in $items) { Test-AangInput -Type $item.type -Value $item.value })
            if ($false -in $result.valid) { $exitCode = 1 }
        }
        default { throw 'Unknown action. Run aang.ps1 -Help for available commands.' }
    }
    ConvertTo-Json -InputObject $result -Depth 30 -EscapeHandling EscapeNonAscii -Compress:$Compact
    exit $exitCode
}
catch {
    [Console]::Error.WriteLine("aang: $($_.Exception.Message)")
    exit 2
}
