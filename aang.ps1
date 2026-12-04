#Requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Action,
    [Parameter(Position = 1)][string]$Type,
    [Parameter(Position = 2)][string]$Value,
    [string]$RecordType,
    [switch]$Compact,
    [Alias('h')][switch]$Help
)

$ErrorActionPreference = 'Stop'
if ($Help -or -not $Action) {
    @'
Aang | OSINT CLI for PowerShell 7.2+

  .\aang.ps1 check <domain|phone|vin|imei|ip|email|onion> <value>
  .\aang.ps1 lookup domain <name> [-RecordType <A|AAAA|CNAME|MX|NS|TXT|SOA>]
  .\aang.ps1 lookup vin <vin>
  .\aang.ps1 check file <path>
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

    $exitCode = 0
    switch ($Action) {
        'tools' {
            if ($PSBoundParameters.ContainsKey('Type')) { throw 'Usage: aang.ps1 tools' }
            $result = @(Get-AangTool)
        }
        'check' {
            if (-not $Type -or -not $PSBoundParameters.ContainsKey('Value')) { throw 'Usage: aang.ps1 check <type> <value>' }
            if ($Type -eq 'file') {
                $result = Get-AangFileMetadata -Path $Value
            }
            else {
                $result = Test-AangInput -Type $Type -Value $Value
                if (-not $result.valid) { $exitCode = 1 }
            }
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
                    $item.type -notin 'domain', 'phone', 'phonenumber', 'vin', 'imei', 'ip', 'email', 'onion') {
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
