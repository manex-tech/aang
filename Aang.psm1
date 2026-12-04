. (Join-Path $PSScriptRoot 'Rdap.ps1')
. (Join-Path $PSScriptRoot 'Reports.ps1')

function ConvertTo-AangDomain {
    param([string]$Value)

    try {
        $domain = [Globalization.IdnMapping]::new().GetAscii($Value).ToLowerInvariant()
    }
    catch [ArgumentException] {
        throw [FormatException]::new('Enter a valid fully qualified domain name.')
    }
    if ($domain.EndsWith('.')) {
        $domain = $domain.Substring(0, $domain.Length - 1)
    }
    $label = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    if ($domain.Length -gt 253 -or $domain -notmatch "\A(?:$label\.)+$label\z" -or
        $domain.Split('.')[-1] -match '\A[0-9]+\z') {
        throw [FormatException]::new('Enter a valid fully qualified domain name.')
    }
    $domain
}

function Get-AangVinChecksum {
    param([string]$Vin)

    # 49 CFR 565.15(c), tables III and IV.
    $characters = '0123456789ABCDEFGHJKLMNPRSTUVWXYZ'
    $values =     '012345678912345678123457923456789'
    $weights = @(8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)
    $sum = 0
    for ($index = 0; $index -lt $Vin.Length; $index++) {
        $valueIndex = $characters.IndexOf($Vin[$index])
        $sum += ([int]$values[$valueIndex] - [int][char]'0') * $weights[$index]
    }
    [string]'0123456789X'[$sum % 11]
}

function Test-AangImeiChecksum {
    param([string]$Imei)

    $sum = 0
    for ($index = 0; $index -lt $Imei.Length; $index++) {
        $digit = [int]$Imei[$index] - [int][char]'0'
        if ($index % 2 -eq 1) {
            $digit *= 2
            if ($digit -gt 9) { $digit -= 9 }
        }
        $sum += $digit
    }
    $sum % 10 -eq 0
}

function Test-AangInput {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('domain', 'phone', 'phonenumber', 'vin', 'imei', 'ip', 'asn', 'email', 'onion', 'username', 'instagram', 'ig')]
        [string]$Type,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Value
    )

    $Type = $Type.ToLowerInvariant()
    if ($Type -eq 'phonenumber') { $Type = 'phone' }
    if ($Type -eq 'ig') { $Type = 'instagram' }
    $value = $Value.Trim()
    $result = [ordered]@{ type = $Type; valid = $true; normalized = $null }

    try {
        switch ($Type) {
            'domain' { $result.normalized = ConvertTo-AangDomain $value }
            'username' {
                $handle = $value -replace '\A@', ''
                if ($handle.Length -gt 39 -or $handle -cnotmatch '\A[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*\z') {
                    throw [FormatException]::new('Enter one GitHub username.')
                }
                $result.normalized = $handle.ToLowerInvariant()
                $result.platform = 'GitHub'
                $result.profileUrl = "https://github.com/$($result.normalized)"
            }
            'instagram' {
                $handle = $value -replace '\A@', ''
                if ($handle.Length -gt 30 -or $handle -cnotmatch '\A[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*\z') {
                    throw [FormatException]::new('Enter one Instagram handle.')
                }
                $result.normalized = $handle.ToLowerInvariant()
                $result.platform = 'Instagram'
                $result.profileUrl = "https://www.instagram.com/$($result.normalized)/"
            }
            'onion' {
                $address = $value.ToLowerInvariant()
                if ($address.EndsWith('.')) { $address = $address.Substring(0, $address.Length - 1) }
                # The final eight base32 bits encode version 3.
                if ($address -cnotmatch '\A[a-z2-7]{54}[aiqy]d\.onion\z') {
                    throw [FormatException]::new('Enter a bare Tor v3 .onion hostname.')
                }
                $result.normalized = $address
                $result.version = 3
                $result.check = 'format'
            }
            'phone' {
                $number = $value -replace '[ ().-]', ''
                if ($number -notmatch '\A\+[1-9][0-9]{1,14}\z') {
                    throw [FormatException]::new('Use an international number starting with +, followed by the country code and number.')
                }
                $result.normalized = $number
            }
            'vin' {
                if ($value -cnotmatch '\A[A-HJ-NPR-Za-hj-npr-z0-9]{17}\z') {
                    throw [FormatException]::new('A VIN needs 17 ASCII letters or digits, excluding I, O and Q.')
                }
                $vin = $value.ToUpperInvariant()
                $checkDigit = Get-AangVinChecksum $vin
                $result.normalized = $vin
                $result.wmi = $vin.Substring(0, 3)
                $result.usCheckDigit = $checkDigit
                $result.usCheckDigitMatches = [string]$vin[8] -ceq $checkDigit
            }
            'imei' {
                if ($value -notmatch '\A[0-9]{15}\z') {
                    throw [FormatException]::new('An IMEI needs exactly 15 ASCII digits.')
                }
                $result.normalized = $value
                $result.tac = $value.Substring(0, 8)
                $result.checksumMatches = Test-AangImeiChecksum $value
                $result.valid = $result.checksumMatches
                if (-not $result.valid) { $result.error = 'The IMEI checksum does not match.' }
            }
            'ip' {
                $address = $null
                if ($value -notmatch '\A[0-9a-f:.]+\z' -or
                    -not [Net.IPAddress]::TryParse($value, [ref]$address) -or
                    ($address.AddressFamily -eq 'InterNetwork' -and $address.ToString() -ne $value)) {
                    throw [FormatException]::new('Enter a dotted-decimal IPv4 or an IPv6 address.')
                }
                $result.normalized = $address.ToString()
                $result.family = if ($address.AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }
            }
            'asn' {
                $number = [uint32]0
                if ($value -notmatch '\A(?:AS)?([0-9]{1,10})\z' -or
                    -not [uint32]::TryParse($Matches[1], [ref]$number)) {
                    throw [FormatException]::new('Enter a 32-bit ASN in decimal, optionally prefixed with AS.')
                }
                $result.normalized = "AS$number"
            }
            'email' {
                $parts = $value.Split('@')
                $atom = '[A-Za-z0-9!#$%&''*+/=?^_`{|}~-]+'
                if ($parts.Count -ne 2 -or $parts[0].Length -gt 64 -or
                    $parts[0] -cnotmatch "\A$atom(?:\.$atom)*\z") {
                    throw [FormatException]::new('Enter a plain email address such as name@example.com.')
                }
                $domain = ConvertTo-AangDomain $parts[1]
                $email = "$($parts[0])@$domain"
                if ($email.Length -gt 254) {
                    throw [FormatException]::new('The email address exceeds 254 characters.')
                }
                $result.normalized = $email
            }
        }
    }
    catch [FormatException] {
        $result.valid = $false
        $result.error = $_.Exception.Message
    }

    [pscustomobject]$result
}

function Invoke-AangLookup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('domain', 'vin', 'ip', 'asn', 'geoip', 'username', 'footprint', 'email', 'rdap')]
        [string]$Type,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Value,

        [ValidateSet('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA')]
        [string]$RecordType = 'A'
    )

    if ($Type -ne 'domain' -and $PSBoundParameters.ContainsKey('RecordType')) {
        throw 'RecordType is for domain lookups.'
    }
    if ($Type -eq 'rdap') { return Get-AangRdapRegistration -Value $Value }
    $inputType = switch ($Type) {
        'footprint' { 'domain' }
        'geoip' { 'ip' }
        default { $Type }
    }
    $check = Test-AangInput -Type $inputType -Value $Value
    if (-not $check.valid) { return $check }

    if ($Type -in 'ip', 'asn') { return Get-AangRoutingInfo -InputCheck $check }
    if ($Type -eq 'geoip') { return Get-AangIpCountry -Address $check.normalized }
    if ($Type -eq 'username') { return Get-AangPublicProfile -Username $check.normalized }

    if ($Type -in 'domain', 'footprint', 'email') {
        $domain = ($check.normalized -split '@')[-1]
        if ($domain.EndsWith('.onion')) {
            throw 'Use check onion for .onion hostnames. They cannot be queried through Windows DNS.'
        }
        if ($Type -in 'footprint', 'email') { return Get-AangDnsFootprint -Domain $domain -Type $Type.ToLowerInvariant() }
        return [pscustomobject]@{
            type = 'domain'
            normalized = $domain
            source = 'Windows DNS Client'
            recordType = $RecordType.ToUpperInvariant()
            records = @(Get-AangDnsAnswer -Name $domain -Type $RecordType)
        }
    }

    $uri = "https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/$($check.normalized)?format=json"
    $response = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 15 -MaximumRedirection 0 -ErrorAction Stop
    $vehicle = $response.Results | Select-Object -First 1
    if (-not $vehicle -or -not $vehicle.PSObject.Properties['ErrorCode']) {
        throw 'NHTSA vPIC returned an unexpected response.'
    }

    [pscustomobject]@{
        type = 'vin'
        normalized = $check.normalized
        source = 'NHTSA vPIC'
        usCheckDigitMatches = $check.usCheckDigitMatches
        make = $vehicle.Make
        model = $vehicle.Model
        modelYear = $vehicle.ModelYear
        vehicleType = $vehicle.VehicleType
        manufacturer = $vehicle.Manufacturer
        errorCode = $vehicle.ErrorCode
        message = $vehicle.ErrorText
    }
}

function Get-AangDnsAnswer {
    param([string]$Name, [string]$Type)

    DnsClient\Resolve-DnsName -Name "$Name." -Type $Type -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
        Where-Object Section -EQ 'Answer' |
        Select-Object Name, @{n = 'type'; e = { [string]$_.Type } }, TTL, IPAddress, NameHost, NameExchange, Preference,
            Strings, PrimaryServer, NameAdministrator, SerialNumber, TimeToZoneRefresh, TimeToZoneFailureRetry,
            TimeToExpiration, DefaultTTL
}

function Get-AangDnsQuery {
    param([string]$Name, [string]$Type)

    $query = [ordered]@{ name = $Name; recordType = $Type; status = 'noRecords'; records = @() }
    try {
        $query.records = @(Get-AangDnsAnswer -Name $Name -Type $Type)
        if ($query.records.Count) { $query.status = 'answered' }
    }
    catch {
        switch (($_.FullyQualifiedErrorId -split ',')[0]) {
            'DNS_ERROR_RCODE_NAME_ERROR' { $query.status = 'nameNotFound' }
            'DNS_INFO_NO_RECORDS' { }
            default {
                $query.status = 'error'
                $query.error = $_.Exception.Message
            }
        }
    }
    [pscustomobject]$query
}

function Get-AangDnsFootprint {
    param([string]$Domain, [string]$Type)

    $recordTypes = if ($Type -eq 'email') { @('MX', 'TXT') } else { @('A', 'AAAA', 'NS', 'MX', 'TXT') }
    $queries = @(foreach ($recordType in $recordTypes) { Get-AangDnsQuery -Name $Domain -Type $recordType })
    $result = [ordered]@{ type = $Type; domain = $Domain; source = 'Windows DNS Client' }
    if ($Type -eq 'email') {
        $dmarc = Get-AangDnsQuery -Name "_dmarc.$Domain" -Type TXT
        $result.spf = @(foreach ($record in $queries[1].records) {
            $text = $record.Strings -join ''
            if ($text -match '\Av=spf1(?:\s|\z)') { $text }
        })
        $result.dmarc = @(foreach ($record in $dmarc.records) {
            $text = $record.Strings -join ''
            if ($text -match '\Av=DMARC1(?:\s*;|\s*\z)') { $text }
        })
        $queries += $dmarc
    }
    if (-not ($queries | Where-Object status -NE 'error')) {
        throw "The DNS resolver failed every query for $Domain. $($queries[0].error)"
    }
    $result.queries = $queries
    [pscustomobject]$result
}

function Get-AangPublicProfile {
    param([string]$Username)

    $request = @{
        Uri = "https://api.github.com/users/$Username"
        Headers = @{ Accept = 'application/vnd.github+json'; 'X-GitHub-Api-Version' = '2026-03-10' }
        UserAgent = 'Aang-CLI'
        TimeoutSec = 15
        MaximumRedirection = 0
        SkipHttpErrorCheck = $true
        StatusCodeVariable = 'statusCode'
        ErrorAction = 'Stop'
    }
    $profile = Invoke-RestMethod @request
    if ($statusCode -eq 404) {
        return [pscustomobject]@{ type = 'username'; source = 'GitHub'; username = $Username; found = $false }
    }
    if ($statusCode -ne 200 -or -not $profile.login) {
        throw "GitHub did not return a public profile (HTTP $statusCode)."
    }
    [pscustomobject]@{
        type = 'username'
        source = 'GitHub'
        username = $profile.login
        found = $true
        profileUrl = $profile.html_url
        accountType = $profile.type
        publicRepositories = $profile.public_repos
        createdAt = $profile.created_at
    }
}

function Get-AangIpCountry {
    param([string]$Address)

    $data = Get-AangRipeData -Endpoint 'maxmind-geo-lite' -Resource $Address
    if (-not $data.PSObject.Properties['located_resources']) {
        throw 'RIPEstat did not return the expected geolocation fields.'
    }
    $countries = @(foreach ($resource in $data.located_resources) {
        foreach ($location in $resource.locations) {
            if ($location.country -cmatch '\A[A-Z]{2}\z') { $location.country }
        }
    })
    [pscustomobject]@{
        type = 'geoip'
        normalized = $Address
        source = 'RIPEstat / MaxMind GeoLite'
        countries = @($countries | Sort-Object -Unique)
        dataTime = $data.result_time
    }
}

function Get-AangRipeData {
    param([string]$Endpoint, [string]$Resource)

    $encoded = [Uri]::EscapeDataString($Resource)
    $uri = "https://stat.ripe.net/data/$Endpoint/data.json?resource=$encoded"
    $response = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 15 -MaximumRedirection 0 -ErrorAction Stop
    if ($response.status -ne 'ok' -or $null -eq $response.data) {
        throw 'RIPEstat returned an unexpected response.'
    }
    $response.data
}

function Get-AangRoutingInfo {
    param([pscustomobject]$InputCheck)

    $endpoint = if ($InputCheck.type -eq 'ip') { 'network-info' } else { 'as-overview' }
    $data = Get-AangRipeData -Endpoint $endpoint -Resource $InputCheck.normalized

    $result = [ordered]@{
        type = $InputCheck.type
        normalized = $InputCheck.normalized
        source = 'RIPEstat'
    }
    if ($InputCheck.type -eq 'ip') {
        if ($null -eq $data.PSObject.Properties['prefix'] -or
            $null -eq $data.PSObject.Properties['asns']) {
            throw 'RIPEstat did not return the expected network fields.'
        }
        $result.prefix = $data.prefix
        $result.announcingAsns = @(foreach ($asn in $data.asns) { "AS$asn" })
    }
    else {
        if ($null -eq $data.PSObject.Properties['announced']) {
            throw 'RIPEstat did not return the expected ASN fields.'
        }
        $result.holder = $data.holder
        $result.announced = $data.announced
    }
    [pscustomobject]$result
}

function Get-AangFile {
    param([string]$Path)

    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file -isnot [IO.FileInfo]) { throw 'Specify a single file.' }
    $file
}

function Get-AangFileHash {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedHash
    )

    $file = Get-AangFile -Path $Path
    $value = Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop
    $result = [ordered]@{ type = 'hash'; path = $file.FullName; algorithm = $value.Algorithm; hash = $value.Hash }
    if ($PSBoundParameters.ContainsKey('ExpectedHash')) {
        $result.matches = $value.Hash -eq $ExpectedHash
    }
    [pscustomobject]$result
}

function Get-AangFileSignature {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $file = Get-AangFile -Path $Path
    $signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $file.FullName -ErrorAction Stop
    [pscustomobject]@{
        type = 'signature'
        path = $file.FullName
        status = [string]$signature.Status
        message = $signature.StatusMessage
        signer = $signature.SignerCertificate.Subject
        thumbprint = $signature.SignerCertificate.Thumbprint
    }
}

function Read-AangNmapReport {
    param([IO.Stream]$Stream)

    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Ignore
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 16MB
    $reader = [Xml.XmlReader]::Create($Stream, $settings)
    try {
        $document = [Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $document.Load($reader)
    }
    finally {
        $reader.Dispose()
    }
    $root = $document.DocumentElement
    if ($root.Name -cne 'nmaprun' -or $root.GetAttribute('scanner') -cne 'nmap') {
        throw 'Expected an Nmap XML report.'
    }

    $hosts = @(foreach ($node in $root.SelectNodes('host')) {
        [pscustomobject]@{
            state = $node.SelectSingleNode('status/@state').Value
            addresses = @(foreach ($address in $node.SelectNodes('address')) {
                [pscustomobject]@{ type = $address.GetAttribute('addrtype'); value = $address.GetAttribute('addr') }
            })
            hostnames = @(foreach ($name in $node.SelectNodes('hostnames/hostname')) {
                $name.GetAttribute('name')
            })
            ports = @(foreach ($port in $node.SelectNodes('ports/port')) {
                [pscustomobject]@{
                    protocol = $port.GetAttribute('protocol')
                    port = $port.GetAttribute('portid')
                    state = $port.SelectSingleNode('state/@state').Value
                    service = $port.SelectSingleNode('service/@name').Value
                }
            })
            groupedPortStates = @(foreach ($group in $node.SelectNodes('ports/extraports')) {
                [pscustomobject]@{ state = $group.GetAttribute('state'); count = $group.GetAttribute('count') }
            })
        }
    })
    [pscustomobject]@{
        type = 'nmap'
        version = $root.GetAttribute('version')
        hostCount = $hosts.Count
        hosts = $hosts
    }
}

function Import-AangNmapReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $file = Get-AangFile -Path $Path
    $stream = $file.OpenRead()
    try {
        $report = Read-AangNmapReport -Stream $stream
        $report | Add-Member -NotePropertyName path -NotePropertyValue $file.FullName -PassThru
    }
    finally {
        $stream.Dispose()
    }
}

function Invoke-AangLocalScan {
    [CmdletBinding(PositionalBinding = $false)]
    param()

    $nmap = Get-Command -Name 'nmap.exe' -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $nmap) { throw 'Nmap was not found on PATH.' }

    $target = '127.0.0.1'
    $ports = @(22, 80, 135, 139, 443, 445, 3306, 3389, 5432, 5985, 5986, 8080, 8443)
    $settings = [Diagnostics.ProcessStartInfo]::new($nmap.Source)
    $settings.UseShellExecute = $false
    $settings.CreateNoWindow = $true
    $settings.RedirectStandardOutput = $true
    $settings.RedirectStandardError = $true
    $settings.StandardOutputEncoding = [Text.Encoding]::UTF8
    foreach ($argument in @('-sT', '-n', '-Pn', '--host-timeout', '15s', '-p', ($ports -join ','), '-oX', '-', $target)) {
        $settings.ArgumentList.Add($argument)
    }

    $process = [Diagnostics.Process]::Start($settings)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(20000)) {
            $process.Kill($true)
            throw 'Nmap exceeded its 20-second time limit.'
        }
        if ($process.ExitCode -ne 0) {
            $errorOutput = $errors.GetAwaiter().GetResult().Trim()
            throw "Nmap exited with code $($process.ExitCode). $errorOutput"
        }
        $xml = $output.GetAwaiter().GetResult()
    }
    finally {
        $process.Dispose()
    }

    $stream = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($xml))
    try {
        $report = Read-AangNmapReport -Stream $stream
    }
    finally {
        $stream.Dispose()
    }
    if ($report.hostCount -ne 1 -or $target -notin $report.hosts[0].addresses.value) {
        throw 'Nmap did not return a report for the loopback target.'
    }
    $scanHost = $report.hosts[0]
    $reportedPortCount = $scanHost.ports.Count
    foreach ($group in $scanHost.groupedPortStates) { $reportedPortCount += [int]$group.count }
    if ($reportedPortCount -ne $ports.Count) {
        throw 'Nmap did not report all requested loopback ports.'
    }
    $report | Add-Member -NotePropertyMembers @{ target = $target; scannedPorts = $ports } -PassThru
}

function Find-AangExifTool {
    $bundledPath = Join-Path $PSScriptRoot '.tools/exiftool/exiftool.exe'
    if (Test-Path -LiteralPath $bundledPath -PathType Leaf) { return $bundledPath }
    $command = Get-Command -Name 'exiftool.exe' -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($command) { return $command.Source }
    $localPath = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.local/bin/exiftool.exe'
    if (Test-Path -LiteralPath $localPath -PathType Leaf) { return $localPath }
}

function Get-AangFileMetadata {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $file = Get-AangFile -Path $Path

    $exifTool = Find-AangExifTool
    if (-not $exifTool) {
        throw 'ExifTool was not found. See the ExifTool setup instructions in README.md.'
    }

    $settings = [Diagnostics.ProcessStartInfo]::new($exifTool)
    $settings.UseShellExecute = $false
    $settings.CreateNoWindow = $true
    $settings.RedirectStandardInput = $true
    $settings.RedirectStandardOutput = $true
    $settings.RedirectStandardError = $true
    $settings.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    $settings.StandardOutputEncoding = [Text.Encoding]::UTF8
    $settings.StandardErrorEncoding = [Text.Encoding]::UTF8
    foreach ($argument in @('-config', '', '-json', '-G1', '-n', '-charset', 'filename=UTF8', '-@', '-')) {
        $settings.ArgumentList.Add($argument)
    }

    $process = [Diagnostics.Process]::Start($settings)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        $process.StandardInput.WriteLine($file.FullName)
        $process.StandardInput.Close()
        if (-not $process.WaitForExit(20000)) {
            $process.Kill($true)
            throw 'ExifTool exceeded its 20-second time limit.'
        }
        $errorOutput = $errors.GetAwaiter().GetResult().Trim()
        if ($process.ExitCode -ne 0) {
            throw "ExifTool exited with code $($process.ExitCode). $errorOutput"
        }
        $tags = ConvertFrom-Json -InputObject $output.GetAwaiter().GetResult() -AsHashtable -NoEnumerate -ErrorAction Stop
        if ($tags.Count -ne 1) { throw 'ExifTool did not return metadata for exactly one file.' }
        [pscustomobject]@{ type = 'file'; source = 'ExifTool'; metadata = $tags[0] }
    }
    finally {
        $process.Dispose()
    }
}

function Get-AangTool {
    [CmdletBinding()]
    param()

    $knownTools = @(
        'Resolve-DnsName', 'Get-FileHash', 'Get-AuthenticodeSignature', 'nslookup', 'dig', 'whois', 'exiftool', 'nmap', 'amass', 'subfinder',
        'httpx', 'nuclei', 'dnsx', 'assetfinder', 'waybackurls', 'gau', 'sherlock', 'maigret',
        'holehe', 'h8mail', 'theHarvester', 'recon-ng', 'spiderfoot', 'sfcli', 'phoneinfoga',
        'imei-check', 'vininfo', 'nhtsa-vin', 'shodan', 'harvest-report', 'harvestview', 'instaloader'
    )
    $localBin = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.local/bin'
    $exifTool = Find-AangExifTool
    foreach ($name in $knownTools) {
        $command = Get-Command -Name $name -CommandType Application, Cmdlet -ErrorAction SilentlyContinue |
            Select-Object -First 1
        $location = if ($name -eq 'exiftool' -and $exifTool) { $exifTool } else { $command.Source }
        if (-not $location) {
            $location = foreach ($extension in '', '.exe', '.cmd', '.bat', '.ps1') {
                $candidate = Join-Path $localBin "$name$extension"
                if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                    $candidate
                    break
                }
            }
        }
        [pscustomobject]@{
            name = $name
            detected = [bool]$location
            location = $location
            integrated = ($name -in 'Resolve-DnsName', 'Get-FileHash', 'Get-AuthenticodeSignature', 'nmap' -and [bool]$command) -or
                ($name -eq 'exiftool' -and [bool]$exifTool)
        }
    }
}

Export-ModuleMember -Function Test-AangInput, Invoke-AangLookup, Get-AangTool, Get-AangFileMetadata,
    Get-AangFileHash, Get-AangFileSignature, Import-AangNmapReport, Invoke-AangLocalScan, Export-AangReport
