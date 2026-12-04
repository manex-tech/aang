function Get-AangPrefixLength {
    param([byte[]]$Address, [string]$Prefix)

    $parts = $Prefix.Split('/')
    $network = $null
    $bits = 0
    if ($parts.Count -ne 2 -or -not [Net.IPAddress]::TryParse($parts[0], [ref]$network) -or
        -not [int]::TryParse($parts[1], [ref]$bits) -or $bits -lt 0 -or $bits -gt ($Address.Length * 8)) {
        return -1
    }
    $networkBytes = $network.GetAddressBytes()
    if ($networkBytes.Length -ne $Address.Length) { return -1 }

    $fullBytes = $bits -shr 3
    for ($index = 0; $index -lt $fullBytes; $index++) {
        if ($networkBytes[$index] -ne $Address[$index]) { return -1 }
    }
    $remainingBits = $bits % 8
    if ($remainingBits) {
        $mask = 255 -shl (8 - $remainingBits)
        if (($networkBytes[$fullBytes] -band $mask) -ne ($Address[$fullBytes] -band $mask)) { return -1 }
    }
    $bits
}

function Find-AangRdapService {
    param([array]$Services, [string]$Subject, [byte[]]$Address)

    $longest = -1
    $endpoints = @()
    foreach ($entry in $Services) {
        foreach ($key in $entry[0]) {
            $matchLength = -1
            if ($Address) {
                $matchLength = Get-AangPrefixLength -Address $Address -Prefix $key
            }
            elseif ($Subject -eq $key -or $Subject.EndsWith(".$key", [StringComparison]::OrdinalIgnoreCase)) {
                $matchLength = $key.Length
            }
            if ($matchLength -gt $longest) {
                $longest = $matchLength
                $endpoints = @($entry[1])
            }
            elseif ($matchLength -eq $longest -and $matchLength -ge 0) {
                $endpoints += @($entry[1])
            }
        }
    }
    foreach ($endpoint in $endpoints) {
        $uri = $null
        if ([Uri]::TryCreate($endpoint, [UriKind]::Absolute, [ref]$uri) -and $uri.Scheme -eq 'https' -and
            $uri.Host -and -not ($uri.UserInfo -or $uri.Query -or $uri.Fragment)) {
            $uri.AbsoluteUri.TrimEnd('/')
        }
    }
}

function Get-AangRdapRegistration {
    param([AllowEmptyString()][string]$Value)

    $check = Test-AangInput -Type ip -Value $Value
    $kind = 'ip'
    $address = $null
    if ($check.valid) {
        $parsed = [Net.IPAddress]::Parse($check.normalized)
        $address = $parsed.GetAddressBytes()
        $registry = if ($address.Length -eq 4) { 'ipv4' } else { 'ipv6' }
    }
    else {
        $check = Test-AangInput -Type domain -Value $Value
        if (-not $check.valid) {
            return [pscustomobject]@{ type = 'rdap'; valid = $false; error = 'Enter a domain name or an IP address.' }
        }
        $kind = 'domain'
        $registry = 'dns'
    }

    $subject = $check.normalized
    $bootstrap = Invoke-RestMethod -Uri "https://data.iana.org/rdap/$registry.json" -Method Get -TimeoutSec 15 -MaximumRedirection 0 -ErrorAction Stop
    if (-not $bootstrap.services) { throw 'IANA returned an unexpected RDAP bootstrap response.' }
    $services = @(Find-AangRdapService -Services $bootstrap.services -Subject $subject -Address $address | Select-Object -Unique)
    $result = [ordered]@{
        type = 'rdap'
        resourceType = $kind
        normalized = $subject
        source = 'IANA RDAP Bootstrap'
        found = $false
        status = 'noService'
    }
    if (-not $services.Count) { return [pscustomobject]$result }

    $encoded = [Uri]::EscapeDataString($subject)
    $record = $null
    foreach ($service in $services) {
        $request = @{
            Uri = "$service/$kind/$encoded"
            Headers = @{ Accept = 'application/rdap+json' }
            Method = 'Get'
            TimeoutSec = 15
            MaximumRedirection = 0
            SkipHttpErrorCheck = $true
            StatusCodeVariable = 'statusCode'
            ErrorAction = 'Stop'
        }
        try {
            $record = Invoke-RestMethod @request
        }
        catch {
            $record = $null
            $errorMessage = $_.Exception.Message
            continue
        }
        $result.source = $request.Uri
        if ($statusCode -eq 404) {
            $result.status = 'notFound'
            return [pscustomobject]$result
        }
        $expectedClass = if ($kind -eq 'ip') { 'ip network' } else { 'domain' }
        if ($statusCode -eq 200 -and $record.objectClassName -eq $expectedClass) { break }
        $errorMessage = "The RDAP registry returned an unexpected response (HTTP $statusCode)."
        $record = $null
    }
    if (-not $record) { throw $errorMessage }

    $result.found = $true
    $result.status = 'found'
    $result.registryStatus = @(foreach ($state in $record.status) { $state })
    $result.events = @(foreach ($event in $record.events) {
        [pscustomobject]@{ action = $event.eventAction; date = $event.eventDate }
    })
    if ($kind -eq 'domain') {
        $registrar = $record.entities | Where-Object { 'registrar' -in $_.roles } | Select-Object -First 1
        $registrarName = if ($registrar.vcardArray.Count -gt 1) {
            foreach ($field in $registrar.vcardArray[1]) {
                if ($field[0] -eq 'fn') { $field[3]; break }
            }
        }
        $result.registrar = $registrarName
        $result.registrarHandle = $registrar.handle
        $result.nameservers = @(foreach ($server in $record.nameservers) { $server.ldhName })
    }
    else {
        $result.networkName = $record.name
        $result.networkHandle = $record.handle
        $result.startAddress = $record.startAddress
        $result.endAddress = $record.endAddress
        $result.registryCountry = $record.country
    }
    [pscustomobject]$result
}
