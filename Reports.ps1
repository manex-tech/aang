function Get-AangEvidenceBytes {
    param([IO.FileInfo]$File)

    $stream = $File.OpenRead()
    try {
        if ($stream.Length -gt 16MB) { throw 'Evidence JSON must be at most 16 MiB.' }
        $copy = [IO.MemoryStream]::new()
        try {
            $stream.CopyTo($copy)
            return ,$copy.ToArray()
        }
        finally {
            $copy.Dispose()
        }
    }
    finally {
        $stream.Dispose()
    }
}

function Format-AangEvidenceField {
    param($Value)

    if ($Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Value)) { return 'Unspecified' }
    $value = ($Value -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+', ' ').Trim()
    if ($value.Length -gt 160) { return $value.Substring(0, 157) + '...' }
    $value
}

function Export-AangReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$OutputDirectory
    )

    $inputFile = Get-AangFile -Path $Path
    $bytes = Get-AangEvidenceBytes -File $inputFile
    $stream = [IO.MemoryStream]::new($bytes)
    $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false, $true), $true)
    try {
        $content = ConvertFrom-Json -InputObject $reader.ReadToEnd() -AsHashtable -NoEnumerate -ErrorAction Stop
    }
    finally {
        $reader.Dispose()
    }
    if ($content -is [System.Collections.IDictionary]) { $content = @($content) }
    if ($content -isnot [array] -or -not $content.Count) {
        throw 'Evidence JSON must be an object or a nonempty array of objects.'
    }
    foreach ($item in $content) {
        if ($item -isnot [System.Collections.IDictionary]) { throw 'Each evidence entry must be a JSON object.' }
    }

    $outputProvider = $null
    $outputDrive = $null
    $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory, [ref]$outputProvider, [ref]$outputDrive)
    if ($outputProvider.Name -ne 'FileSystem') { throw 'Choose a filesystem directory for the report.' }
    $destination = [IO.Path]::TrimEndingDirectorySeparator($destination)
    $parent = [IO.Path]::GetDirectoryName($destination)
    if (-not $parent -or -not [IO.Directory]::Exists($parent)) { throw 'The output directory must have an existing parent directory.' }
    if (Test-Path -LiteralPath $destination) { throw 'The output path already exists. Choose a new directory.' }

    $sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    $exportedAt = [DateTimeOffset]::UtcNow.ToString('o')
    $summary = @(
        '# Aang evidence report'
        ''
        "Exported at $exportedAt (UTC)."
        ''
        'Original JSON is stored in [evidence.json](evidence.json).'
        ''
        '## Evidence integrity'
        ''
        "    SHA-256  $sha256"
        "    Bytes    $($bytes.Length)"
        ''
        "## Results ($($content.Count))"
        ''
        '    Type | Subject | Source'
    )
    $summary += foreach ($item in ($content | Select-Object -First 50)) {
        $subject = foreach ($field in 'normalized', 'domain', 'username', 'target', 'name', 'path') {
            if ($item[$field] -is [string] -and -not [string]::IsNullOrWhiteSpace($item[$field])) { $item[$field]; break }
        }
        $type = Format-AangEvidenceField $item['type']
        $label = Format-AangEvidenceField $subject
        $source = Format-AangEvidenceField $item['source']
        "    $type | $label | $source"
    }
    if ($content.Count -gt 50) { $summary += @('', 'The summary lists the first 50 results. The JSON contains every result.') }

    $staging = Join-Path $parent ('.aang-report-' + [Guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($staging)
    $evidence = Join-Path $staging 'evidence.json'
    $markdown = Join-Path $staging 'report.md'
    try {
        [IO.File]::WriteAllBytes($evidence, $bytes)
        [IO.File]::WriteAllLines($markdown, [string[]]$summary, [Text.UTF8Encoding]::new($false))
        [IO.Directory]::Move($staging, $destination)
    }
    finally {
        if ([IO.Directory]::Exists($staging)) {
            [IO.File]::Delete($evidence)
            [IO.File]::Delete($markdown)
            [IO.Directory]::Delete($staging)
        }
    }

    [pscustomobject]@{
        type = 'report'
        directory = $destination
        report = Join-Path $destination 'report.md'
        evidence = Join-Path $destination 'evidence.json'
        sha256 = $sha256
        resultCount = $content.Count
        exportedAt = $exportedAt
    }
}
