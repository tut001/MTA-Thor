$ErrorActionPreference = 'Stop'

function Add-AfterNsisLine {
    param(
        [string] $Source,
        [string] $Anchor,
        [string] $Addition
    )

    $pattern = '(?m)^' + [regex]::Escape($Anchor) + '(?=\r?$)'
    if ([regex]::Matches($Source, $pattern).Count -ne 1) {
        throw "Expected exactly one match in nightly.nsi for: $Anchor"
    }

    return $Source.Replace($Anchor, $Anchor + "`r`n" + $Addition)
}

$repository = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$payload = (Resolve-Path -LiteralPath (Join-Path $repository 'InstallFiles')).Path
$server = Join-Path $payload 'server'
$sdk = Join-Path $repository 'Shared/publicsdk'

$makeNsis = Join-Path ${env:ProgramFiles(x86)} 'NSIS/makensis.exe'
$sevenZip = Join-Path $env:ProgramFiles '7-Zip/7z.exe'
foreach ($tool in $makeNsis, $sevenZip) {
    if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) {
        throw "Required packaging tool is missing: $tool"
    }
}

$workingDirectory = Join-Path $env:RUNNER_TEMP ("thor-installer-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $workingDirectory | Out-Null

# Use the release installer as an archive for the prebuilt helper and the
# resource ZIPs expected by the full installer.
$upstreamUrl = 'https://github.com/multitheftauto/mtasa-blue/releases/download/v1.6.0/mtasa-1.6.exe'
$upstreamSha256 = '1d62894ef50543f9149c1cf890e70b258b8e961e5df9aedf514ecde17c09c0e4'
$upstreamArchive = Join-Path $workingDirectory 'upstream-mtasa-1.6.exe'
$upstreamFiles = Join-Path $workingDirectory 'upstream-files'

Invoke-WebRequest -Uri $upstreamUrl -OutFile $upstreamArchive
if ((Get-FileHash -LiteralPath $upstreamArchive -Algorithm SHA256).Hash -ne $upstreamSha256) {
    throw 'The upstream MTA 1.6 installer SHA-256 did not match.'
}

& $sevenZip x -y "-o$upstreamFiles" $upstreamArchive `
    'MTA/libwow64.dll' 'server/mods/deathmatch/resources/*'
if ($LASTEXITCODE -ne 0) {
    throw "7-Zip could not extract the upstream installer payload (exit $LASTEXITCODE)."
}

Copy-Item -LiteralPath (Join-Path $upstreamFiles 'MTA/libwow64.dll') `
    -Destination (Join-Path $payload 'mta/libwow64.dll')
Copy-Item -LiteralPath (Join-Path $repository 'Shared/data/launchers/wow64_helper.exe') `
    -Destination (Join-Path $payload 'mta/wow64_helper.exe')
Copy-Item -LiteralPath (Join-Path $upstreamFiles 'server/mods/deathmatch/resources') `
    -Destination (Join-Path $server 'mods/deathmatch') -Recurse

# Keep the tracked upstream installer intact. Apply the additions in a
# temporary copy alongside the original includes, plugins, and images.
$installerSource = Join-Path $workingDirectory 'installer'
Copy-Item -LiteralPath (Join-Path $repository 'Shared/installer') `
    -Destination $installerSource -Recurse

$source = Get-Content -LiteralPath (Join-Path $installerSource 'nightly.nsi') -Raw
$source = Add-AfterNsisLine $source '!insertmacro MUI_LANGUAGE "English"' @'
LangString LANGUAGE_CODE ${LANG_ENGLISH} "en_US"
LangString LANGUAGE_RTL ${LANG_ENGLISH} "0"
'@

$source = Add-AfterNsisLine $source '        File "${FILES_ROOT}\Multi Theft Auto.exe"' @'

        SetRegView 32
        WriteRegStr HKLM "SOFTWARE\Multi Theft Auto: San Andreas All\${0.0}" "Last Run Location" "$INSTDIR"
        ${If} ${RunningX64}
            SetRegView 64
            WriteRegStr HKLM "SOFTWARE\Multi Theft Auto: San Andreas All\${0.0}" "Last Run Location" "$INSTDIR"
            SetRegView 32
        ${EndIf}
'@

$source = Add-AfterNsisLine $source '        DeleteRegKey HKLM "SOFTWARE\Multi Theft Auto: San Andreas All\${0.0}"' @'
        ${If} ${RunningX64}
            SetRegView 64
            ReadRegStr $0 HKLM "SOFTWARE\Multi Theft Auto: San Andreas All\${0.0}" "Last Run Location"
            ${If} $0 == "$INSTDIR"
                DeleteRegValue HKLM "SOFTWARE\Multi Theft Auto: San Andreas All\${0.0}" "Last Run Location"
                DeleteRegKey /ifempty HKLM "SOFTWARE\Multi Theft Auto: San Andreas All\${0.0}"
            ${EndIf}
            SetRegView 32
        ${EndIf}
'@

$nsisScript = Join-Path $installerSource 'thor-nightly.nsi'
Set-Content -LiteralPath $nsisScript -Value $source -Encoding utf8

$outputDirectory = Join-Path $repository 'Packages'
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
$output = Join-Path $outputDirectory 'mtasa-thor-1.6.0-win32-setup.exe'

Push-Location -LiteralPath $installerSource
try {
    & $makeNsis /V2 /INPUTCHARSET UTF8 `
        "/DFILES_ROOT=$payload" `
        "/DSERVER_FILES_ROOT=$server" `
        "/DFILES_MODULE_SDK=$sdk" `
        "/DINSTALL_OUTPUT=$output" `
        $nsisScript
    if ($LASTEXITCODE -ne 0) {
        throw "NSIS could not build the installer (exit $LASTEXITCODE)."
    }
}
finally {
    Pop-Location
}

if (!(Test-Path -LiteralPath $output -PathType Leaf) -or (Get-Item -LiteralPath $output).Length -eq 0) {
    throw "Expected a non-empty installer at: $output"
}
