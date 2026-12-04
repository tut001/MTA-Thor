param(
    [switch] $PrepareLoader
)

$ErrorActionPreference = 'Stop'

function Replace-SourceOnce {
    param(
        [string] $Source,
        [string] $Pattern,
        [string] $Replacement
    )

    $matches = [regex]::Matches($Source, $Pattern)
    if ($matches.Count -ne 1) {
        throw "Expected one source match, found $($matches.Count): $Pattern"
    }

    $match = $matches[0]
    return $Source.Remove($match.Index, $match.Length).Insert($match.Index, $Replacement)
}

function Add-AfterNsisLine {
    param(
        [string] $Source,
        [string] $Anchor,
        [string] $Addition
    )

    $pattern = '(?m)^' + [regex]::Escape($Anchor) + '$'
    return Replace-SourceOnce $Source $pattern ($Anchor + "`n" + $Addition)
}

$repository = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path

if ($PrepareLoader) {
    $loaderSource = Join-Path $repository 'Client/loader/Utils.cpp'
    $source = (Get-Content -LiteralPath $loaderSource -Raw).Replace("`r`n", "`n")
    $serviceCheck = @'
bool CheckService(uint uiStage)
{
#ifdef MTA_DEBUG
    constexpr const char* netModuleName = "netc_d.dll";
#else
    constexpr const char* netModuleName = "netc.dll";
#endif

    // Keep the service provider loaded across the launcher's service stages.
    static HMODULE serviceModule = nullptr;
    if (!serviceModule)
    {
        const SString modulePath = PathJoin(GetMTASAPath(), "mta", netModuleName);
        HMODULE module = LoadLibraryExW(FromUTF8(modulePath).c_str(), nullptr,
                                        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!module)
        {
            const DWORD error = GetLastError();
            AddReportLog(8070, SString("CheckService %u: could not load %s (Windows error %lu)", uiStage, netModuleName, error));
            return false;
        }

        using InitNetRev = void (*)(const char*, const char*, const char*);
        const auto init = reinterpret_cast<InitNetRev>(GetProcAddress(module, "InitNetRev"));
        if (!init)
        {
            AddReportLog(8070, SString("CheckService %u: InitNetRev missing from %s", uiStage, netModuleName));
            FreeLibrary(module);
            return false;
        }

        init(GetProductRegistryPath(), GetProductCommonDataDir(), GetProductVersion());
        serviceModule = module;
    }

    using ServiceCheck = bool (*)(uint);
    const auto check = reinterpret_cast<ServiceCheck>(GetProcAddress(serviceModule, "CheckService"));
    if (!check)
    {
        AddReportLog(8070, SString("CheckService %u: CheckService export missing from %s", uiStage, netModuleName));
        return false;
    }

    const bool result = check(uiStage);
    AddReportLog(8070, SString("CheckService %u result: %d", uiStage, result));
    return result;
}
'@

    $pattern = '(?ms)^bool CheckService\(uint uiStage\)\n\{\n    HMODULE hModule = GetLibraryHandle\("kernel32\.dll"\);.*?^\}'
    $source = Replace-SourceOnce $source $pattern $serviceCheck
    Set-Content -LiteralPath $loaderSource -Value $source -Encoding utf8 -NoNewline
    return
}

$payload = (Resolve-Path -LiteralPath (Join-Path $repository 'InstallFiles')).Path
$server = Join-Path $payload 'server'
$sdk = Join-Path $repository 'Shared/publicsdk'
$clientLuaRelativePath = 'mods/deathmatch/lua5.1c.dll'
$clientLua = Join-Path $payload $clientLuaRelativePath

if (!(Test-Path -LiteralPath $clientLua -PathType Leaf) -or (Get-Item -LiteralPath $clientLua).Length -eq 0) {
    throw "Required Win32 client runtime is missing or empty: $clientLua"
}
$clientLuaHash = (Get-FileHash -LiteralPath $clientLua -Algorithm SHA256).Hash

$makeNsis = Join-Path ${env:ProgramFiles(x86)} 'NSIS/makensis.exe'
$sevenZip = Join-Path $env:ProgramFiles '7-Zip/7z.exe'
foreach ($tool in $makeNsis, $sevenZip) {
    if (!(Test-Path -LiteralPath $tool -PathType Leaf)) {
        throw "Required packaging tool is missing: $tool"
    }
}

$workingDirectory = Join-Path $env:RUNNER_TEMP ("thor-installer-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $workingDirectory | Out-Null

# Extract the prebuilt helper and resource ZIPs expected by the full installer.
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

$installerSource = Join-Path $workingDirectory 'installer'
Copy-Item -LiteralPath (Join-Path $repository 'Shared/installer') `
    -Destination $installerSource -Recurse

$source = (Get-Content -LiteralPath (Join-Path $installerSource 'nightly.nsi') -Raw).Replace("`r`n", "`n")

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

$source = Add-AfterNsisLine $source '        File "${FILES_ROOT}\mods\deathmatch\client.dll"' @'
        File "${FILES_ROOT}\mods\deathmatch\lua5.1c.dll"
'@

$source = Add-AfterNsisLine $source '        Delete "$INSTDIR\mods\deathmatch\client.dll"' @'
        Delete "$INSTDIR\mods\deathmatch\lua5.1c.dll"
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

# Run service configuration after the client core and Deathmatch files are installed.
$source = Replace-SourceOnce $source '(?m)^        Call DoServiceInstall\n' ''
$source = Add-AfterNsisLine $source '        SetOutPath "$INSTDIR\mods\deathmatch\resources"' @'
        Call DoServiceInstall
'@

$source = Replace-SourceOnce $source '(?ms)^Function DoServiceInstall\n.*?^FunctionEnd$' @'
Function DoServiceInstall
    ${If} $ServiceModified != 1
        SetOutPath "$INSTDIR"
        ClearErrors
        ExecWait '"$INSTDIR\Multi Theft Auto.exe" /nolaunch /kdinstall' $R0
        ${If} ${Errors}
            MessageBox MB_OK|MB_ICONEXCLAMATION "Setup could not start MTA service configuration." /SD IDOK
        ${ElseIf} $R0 != 0
            MessageBox MB_OK|MB_ICONEXCLAMATION "MTA service configuration failed (exit $R0). See the MTA report log." /SD IDOK
        ${Else}
            StrCpy $ServiceModified 1
        ${EndIf}
    ${EndIf}
FunctionEnd
'@

$source = Replace-SourceOnce $source '(?ms)^Function un\.DoServiceUninstall\n.*?^FunctionEnd$' @'
Function un.DoServiceUninstall
    ${If} $ServiceModified != 2
        StrCpy $ServiceModified 2
        ${If} ${FileExists} "$INSTDIR\Multi Theft Auto.exe"
        ${AndIf} ${FileExists} "$INSTDIR\mta\loader.dll"
            SetOutPath "$INSTDIR"
            ExecWait '"$INSTDIR\Multi Theft Auto.exe" /nolaunch /kduninstall'
        ${EndIf}
    ${EndIf}
FunctionEnd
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

$verificationDirectory = Join-Path $workingDirectory 'verify-installer'
& $sevenZip x -y "-o$verificationDirectory" $output $clientLuaRelativePath
$extractionResult = $LASTEXITCODE
$embeddedLua = Join-Path $verificationDirectory $clientLuaRelativePath

if ($extractionResult -ne 0 -or !(Test-Path -LiteralPath $embeddedLua -PathType Leaf)) {
    throw "The generated installer does not contain $clientLuaRelativePath."
}
if ((Get-FileHash -LiteralPath $embeddedLua -Algorithm SHA256).Hash -ne $clientLuaHash) {
    throw "The installer copy of $clientLuaRelativePath does not match the Win32 build output."
}

Write-Host "Verified installer payload: $clientLuaRelativePath"
