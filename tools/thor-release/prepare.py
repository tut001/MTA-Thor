from pathlib import Path
import xml.etree.ElementTree as ET


def edit(path, replacements, *, clean_lf=False):
    path = Path(path)
    original = path.read_bytes()
    source = original.decode("utf-8-sig").replace("\r\n", "\n")
    for old, new, expected in replacements:
        actual = source.count(old)
        if actual != expected:
            raise SystemExit(
                f"{path}: expected {expected} occurrences of {old!r}, found {actual}"
            )
        source = source.replace(old, new)

    if clean_lf:
        source = "\n".join(line.rstrip(" \t") for line in source.split("\n"))
    elif b"\r\n" in original:
        source = source.replace("\n", "\r\n")
    encoding = "utf-8-sig" if original.startswith(b"\xef\xbb\xbf") else "utf-8"
    path.write_bytes(source.encode(encoding))


edit("Shared/sdk/SharedUtil.Misc.hpp", [
    (r'"Software\\Multi Theft Auto: San Andreas All"', r'"Software\\MTA Thor All"', 1),
    ('"MTA San Andreas All"', '"MTA Thor All"', 1),
])
edit("Client/loader/Main.h", [
    ("4962AF5F-5D82-412D-9CCA-AB8BB9DBD353", "4F794E3D-6168-4F29-9031-CC3EBBE8FA87", 1),
])
edit("Client/core/Core.cpp", [
    ('SetCurrentProcessExplicitAppUserModelID(L"Multi Theft Auto")',
     'SetCurrentProcessExplicitAppUserModelID(L"MTA Thor.Client")', 1),
])
edit("Client/core/DXHook/CProxyDirect3D9.cpp", [
    ('"MTA: San Andreas [DEBUG]"', '"MTA Thor [DEBUG]"', 2),
    ('"MTA: San Andreas"', '"MTA Thor"', 2),
])
edit("Client/launch/launch.rc", [
    ('VALUE "ProductName", "MTA San Andreas"', 'VALUE "ProductName", "MTA Thor"', 1),
    ('VALUE "FileDescription", "Multi Theft Auto Launcher"',
     'VALUE "FileDescription", "MTA Thor Client Launcher"', 1),
])
edit("Server/core/CServerImpl.cpp", [
    ('Print("MTA:BLUE Server for MTA:SA\\n\\n");', 'Print("MTA Thor Server\\n\\n");', 1),
])
edit("Server/launcher/Main.cpp", [
    ('#ifdef WIN32\n// Linux', '#ifdef WIN32\n    #include <windows.h>\n// Linux', 1),
    ('int main(int argc, char* argv[])\n{',
     'int main(int argc, char* argv[])\n{\n#ifdef WIN32\n'
     '    SetConsoleTitleW(L"MTA Thor Server");\n#endif', 1),
])
edit("Client/core/CVersionUpdater.cpp", [
    ("""    EnsureLoadedConfigFromXML();

    outResult = MakeServerList(m_MasterConfig.ase.serverInfoMap);

    // Backup plan if list is empty
    if (outResult.empty())
        outResult.push_back(SERVER_LIST_MASTER_URL);""",
     """    // Thor's validation builds use direct connect and favourites.
    outResult.clear();""", 1),
])
edit("Server/mods/deathmatch/mtaserver.conf", [
    ("<servername>Default MTA Server</servername>", "<servername>MTA Thor Test Server</servername>", 1),
    ("<serverip>auto</serverip>", "<serverip>127.0.0.1</serverip>", 1),
    ("<serverport>22003</serverport>", "<serverport>22103</serverport>", 1),
    ("<httpport>22005</httpport>", "<httpport>22105</httpport>", 1),
    ("<ase>1</ase>", "<ase>0</ase>", 1),
    ("<donotbroadcastlan>0</donotbroadcastlan>", "<donotbroadcastlan>1</donotbroadcastlan>", 1),
], clean_lf=True)

# Preserve original copyright, service installation, and payload validation.
# The separate product must not register the official URL handler.
edit("Shared/installer/nightly.nsi", [
    ("Multi Theft Auto: San Andreas All", "MTA Thor All", 13),
    ("Multi Theft Auto: San Andreas ${0.0}", "MTA Thor ${0.0}", 4),
    ("MTA San Andreas All", "MTA Thor All", 14),
    ("MTA San Andreas ${0.0}", "MTA Thor ${0.0}", 10),
    ('!define PRODUCT_NAME "MTA:SA ${0.0}"', '!define PRODUCT_NAME "MTA Thor ${0.0}"', 1),
    ('!define PRODUCT_NAME_NO_VER "MTA:SA"', '!define PRODUCT_NAME_NO_VER "MTA Thor"', 1),
    (r'App Paths\Multi Theft Auto ${0.0}.exe', r'App Paths\MTA Thor ${0.0}.exe', 1),
    ('!define VI_PRODUCT_NAME "MTA San Andreas"', '!define VI_PRODUCT_NAME "MTA Thor"', 1),
    ('"Multi Theft Auto Full Installer"', '"MTA Thor Full Installer"', 1),
    ('"Multi Theft Auto Nightly Installer"', '"MTA Thor Nightly Installer"', 1),
    ('StrCpy $ClientShortcutName "MTA San Andreas"', 'StrCpy $ClientShortcutName "MTA Thor"', 1),
    ('StrCpy $ServerShortcutName "MTA Server"', 'StrCpy $ServerShortcutName "MTA Thor Server"', 1),
    ('Uninstall MTA San Andreas', 'Uninstall MTA Thor', 3),
    (r'\MTA San Andreas.lnk', r'\MTA Thor.lnk', 1),
    (r'\MTA Server.lnk', r'\MTA Thor Server.lnk', 1),
    ('Section "$(INST_PROTOCOL)" SEC12\n    SectionIn 1 2\n    StrCpy $RegisterProtocol 1\nSectionEnd\n\n', '', 1),
    ('Section "$(INST_GAMES_EXPLORER)" SEC13\n    SectionIn 1 2\n    StrCpy $AddToGameExplorer 1\nSectionEnd\n\n', '', 1),
    ('    !insertmacro MUI_DESCRIPTION_TEXT ${SEC12} $(DESC_Section12)\n', '', 1),
    ('    !insertmacro MUI_DESCRIPTION_TEXT ${SEC13} $(DESC_Section13)\n', '', 1),
    ('        ${GameExplorer_RemoveGame} ${GUID}\n', '', 1),
    ('''    ${If} $RegisterProtocol == 1
        ; Add the protocol handler
        WriteRegStr HKCR "mtasa" "" "URL:MTA San Andreas Protocol"
        WriteRegStr HKCR "mtasa" "URL Protocol" ""
        WriteRegStr HKCR "mtasa\\DefaultIcon" "" "$INSTDIR\\Multi Theft Auto.exe"
        WriteRegStr HKCR "mtasa\\shell\\open\\command" "" '"$INSTDIR\\Multi Theft Auto.exe"%1'
    ${EndIf}
''', '', 1),
    ('''        ReadRegStr $0 HKLM "Software\\Classes\\mtasa\\DefaultIcon" ""
        ${If} $0 == "$INSTDIR\\Multi Theft Auto.exe"
            DeleteRegKey HKCR "mtasa"
        ${EndIf}
''', '', 1),
])
edit("utils/package-win32.ps1", [
    ("Multi Theft Auto: San Andreas All", "MTA Thor All", 6),
])

config = ET.parse("Server/mods/deathmatch/mtaserver.conf").getroot()
for option, expected in {
    "ase": "0",
    "donotbroadcastlan": "1",
    "serverip": "127.0.0.1",
}.items():
    if config.findtext(option) != expected:
        raise SystemExit(f"Unexpected server configuration for {option}")

print("Thor branding and local server configuration prepared.")
