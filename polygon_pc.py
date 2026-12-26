"""Поддельный компьютер для «Полигона»: свой реестр, папки и приманки.

Файл, который проверяем, должен думать, что попал на обычный домашний ПК. Настоящие здесь только системные библиотеки Windows,
и они подключены «только чтение». Из реестра берутся лишь технические ветки: ни программ владельца, ни его имени в копии нет.
Права администратора не нужны: файлы реестра создаёт RegLoadAppKey.
"""
import ctypes
import datetime
import hashlib
import os
import random
import uuid
import shutil
import struct
import time
import winreg
from ctypes import wintypes



def _who():
    """Имя хозяина и ПК у каждого ScanHub свои: код открыт, и одинаковые для всех имена выдавали бы поддельный ПК. Для проверок — POLYGON_PC."""
    own = os.environ.get("POLYGON_PC", "").split(",")
    if len(own) == 2:
        return own[0], own[1], hashlib.sha256(b"test").digest()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            seed = winreg.QueryValueEx(k, "MachineGuid")[0]
    except OSError:
        seed = ""
    h = hashlib.sha256(b"polygon" + seed.encode()).digest()      # из отпечатка настоящий номер ПК не восстановить
    names = ("Marina", "Dmitry", "Olga", "Kevin", "Laura", "Timur", "Elena", "Mark", "Sofia", "Arthur", "Daniel", "Aliya", "Victor", "Emma", "Ruslan", "Julia")
    return names[h[0] % len(names)], "DESKTOP-" + "".join("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789"[b % 34] for b in h[1:8]), h


USER, PCNAME, _H = _who()
HOME = rf"C:\Users\{USER}"
SID = "S-1-5-21-" + "-".join(str(int.from_bytes(_H[i:i + 4], "little") | 1 << 29) for i in (12, 16, 20)) + "-1001"
READ64 = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
VERSION = 15                                      # поменялось содержимое реестра — собрать заново
SYSTEM_DIRS = ("System32", "SysWOW64", "Fonts", "Globalization", "WinSxS", "SystemResources", "Cursors", "Microsoft.NET", "assembly", "INF", "Registration")
SYSTEM_FILES = ("explorer.exe", "notepad.exe", "WindowsShell.Manifest", "win.ini", "system.ini")
ENV = {
    "DOTNET_EnableWriteXorExecute": "0",                   # иначе новые .NET-программы падают: эмулятор не умеет одну память по двум адресам
    "ALLUSERSPROFILE": r"C:\ProgramData", "APPDATA": HOME + r"\AppData\Roaming", "CommonProgramFiles": r"C:\Program Files\Common Files",
    "COMPUTERNAME": PCNAME, "ComSpec": r"C:\Windows\system32\cmd.exe", "HOMEDRIVE": "C:", "HOMEPATH": rf"\Users\{USER}",
    "LOCALAPPDATA": HOME + r"\AppData\Local", "LOGONSERVER": "\\\\" + PCNAME, "NUMBER_OF_PROCESSORS": "8", "OS": "Windows_NT",
    "Path": r"C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0" + "\\",
    "PATHEXT": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC", "PROCESSOR_ARCHITECTURE": "AMD64", "ProgramData": r"C:\ProgramData",
    "ProgramFiles": r"C:\Program Files", "ProgramFiles(x86)": r"C:\Program Files (x86)", "ProgramW6432": r"C:\Program Files",
    "PUBLIC": r"C:\Users\Public", "SystemDrive": "C:", "SystemRoot": r"C:\Windows", "TEMP": HOME + r"\AppData\Local\Temp",
    "TMP": HOME + r"\AppData\Local\Temp", "USERDOMAIN": PCNAME, "USERNAME": USER, "USERPROFILE": HOME, "windir": r"C:\Windows",
}


# ------------------------------------------------------------------ реестр

def _hive(path):
    adv = ctypes.WinDLL("advapi32")
    adv.RegLoadAppKeyW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
    h = wintypes.HANDLE()
    code = adv.RegLoadAppKeyW(path, ctypes.byref(h), 0xF003F, 0, 0)
    if code:
        raise OSError(f"Windows не дала создать реестр поддельного ПК (код {code})")
    return h.value


def _put(root, key, name=None, val=None, typ=winreg.REG_SZ):
    with winreg.CreateKeyEx(root, key, 0, winreg.KEY_ALL_ACCESS) as k:
        if val is not None:
            winreg.SetValueEx(k, name, 0, typ, val)


def _copy(src_root, src, dst_root, dst, depth):
    try:
        s = winreg.OpenKey(src_root, src, 0, READ64)
    except OSError:
        return
    with s, winreg.CreateKeyEx(dst_root, dst, 0, winreg.KEY_ALL_ACCESS) as d:
        nk, nv, _ = winreg.QueryInfoKey(s)
        for i in range(nv):
            try:
                name, val, typ = winreg.EnumValue(s, i)
                winreg.SetValueEx(d, name, 0, typ, val)
            except (OSError, ValueError, TypeError, OverflowError):
                pass
        subs = []
        if depth > 0:
            for i in range(nk):
                try:
                    subs.append(winreg.EnumKey(s, i))
                except OSError:
                    break
    for x in subs:
        _copy(src_root, src + "\\" + x, dst_root, dst + "\\" + x, depth - 1)


def _software(h):
    lm, nt, cv = winreg.HKEY_LOCAL_MACHINE, r"Microsoft\Windows NT\CurrentVersion", r"Microsoft\Windows\CurrentVersion"
    for d in ("", "WOW6432Node\\"):
        s = "SOFTWARE\\" + d
        _copy(lm, s + nt, h, d + nt, 0)
        for k, n in (("Fonts", 0), ("FontSubstitutes", 0), ("FontLink", 1), ("GRE_Initialize", 0), ("Compatibility32", 0), ("Windows", 0),
                     ("KnownFunctionTableDlls", 0), ("LanguagePack", 2), ("Time Zones", 2)):
            _copy(lm, s + nt + "\\" + k, h, d + nt + "\\" + k, n)
        for name, val in (("RegisteredOwner", USER), ("RegisteredOrganization", ""), ("ProductId", HW["product"])):
            _put(h, d + nt, name, val)
        _put(h, d + nt, "DigitalProductId", b"\xa4\0\0\0\3\0\0\0" + HW["product"].encode() + b"\0" + _own(1).randbytes(132), winreg.REG_BINARY)
        _put(h, d + nt, "DigitalProductId4", _product4(), winreg.REG_BINARY)
        _put(h, d + nt, "InstallDate", int(time.time()) - 86400 * (200 + _H[9]), winreg.REG_DWORD)
        _put(h, d + nt + r"\Winlogon", "Shell", "explorer.exe")
        _put(h, d + nt + r"\Winlogon", "Userinit", r"C:\Windows\system32\userinit.exe,")
        _copy(lm, s + cv, h, d + cv, 0)
        for k, n in ((r"Explorer\FolderDescriptions", 1), ("SideBySide", 1), (r"Policies\System", 0)):
            _copy(lm, s + cv + "\\" + k, h, d + cv + "\\" + k, n)
        for k in ("Run", "RunOnce", "Uninstall", "Internet Settings", r"App Paths\chrome.exe"):
            _put(h, d + cv + "\\" + k)
        for k, n in ((r"Microsoft\OLE", 1), (r"Microsoft\Rpc", 2), (r"Microsoft\Cryptography\Defaults", 3), (r"Microsoft\Cryptography\OID", 4),
                     (r"Microsoft\.NETFramework", 3), (r"Microsoft\NET Framework Setup", 5), (r"Microsoft\Fusion", 3), (r"Microsoft\CTF", 2),
                     (r"Microsoft\Windows Script Host", 2), (r"Microsoft\PowerShell", 4), (r"Microsoft\COM3", 1), (r"Microsoft\StrongName", 3), (r"Policies\Microsoft\Cryptography", 5)):
            _copy(lm, s + k, h, d + k, n)
        for name, who, ver in (x for x in _apps() if (x[0] in APPS32) == bool(d)):
            for k, v in (("DisplayName", name), ("Publisher", who), ("DisplayVersion", ver), ("UninstallString", rf"C:\Program Files{' (x86)' if d else ''}\{name.split(' ')[0]}\uninstall.exe")):
                _put(h, d + cv + "\\Uninstall\\" + name, k, v)
        _put(h, d + r"Microsoft\Cryptography", "MachineGuid", str(uuid.UUID(bytes=_H[8:24], version=4)))
    pl = nt + r"\ProfileList"
    for name, val in (("ProfilesDirectory", r"%SystemDrive%\Users"), ("Default", r"%SystemDrive%\Users\Default"),
                      ("Public", r"%SystemDrive%\Users\Public"), ("ProgramData", r"%SystemDrive%\ProgramData")):
        _put(h, pl, name, val, winreg.REG_EXPAND_SZ)
    _put(h, pl + "\\" + SID, "ProfileImagePath", HOME, winreg.REG_EXPAND_SZ)
    _put(h, pl + "\\" + SID, "FullProfile", 1, winreg.REG_DWORD)      # по этой отметке эмулятор узнаёт хозяина; без неё программа работала бы от имени системы
    _put(h, nt + r"\NetworkCards\2", "ServiceName", HW["net_guid"])
    _put(h, nt + r"\NetworkCards\2", "Description", HW["net"])
    cv = r"Microsoft\Windows\CurrentVersion"
    _put(h, cv + r"\Run", "SecurityHealth", r"%windir%\system32\SecurityHealthSystray.exe", winreg.REG_EXPAND_SZ)
    _put(h, cv + r"\Run", "RtkAudUService", r'"C:\Windows\System32\RtkAudUService64.exe" -background')
    for name, exe in (("Google Chrome", r"Google\Chrome\Application\chrome.exe"), ("Firefox-308046B0AF4A39CB", r"Mozilla Firefox\firefox.exe"), ("Microsoft Edge", r"..\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")):
        _put(h, r"Clients\StartMenuInternet" + "\\" + name, "", name.split("-")[0])
        _put(h, r"Clients\StartMenuInternet" + "\\" + name + r"\shell\open\command", "", '"' + os.path.normpath(f"C:\\Program Files\\{exe}") + '"')
    _put(h, "Classes")
    for x in (".exe", ".txt", ".lnk", "exefile", "txtfile", r"CLSID\{00021401-0000-0000-C000-000000000046}", r"CLSID\{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}",
              r"CLSID\{4590F811-1D3A-11D0-891F-00AA004B2E24}", r"CLSID\{DC12A687-737F-11CF-884D-00AA004B2E24}"):
        _copy(lm, "SOFTWARE\\Classes\\" + x, h, "Classes\\" + x, 5)
    _com(h)
    for d in ("", "WOW6432Node\\"):
        _put(h, d + r"Microsoft\COM3", "REGDBVersion", (22).to_bytes(8, "little"), winreg.REG_BINARY)      # то же число наблюдатель кладёт в общую страницу компонентов


def _com(h):
    """Части Windows, которыми пользуются скрипты: язык скриптов, работа с файлами, запуск программ, загрузка из сети."""
    root = "SOFTWARE\\Classes\\"
    ids = set()
    for name in ("JScript", "VBScript", "JScript.Encode", "VBScript.Encode", "WScript.Shell", "WScript.Network", "Scripting.FileSystemObject", "Scripting.Dictionary",
                 "Shell.Application", "MSXML2.XMLHTTP", "MSXML2.XMLHTTP.6.0", "MSXML2.ServerXMLHTTP", "MSXML2.ServerXMLHTTP.6.0", "Microsoft.XMLHTTP", "WinHttp.WinHttpRequest.5.1",
                 "MSXML2.DOMDocument", "MSXML2.DOMDocument.6.0", "Microsoft.XMLDOM", "ADODB.Stream", "WbemScripting.SWbemLocator", "Schedule.Service", "htmlfile", "winmgmts"):
        _copy(winreg.HKEY_LOCAL_MACHINE, root + name, h, "Classes\\" + name, 3)
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root + name + "\\CLSID", 0, READ64) as k:
                ids.add(winreg.QueryValueEx(k, "")[0])
        except OSError:
            pass
    ids |= {"{F414C260-6AC0-11CF-B6D1-00AA00BBBB58}", "{B54F3741-5B07-11CF-A4B0-00AA004A55E8}", "{06290BD5-48AA-11D2-8432-006008C3FBFC}",
            # JavaScript в Windows 11 обслуживают новые библиотеки jscript9Legacy и jscript9
            "{6F54557F-7D6E-4FAD-8AA3-7907EB385A2F}", "{2CF0F912-098E-423C-BED5-15A7D0E52944}", "{CF646147-D47B-48DD-8476-C942DBEBE9A2}", "{EDFDC420-2CF5-4F72-ACBF-4BB0A235B445}",
            "{16D51579-A30B-4C8B-A276-0FF4DC41E755}", "{842A1268-6E6A-465C-868F-8BC445B9828F}", "{F414C262-6AC0-11CF-B6D1-00AA00BBBB58}", "{B54F3743-5B07-11CF-A4B0-00AA004A55E8}",
            "{3F4DACA4-160D-11D2-A8E9-00104B365C9F}"}
    libs = set()
    for x in ids:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root + "CLSID\\" + x + r"\TypeLib", 0, READ64) as k:
                libs.add(winreg.QueryValueEx(k, "")[0].upper())
        except OSError:
            pass
        for d in ("", "WOW6432Node\\"):
            _copy(winreg.HKEY_LOCAL_MACHINE, root + d + "CLSID\\" + x, h, "Classes\\" + d + "CLSID\\" + x, 4)
    for x in (".js", ".jse", ".vbs", ".vbe", ".wsf", ".bat", ".cmd", ".ps1", "JSFile", "JSEFile", "VBSFile", "VBEFile", "WSFFile", "batfile", "cmdfile"):
        _copy(winreg.HKEY_LOCAL_MACHINE, root + x, h, "Classes\\" + x, 4)
    # загрузчик браузера в эмуляторе не отвечает, а его серверный близнец с теми же командами работает
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root + r"MSXML2.ServerXMLHTTP.6.0\CLSID", 0, READ64) as k:
            twin = winreg.QueryValueEx(k, "")[0]
        for x in ("MSXML2.XMLHTTP", "MSXML2.XMLHTTP.3.0", "MSXML2.XMLHTTP.4.0", "MSXML2.XMLHTTP.5.0", "MSXML2.XMLHTTP.6.0", "Microsoft.XMLHTTP", "Microsoft.XMLHTTP.1.0"):
            _put(h, "Classes\\" + x + r"\CLSID", "", twin)
            _put(h, "Classes\\" + x + r"\CurVer", "", "MSXML2.ServerXMLHTTP.6.0")
    except OSError:
        pass
    # новая библиотека JavaScript в эмуляторе закрывается сама, старая работает: эта настройка Windows возвращает старую
    for d in ("", "WOW6432Node\\"):
        _put(h, d + r"Policies\Microsoft\Internet Explorer\Main", "JScriptReplacement", 0, winreg.REG_DWORD)
    # библиотеки типов: без них WScript.Shell и FileSystemObject не отвечают на имена функций
    for x in libs | {"{F935DC20-1CF0-11D0-ADB9-00C04FD58A0B}", "{420B2830-E718-11CF-893D-00A0C9054228}", "{50A7E9B0-70EF-11D1-B75A-00A0C90564FE}", "{00020430-0000-0000-C000-000000000046}",
              "{E34CB9F1-C7F7-424C-BE29-027DCC09363A}", "{565783C6-CB41-11D1-8B02-00600806D9B6}", "{B691E011-1797-432E-907A-4D8C69339129}", "{662901FC-6951-4854-9EB2-D9A2570F2B2E}", "{F5078F18-C551-11D3-89B9-0000F81FE221}"}:
        _copy(winreg.HKEY_LOCAL_MACHINE, root + "TypeLib\\" + x, h, "Classes\\TypeLib\\" + x, 5)


def _system(h):
    c, d = "SYSTEM\\CurrentControlSet\\", "ControlSet001\\"
    sm = r"Control\Session Manager"
    for k, n in ((r"Control\Nls", 4), (sm, 0), (sm + r"\KnownDLLs", 0), (sm + r"\Memory Management", 0), (r"Control\ProductOptions", 0),
                 (r"Control\TimeZoneInformation", 0), (r"Control\Lsa", 0), (r"Control\Lsa\FipsAlgorithmPolicy", 0), (r"Control\SecurityProviders", 2),
                 (r"Control\Terminal Server", 0), (r"Control\Windows", 0), (r"Control\Keyboard Layouts", 1), (r"Control\Cryptography", 9),
                 (r"Control\FileSystem", 0), (r"Services\WinSock2", 5), (r"Services\Winsock", 4), (r"Services\crypt32", 1), (r"Services\Tcpip\Parameters\Winsock", 1), (r"Services\Tcpip6\Parameters\Winsock", 1), (r"Services\Psched\Parameters\Winsock", 1),
                 (r"Services\afunix\Parameters\Winsock", 1), (r"Control\NetworkProvider", 1), (r"Services\LanmanWorkstation\NetworkProvider", 0),
                 (r"Services\RDPNP\NetworkProvider", 0), (r"Services\P9NP\NetworkProvider", 0), (r"Services\WebClient\NetworkProvider", 0)):
        _copy(winreg.HKEY_LOCAL_MACHINE, c + k, h, d + k, n)
    for name in ("PendingFileRenameOperations", "PendingFileRenameOperations2"):
        try:
            with winreg.OpenKey(h, d + sm, 0, winreg.KEY_ALL_ACCESS) as k:
                winreg.DeleteValue(k, name)
        except OSError:
            pass
    for name, val in ENV.items():
        if name in ("ComSpec", "NUMBER_OF_PROCESSORS", "OS", "Path", "PATHEXT", "PROCESSOR_ARCHITECTURE", "windir"):
            _put(h, d + sm + r"\Environment", name, val)
    for name in ("Current", "Default", "LastKnownGood"):
        _put(h, "Select", name, 1, winreg.REG_DWORD)
    _put(h, d + r"Control\ComputerName\ComputerName", "ComputerName", PCNAME)
    tcp = d + r"Services\Tcpip\Parameters"
    for name, val in (("Hostname", PCNAME), ("NV Hostname", PCNAME), ("Domain", ""), ("DataBasePath", r"%SystemRoot%\System32\drivers\etc")):
        _put(h, tcp, name, val, winreg.REG_EXPAND_SZ if "%" in val else winreg.REG_SZ)
    # часть вымогателей и воров молча выходит на ПК с русским языком: вся поддельная Windows — английская, из США
    nls = d + r"Control\Nls"
    for k, name, val in (("Language", "Default", "0409"), ("Language", "InstallLanguage", "0409"), ("Language", "InstallLanguageFallback", "en-US"), ("Locale", "", "00000409"), ("CodePage", "ACP", "1252"), ("CodePage", "OEMCP", "437"), ("CodePage", "MACCP", "10000")):
        _put(h, nls + "\\" + k, name, val)
    tz = d + r"Control\TimeZoneInformation"
    for name, val in (("TimeZoneKeyName", "Eastern Standard Time"), ("StandardName", "Eastern Standard Time"), ("DaylightName", "Eastern Daylight Time")):
        _put(h, tz, name, val)
    for name, val in (("Bias", 300), ("StandardBias", 0), ("DaylightBias", 0xFFFFFFC4), ("ActiveTimeBias", face_zone()[0]), ("DynamicDaylightTimeDisabled", 0)):
        _put(h, tz, name, val, winreg.REG_DWORD)
    for name, val in (("StandardStart", (0, 11, 1, 2)), ("DaylightStart", (0, 3, 2, 2))):
        _put(h, tz, name, b"".join(x.to_bytes(2, "little") for x in val) + bytes(8), winreg.REG_BINARY)
    # «железо» обычного ПК: виртуальной машины здесь не видно
    bios = r"Control\SystemInformation"
    for name, val in (("SystemManufacturer", HW["maker"]), ("SystemProductName", HW["board"]), ("BIOSVersion", HW["bios"]), ("BIOSReleaseDate", HW["bios_date"])):
        _put(h, d + bios, name, val)
    tail = HW["tail"]
    disk = r"SCSI\Disk&Ven_" + HW["disk"].split(" ")[0] + "&Prod_" + HW["disk"].split(" ", 1)[1].replace(" ", "_") + "\\4&" + tail + "&0&000000"
    _put(h, d + r"Services\Disk\Enum", "0", disk)
    _put(h, d + r"Services\Disk\Enum", "Count", 1, winreg.REG_DWORD)
    _put(h, d + r"Services\Disk\Enum", "NextInstance", 1, winreg.REG_DWORD)
    e = d + "Enum\\"
    rows = [(disk, HW["disk"], "{4d36e967-e325-11ce-bfc1-08002be10318}", "disk"), (r"SCSI\CdRom&Ven_HL-DT-ST&Prod_DVDRAM_GH24NSC0\4&" + tail + "&0&010000", "HL-DT-ST DVDRAM GH24NSC0", "{4d36e965-e325-11ce-bfc1-08002be10318}", "cdrom"),
            (r"DISPLAY\DELA0C4\5&" + tail + "&0&UID4353", "Generic PnP Monitor", "{4d36e96e-e325-11ce-bfc1-08002be10318}", "monitor"),
            ("HDAUDIO\\FUNC_01&VEN_10EC&DEV_0887&SUBSYS_" + HW["sub"] + "85C7\\4&" + tail + "&0&0001", "Realtek High Definition Audio", "{4d36e96c-e325-11ce-bfc1-08002be10318}", "IntcAzAudAddService"),
            (HW["gpu_id"] + r"\4&" + tail + "&0&0008", HW["gpu"], "{4d36e968-e325-11ce-bfc1-08002be10318}", "nvlddmkm"),
            ("PCI\\VEN_10EC&DEV_8168&SUBSYS_8505" + HW["sub"] + "&REV_0C\\4&" + tail + "&0&00E2", HW["net"], "{4d36e972-e325-11ce-bfc1-08002be10318}", "rt640x64")]
    for dev, name, srv in (("8C31", "Intel(R) USB 3.0 eXtensible Host Controller", "USBXHCI"), ("8C26", "Intel(R) 8 Series/C220 Series USB EHCI #1", "usbehci"), ("8C02", "Standard SATA AHCI Controller", "storahci"),
                           ("8C22", "Intel(R) 8 Series/C220 Series SMBus Controller", ""), ("8C3A", "Intel(R) Management Engine Interface", "MEIx64"), ("8C20", "High Definition Audio Controller", "HDAudBus"),
                           (*HW["lpc"], "msisadrv"), ("0C00", "Intel(R) 4th Gen Core processor DRAM Controller", ""), ("0C01", "Intel(R) Xeon(R) processor E3-1200 v3 PCI Express x16 Controller", "pci"),
                           ("8C10", "Intel(R) 8 Series PCI Express Root Port #1", "pci"), ("8C14", "Intel(R) 8 Series PCI Express Root Port #3", "pci")):
        rows.append((rf"PCI\VEN_8086&DEV_{dev}&SUBSYS_8534{HW['sub']}&REV_05\3&{tail}&0&{int(dev, 16) & 0xFF:02X}", name, "{4d36e97d-e325-11ce-bfc1-08002be10318}", srv))
    for dev, name, srv in ((r"VID_046D&PID_C077", "USB Input Device", "HidUsb"), (r"VID_1A2C&PID_2D43", "USB Composite Device", "usbccgp"), (r"VID_0951&PID_1666", "USB Mass Storage Device", "USBSTOR"), (r"VID_046D&PID_0825", "Logitech Webcam C270", "usbvideo"),
                           ("ROOT_HUB30", "USB Root Hub (USB 3.0)", "USBHUB3")):
        rows.append((f"USB\\{dev}\\5&{tail}&0&{len(rows)}", name, "{36fc9e60-c465-11cf-8056-444553540000}", srv))
    stick = len(rows)
    rows.append((r"USBSTOR\Disk&Ven_Kingston&Prod_DataTraveler_3.0&Rev_PMAP" + "\\" + HW["usb_serial"] + "&0", "Kingston DataTraveler 3.0 USB Device", "{4d36e967-e325-11ce-bfc1-08002be10318}", "disk"))
    for x in ("PNP0C0C\\2&DABA3FF&0", "PNP0C14\\0", *(f"GenuineIntel_-_Intel64_Family_6_Model_60_-_Intel(R)_Core(TM)_i7-4790_CPU_@_3.60GHz\\_{n + 1}" for n in range(8)), "PNP0103\\2&DABA3FF&0"):
        rows.append(("ACPI\\" + x, "ACPI Fixed Feature Button" if "0C0C" in x else "Microsoft Windows Management Interface for ACPI" if "0C14" in x else HW["cpu"] if "Intel" in x else "High precision event timer", "{4d36e97d-e325-11ce-bfc1-08002be10318}", ""))
    for path, name, cls, srv in rows:
        for k, v in (("DeviceDesc", name), ("FriendlyName", name), ("ClassGUID", cls), ("Service", srv), ("Mfg", name.split(" ")[0])):
            _put(h, e + path, k, v)
        _put(h, e + path, "HardwareID", [path.rsplit("\\", 1)[0]], winreg.REG_MULTI_SZ)
        _put(h, e + path, "Capabilities", 0x10, winreg.REG_DWORD)
    cls = d + "Control\\Class\\"
    for k, v in (("DriverDesc", HW["gpu"]), ("ProviderName", "NVIDIA"), ("DriverVersion", "32.0.15.6636"), ("DriverDate", "12-2-2024"), ("MatchingDeviceId", HW["gpu_id"].lower())):
        _put(h, cls + r"{4d36e968-e325-11ce-bfc1-08002be10318}\0000", k, v)
        _put(h, d + r"Control\Video\{%s}\0000" % HW["video_guid"], k, v)
    for x in (cls + r"{4d36e968-e325-11ce-bfc1-08002be10318}\0000", d + r"Control\Video\{%s}\0000" % HW["video_guid"]):
        for k, v in (("AdapterString", HW["gpu"]), ("ChipType", HW["gpu"].split(" ", 1)[1]), ("BiosString", "Version " + HW["vbios"]), ("DacType", "Integrated RAMDAC")):
            _put(h, x, "HardwareInformation." + k, (v + "\0").encode("utf-16le"), winreg.REG_BINARY)
        _put(h, x, "HardwareInformation.qwMemorySize", HW["vram"] << 30, winreg.REG_QWORD)
        _put(h, x, "HardwareInformation.MemorySize", min(HW["vram"] << 30, 0xFFF00000).to_bytes(4, "little"), winreg.REG_BINARY)
    for k, v in (("DriverDesc", HW["net"]), ("ProviderName", "Realtek"), ("NetCfgInstanceId", HW["net_guid"]), ("DriverVersion", "10.68.815.2023")):
        _put(h, cls + r"{4d36e972-e325-11ce-bfc1-08002be10318}\0001", k, v)
    _put(h, d + r"Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\%s\Connection" % HW["net_guid"], "Name", "Ethernet")
    ip = tcp + "\\Interfaces\\" + HW["net_guid"].lower()
    for k, v in (("DhcpIPAddress", HW["ip"]), ("DhcpSubnetMask", "255.255.255.0"), ("DhcpServer", HW["gate"]), ("DhcpNameServer", HW["gate"])):
        _put(h, ip, k, v)
    _put(h, ip, "EnableDHCP", 1, winreg.REG_DWORD)
    for x in ("{53f56307-b6bf-11d0-94f2-00a0c91efb8b}", "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}", "{4d1e55b2-f16f-11cf-88cb-001111000030}", "{a5dcbf10-6530-11d2-901f-00c04fb951ed}", "{ad498944-762f-11d0-8dca-00c04fc3358c}", "{65e8773d-8f56-11d0-a3b9-00a0c9223196}"):
        _put(h, d + "Control\\DeviceClasses\\" + x)
        for path, _, _, srv in rows:                       # какие устройства отвечают за какой вид техники
            if srv in {"{53f56307": ("disk",), "{53f5630d": ("disk",), "{4d1e55b2": ("HidUsb",), "{a5dcbf10": ("HidUsb", "usbccgp", "USBSTOR", "usbvideo"), "{ad498944": ("rt640x64",), "{65e8773d": ("usbvideo",)}[x[:9]]:
                _put(h, d + f"Control\\DeviceClasses\\{x}\\##?#" + path.replace("\\", "#") + "#" + x, "DeviceInstance", path)
    _put(h, "MountedDevices", "\\DosDevices\\C:", b"DMIO:ID:" + _own(3).randbytes(16), winreg.REG_BINARY)
    _put(h, "MountedDevices", "\\DosDevices\\E:", ("_??_" + rows[stick][0].replace("\\", "#") + "#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}").encode("utf-16le"), winreg.REG_BINARY)
    # список служб: только стандартные службы Windows, без программ хозяина
    for s in SERVICES:
        _copy(winreg.HKEY_LOCAL_MACHINE, c + "Services\\" + s, h, d + "Services\\" + s, 0)
        try:                                               # только имя библиотеки: в остальных настройках бывают данные хозяина
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, c + "Services\\" + s + "\\Parameters", 0, READ64) as k:
                _put(h, d + "Services\\" + s + "\\Parameters", "ServiceDll", winreg.QueryValueEx(k, "ServiceDll")[0], winreg.REG_EXPAND_SZ)
        except OSError:
            pass
    for s, name, kind, start, path in (("nvlddmkm", "nvlddmkm", 1, 3, r"\SystemRoot\System32\DriverStore\FileRepository\nv_dispi.inf_amd64\nvlddmkm.sys"), ("rt640x64", "Realtek RT640 NT Driver", 1, 3, r"\SystemRoot\System32\drivers\rt640x64.sys"),
                                       ("IntcAzAudAddService", "Service for Realtek HD Audio (WDM)", 1, 3, r"\SystemRoot\system32\drivers\RTKVHD64.sys"), ("MEIx64", "Intel(R) Management Engine Interface", 1, 3, r"\SystemRoot\System32\drivers\TeeDriverW10x64.sys"),
                                       ("usbccgp", "Microsoft USB Generic Parent Driver", 1, 3, r"\SystemRoot\System32\drivers\usbccgp.sys"), ("USBHUB3", "SuperSpeed Hub", 1, 3, r"\SystemRoot\System32\drivers\UsbHub3.sys"),
                                       ("usbvideo", "USB Video Device (WDM)", 1, 3, r"\SystemRoot\System32\Drivers\usbvideo.sys"), ("monitor", "Microsoft Monitor Class Function Driver Service", 1, 3, r"\SystemRoot\System32\drivers\monitor.sys"),
                                       ("NVDisplay.ContainerLocalSystem", "NVIDIA Display Container LS", 16, 2, r"C:\Windows\System32\DriverStore\FileRepository\nv_dispi.inf_amd64\Display.NvContainer\NVDisplay.Container.exe"),
                                       ("RtkAudioUniversalService", "Realtek Audio Universal Service", 16, 2, r"C:\Windows\System32\RtkAudUService64.exe")):
        for k, v, t in (("DisplayName", name, winreg.REG_SZ), ("ImagePath", path, winreg.REG_EXPAND_SZ), ("Type", kind, winreg.REG_DWORD), ("Start", start, winreg.REG_DWORD), ("ErrorControl", 1, winreg.REG_DWORD)):
            _put(h, d + "Services\\" + s, k, v, t)
    for s, n in (("WinDefend", 2), ("wuauserv", 3), ("VSS", 3), ("BITS", 3), ("EventLog", 2)):
        _put(h, d + "Services\\" + s, "Start", n, winreg.REG_DWORD)


APPS = (("Google Chrome", "Google LLC", "131.0.6778.205"), ("Mozilla Firefox (x64 en-US)", "Mozilla", "133.0.3"), ("7-Zip 24.08 (x64)", "Igor Pavlov", "24.08"),
        ("Steam", "Valve Corporation", "2.10.91.91"), ("Microsoft Office LTSC 2021 - en-us", "Microsoft Corporation", "16.0.14332"), ("VLC media player", "VideoLAN", "3.0.21"),
        ("NVIDIA Graphics Driver 566.36", "NVIDIA Corporation", "566.36"), ("Realtek Audio Driver", "Realtek Semiconductor Corp.", "6.0.9549.1"),
        ("Microsoft Visual C++ 2015-2022 Redistributable (x64)", "Microsoft Corporation", "14.40.33810.0"), ("Notepad++ (64-bit x64)", "Notepad++ Team", "8.7.4"),
        ("qBittorrent", "The qBittorrent project", "5.0.2"), ("OBS Studio", "OBS Project", "30.2.3"), ("Zoom Workplace", "Zoom Communications, Inc.", "6.2.11"),
        ("Epic Games Launcher", "Epic Games, Inc.", "1.3.128.0"), ("Python 3.12.8 (64-bit)", "Python Software Foundation", "3.12.8150.0"), ("Paint.NET", "dotPDN LLC", "5.1.2"))
APPS32 = ("Steam", "Epic Games Launcher")                  # 32-битные программы Windows записывает отдельно
MUST = ("Google Chrome", "Mozilla Firefox (x64 en-US)", "7-Zip 24.08 (x64)", "Steam", "Microsoft Office LTSC 2021 - en-us", "VLC media player", "NVIDIA Graphics Driver 566.36", "Realtek Audio Driver")      # их следы есть и в других местах


def _apps():
    rest = [x for x in APPS if x[0] not in MUST]
    return [x for x in APPS if x[0] in MUST] + _own(17).sample(rest, 5)


def _product4():
    """Большая запись о ключе Windows: строки лежат на своих местах."""
    b = bytearray(1272)
    b[0:8] = b"\xf8\4\0\0\4\0\0\0"
    for at, s in ((8, HW["product"].replace("-", "-0")), (0x88, str(uuid.UUID(bytes=_own(2).randbytes(16), version=4))), (0x118, "Professional"), (0x3F8, "Retail"), (0x478, "Retail")):
        t = s.encode("utf-16le")
        b[at:at + len(t)] = t
    b[0x328:0x337] = _own(18).randbytes(15)
    return bytes(b)


SERVICES = """AppIDSvc Appinfo AudioEndpointBuilder Audiosrv AxInstSV BFE BITS BrokerInfrastructure BthAvctpSvc bthserv CDPSvc CertPropSvc ClipSVC COMSysApp CoreMessagingRegistrar CryptSvc DcomLaunch
defragsvc DeviceInstall Dhcp DiagTrack DispBrokerDesktopSvc Dnscache DoSvc dot3svc DPS EapHost EFS EventLog EventSystem fdPHost FDResPub FontCache gpsvc hidserv IKEEXT InstallService iphlpsvc KeyIso
KtmRm LanmanServer LanmanWorkstation lfsvc LicenseManager lltdsvc lmhosts LSM MapsBroker mpssvc MSDTC msiserver NcbService Netlogon Netman netprofm NlaSvc nsi PcaSvc PlugPlay PolicyAgent Power PrintNotify
ProfSvc RasAuto RasMan RemoteRegistry RpcEptMapper RpcLocator RpcSs SamSs SCardSvr Schedule seclogon SecurityHealthService SENS SharedAccess ShellHWDetection Spooler sppsvc SSDPSRV StateRepository StiSvc StorSvc
SysMain SystemEventsBroker TapiSrv TermService Themes TimeBrokerSvc TokenBroker TrkWks TrustedInstaller UmRdpService upnphost UserManager UsoSvc VaultSvc vds VSS W32Time wbengine Wcmsvc WdiServiceHost WebClient
Wecsvc WerSvc WinDefend WinHttpAutoProxySvc Winmgmt WinRM WlanSvc wmiApSrv WpnService wscsvc WSearch wuauserv ACPI AFD atapi Beep cdrom CLFS disk FltMgr fvevol HDAudBus HidUsb HTTP i8042prt intelppm kbdclass
kbdhid KSecDD mouclass mouhid mountmgr mrxsmb msisadrv MsRPC NDIS NetBT Npfs Ntfs Null partmgr pci rdbss srv2 storahci swenum Tcpip tdx usbehci usbhub USBSTOR USBXHCI vdrvroot volmgr volsnap volume WdFilter Wdf01000 WUDFRd""".split()


def _own(n):
    """Случай, который у этого ПК всегда один и тот же, а у других ScanHub другой."""
    return random.Random(_H + bytes((n,)))


def _hw():
    """Один цельный ПК: процессор, плата, видеокарта, диск и сеть подходят друг другу и тому, что отвечает процессор эмулятора."""
    r = _own(4)
    maker, board, bios, date = r.choice((("ASUSTeK COMPUTER INC.", "B85M-G", "3602", "03/26/2018"), ("Gigabyte Technology Co., Ltd.", "H97-HD3", "F7", "05/30/2015"), ("ASUSTeK COMPUTER INC.", "H81M-K", "3602", "04/13/2018"),
                                         ("Gigabyte Technology Co., Ltd.", "B85M-D3H", "F15", "08/20/2015"), ("ASUSTeK COMPUTER INC.", "Z97-K", "2902", "03/31/2016"), ("ASRock", "H97 Pro4", "P2.10", "11/18/2015")))
    gpu, dev, vram, vbios = r.choice((("NVIDIA GeForce GTX 1060 6GB", "1C03", 6, "86.06.63.00.61"), ("NVIDIA GeForce GTX 1650", "1F82", 4, "90.17.29.00.45"), ("NVIDIA GeForce GTX 1660 SUPER", "21C4", 6, "90.16.42.00.C1"), ("NVIDIA GeForce RTX 2060", "1F08", 6, "90.06.3F.00.7B")))
    sub = {"A": "1458" if maker[0] == "G" else "1043"}["A"] if maker != "ASRock" else "1849"
    lpc = {"B8": ("8C50", "Intel(R) B85 LPC Controller"), "H9": ("8CC6", "Intel(R) H97 LPC Controller"), "H8": ("8C5C", "Intel(R) H81 LPC Controller"), "Z9": ("8CC4", "Intel(R) Z97 LPC Controller")}[board[:2]]
    disk, sn = _own(19).choice((("Samsung SSD 860 EVO 1TB", "S3Z8NB0K"), ("Samsung SSD 870 EVO 1TB", "S5Y2NX0R"), ("CT1000MX500SSD1", "2045E4C"), ("WDC WDS100T2B0A-00SM50", "20123B80")))
    if " " not in disk:
        disk = "Crucial " + disk
    net = f"192.168.{r.choice((0, 1, 31, 88))}."
    guid = lambda: str(uuid.UUID(bytes=r.randbytes(16), version=4))      # noqa: E731
    return {"maker": maker, "board": board, "bios": bios, "bios_date": date, "cpu": "Intel(R) Core(TM) i7-4790 CPU @ 3.60GHz", "gpu": gpu, "gpu_id": f"PCI\\VEN_10DE&DEV_{dev}&SUBSYS_{r.randrange(0x1000, 0x9999):04X}{sub}&REV_A1", "sub": sub, "lpc": lpc, "vram": vram, "vbios": vbios, "product": "00330-%05d-%05d-AA%03d" % (_own(20).randrange(80000, 81999), _own(21).randrange(99999), _own(22).randrange(999)),
            "net": "Realtek PCIe GbE Family Controller", "net_guid": "{" + guid().upper() + "}", "mac": (r.choice(("2C56DC", "1C872C", "305A3A", "74D435", "FCAA14")) + r.randbytes(3).hex()).upper(), "ram": 16384, "ip": net + str(r.randrange(20, 199)), "gate": net + "1",
            "disk": disk, "serial": sn + "".join(r.choices("0123456789ABCDEFGHJKLMNPRSTVWXYZ", k=7)), "volume": r.randrange(1 << 29, 1 << 32), "free": r.randrange(180, 520), "tail": f"{r.randrange(1 << 24, 1 << 32):x}",
            "board_serial": "".join(r.choices("0123456789", k=15)), "uuid": r.randbytes(16).hex(), "video_guid": guid().upper(), "usb_serial": r.randbytes(12).hex().upper()}


HW = _hw()


def face_zone(now=None):
    """Восточное время США: (минут от Гринвича, 1 зимнее или 2 летнее)."""
    t = time.gmtime((time.time() if now is None else now) - 5 * 3600)      # по зимнему времени: перевод в 2:00 весной и в 1:00 осенью
    first = lambda m: (6 - datetime.date(t.tm_year, m, 1).weekday()) % 7 + 1      # noqa: E731
    return (240, 2) if (3, first(3) + 7, 2) <= (t.tm_mon, t.tm_mday, t.tm_hour) < (11, first(11), 1) else (300, 1)


def face():
    """Как поддельный ПК выглядит в этот раз: процессы, окна, внешний адрес, набираемый текст. Каждый прогон новый: по постоянным значениям в открытом коде его узнали бы."""
    r = random.Random()
    svc = "services.exe"
    rows = [("", None, 0), ("System", "", 0), ("Registry", "System", 0), ("smss.exe", "System", 0), ("csrss.exe", "smss.exe", 0), ("wininit.exe", "smss.exe", 0), ("csrss.exe", "smss.exe", 1), ("winlogon.exe", "smss.exe", 1),
            (svc, "wininit.exe", 0), ("lsass.exe", "wininit.exe", 0), ("svchost.exe", svc, 0), ("fontdrvhost.exe", "winlogon.exe", 1), ("fontdrvhost.exe", "wininit.exe", 0), ("dwm.exe", "winlogon.exe", 1)]
    rows += [("svchost.exe", svc, 0)] * r.randrange(38, 60)
    rows += [("Memory Compression", "System", 0), ("spoolsv.exe", svc, 0), ("NVDisplay.Container.exe", svc, 0), ("MsMpEng.exe", svc, 0), ("RtkAudUService64.exe", svc, 0), ("SearchIndexer.exe", svc, 0), ("NisSrv.exe", svc, 0),
             ("sihost.exe", "svchost.exe", 1), ("svchost.exe", svc, 1), ("svchost.exe", svc, 1), ("taskhostw.exe", "svchost.exe", 1), ("explorer.exe", "userinit.exe", 1), ("ctfmon.exe", "svchost.exe", 1), ("StartMenuExperienceHost.exe", "svchost.exe", 1),
             ("SearchHost.exe", "svchost.exe", 1), ("RuntimeBroker.exe", "svchost.exe", 1), ("RuntimeBroker.exe", "svchost.exe", 1), ("RuntimeBroker.exe", "svchost.exe", 1), ("dllhost.exe", "svchost.exe", 1), ("TextInputHost.exe", "svchost.exe", 1),
             ("ShellExperienceHost.exe", "svchost.exe", 1), ("SecurityHealthSystray.exe", "explorer.exe", 1), ("SecurityHealthService.exe", svc, 0), ("OneDrive.exe", "explorer.exe", 1), ("audiodg.exe", "svchost.exe", 0)]
    user = [("steam.exe", "explorer.exe", 1), ("steamwebhelper.exe", "steam.exe", 1), ("Telegram.exe", "explorer.exe", 1), ("Spotify.exe", "explorer.exe", 1)]
    rows += [x for x in user if x[0].startswith(("steam", "Telegram")) or r.random() < 0.7]
    rows += [("Discord.exe", "explorer.exe", 1)] + [("Discord.exe", "Discord.exe", 1)] * r.randrange(3, 6) if r.random() < 0.7 else []
    rows.insert(-1, ("NVIDIA Overlay.exe", "explorer.exe", 1))
    rows += [("chrome.exe", "explorer.exe", 1)] + [("chrome.exe", "chrome.exe", 1)] * r.randrange(5, 14) + [("WINWORD.EXE", "explorer.exe", 1)] * (r.random() < 0.6)
    pid, first, out = 0, {"": 0, None: 0, "userinit.exe": 0}, []
    for i, (name, parent, s) in enumerate(rows):
        pid = 0 if i == 0 else 4 if i == 1 else r.randrange(25, 45) * 4 if i == 2 else pid + r.randrange(1, 40) * 4 + (300 if i == 3 else 0)
        if name == "explorer.exe":                         # его запустила программа входа и сразу закрылась: её номер чуть меньше
            first["userinit.exe"] = pid + (4 if pid == 4092 else 0)
            pid += 24
        if pid == 4096:
            pid += 4
        up = first.get(parent, 4)
        first.setdefault(name, pid)
        # 24H2 и «служебные» программы своего сеанса обычной программе открыть не дают
        locked = s == 0 or name in ("csrss.exe", "winlogon.exe", "dwm.exe", "fontdrvhost.exe")
        out.append([name, pid, up, s, {"System": 190, "": 8, "explorer.exe": 92, "chrome.exe": 31}.get(name, r.randrange(3, 26)), {"": 0, "System": 1}.get(name) or (0 if i == 0 else r.randrange(4, 260)), int(locked)])
    shell = first["explorer.exe"]
    names = {n: p for n, p, *_ in reversed(out)}
    h = lambda: r.randrange(0x80, 0x7FFF) * 2 | r.randrange(1, 40) << 16      # noqa: E731
    wins = [[h(), "Shell_TrayWnd", "", shell], [0x10000 | r.randrange(0x40, 0x100) * 2, "Progman", "Program Manager", shell], [h(), "Chrome_WidgetWin_1", r.choice(("YouTube - Google Chrome", "Gmail - Google Chrome", "New Tab - Google Chrome", "Amazon.com - Google Chrome")), names["chrome.exe"]],
            [h(), "Qt51517QWindowIcon", "Telegram", names["Telegram.exe"]], [h(), "SDL_app", "Steam", names["steam.exe"]], [h(), "CabinetWClass", "Downloads - File Explorer", shell], [h(), "IME", "Default IME", shell], [h(), "MSCTFIME UI", "MSCTFIME UI", shell],
            [h(), "tooltips_class32", "", shell], [h(), "WorkerW", "", shell], [h(), "NVIDIA GeForce Overlay", "NVIDIA GeForce Overlay", names["NVIDIA Overlay.exe"]], [h(), "OneDriveReactNativeWin32WindowClass", "OneDrive", names["OneDrive.exe"]]]
    if "Discord.exe" in names:
        wins.append([h(), "Chrome_WidgetWin_1", "Friends - Discord", names["Discord.exe"]])
    if "WINWORD.EXE" in names:
        wins.append([h(), "OpusApp", "Document1 - Word", names["WINWORD.EXE"]])
    word = "".join(r.choice("BCDFGHKLMNPRSTVZ") + r.choice("AEIOU") for _ in range(4)) + str(r.randrange(10, 99)) + "".join(r.choice("BCDFGHKLMNPRSTVZ") + r.choice("AEIOU") for _ in range(2))
    bias, season = face_zone()
    return {"hw": HW, "procs": out, "wins": wins, "shell_pid": shell, "typed": word, "ip": f"{r.choice((66, 68, 71, 72, 73, 75, 98))}.{r.randrange(16, 240)}.{r.randrange(1, 254)}.{r.randrange(2, 250)}", "bias": bias, "season": season,
            "user": USER, "home": HOME, "pc": PCNAME}


def _hardware(h):
    """«Железо» обычного домашнего ПК."""
    d = r"DESCRIPTION\System"
    for name, val in (("SystemManufacturer", HW["maker"]), ("SystemProductName", HW["board"]), ("SystemFamily", "To be filled by O.E.M."), ("BIOSVendor", "American Megatrends Inc."),
                      ("BIOSVersion", HW["bios"]), ("BIOSReleaseDate", HW["bios_date"]), ("BaseBoardManufacturer", HW["maker"]), ("BaseBoardProduct", HW["board"])):
        _put(h, d + r"\BIOS", name, val)
    _put(h, d, "Identifier", "AT/AT COMPATIBLE")
    _put(h, d, "SystemBiosVersion", ["ALASKA - 1072009", HW["bios"], "American Megatrends - 4028D"], winreg.REG_MULTI_SZ)
    _put(h, d, "VideoBiosVersion", ["Version " + HW["vbios"]], winreg.REG_MULTI_SZ)
    for i in range(8):
        k = d + rf"\CentralProcessor\{i}"
        for name, val in (("ProcessorNameString", HW["cpu"]), ("VendorIdentifier", "GenuineIntel"), ("Identifier", "Intel64 Family 6 Model 60 Stepping 3")):
            _put(h, k, name, val)
        _put(h, k, "~MHz", 3592, winreg.REG_DWORD)
    scsi = r"DEVICEMAP\Scsi\Scsi Port 0"
    _put(h, scsi, "Driver", "storahci")
    for k, v in (("Identifier", HW["disk"]), ("SerialNumber", HW["serial"]), ("Type", "DiskPeripheral")):
        _put(h, scsi + r"\Scsi Bus 0\Target Id 0\Logical Unit Id 0", k, v)
    for k, v in (("Identifier", "HL-DT-ST DVDRAM GH24NSC0"), ("Type", "CdRomPeripheral")):
        _put(h, scsi + r"\Scsi Bus 1\Target Id 0\Logical Unit Id 0", k, v)
    for t in ("DSDT", "FADT", "FACS", "RSDT", "SSDT"):
        _put(h, rf"ACPI\{t}\ALASKA\A_M_I___\01072009")
    _put(h, r"DEVICEMAP\VIDEO", r"\Device\Video0", r"\Registry\Machine\System\CurrentControlSet\Control\Video\{%s}\0000" % HW["video_guid"])


def _user(h):
    _copy(winreg.HKEY_USERS, r".DEFAULT\Control Panel", h, "Control Panel", 2)
    for name in ("TEMP", "TMP"):
        _put(h, "Environment", name, r"%USERPROFILE%\AppData\Local\Temp", winreg.REG_EXPAND_SZ)
    cv = "Software\\Microsoft\\Windows\\CurrentVersion\\"
    for name, val in (("AppData", r"AppData\Roaming"), ("Local AppData", r"AppData\Local"), ("Desktop", "Desktop"), ("Personal", "Documents"),
                      ("Startup", r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"), ("My Pictures", "Pictures"),
                      ("Programs", r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs"), ("Cache", r"AppData\Local\Microsoft\Windows\INetCache"),
                      ("Cookies", r"AppData\Local\Microsoft\Windows\INetCookies"), ("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads")):
        _put(h, cv + r"Explorer\User Shell Folders", name, "%USERPROFILE%\\" + val, winreg.REG_EXPAND_SZ)
        _put(h, cv + r"Explorer\Shell Folders", name, HOME + "\\" + val)
    for k in ("Run", "RunOnce", "Policies", "Uninstall", r"Explorer\RunMRU"):
        _put(h, cv + k)
    # часть вымогателей и воров молча выходит на ПК с русским языком: показываем им английский
    for name, val in (("Locale", "00000409"), ("LocaleName", "en-US"), ("sLanguage", "ENU"), ("sCountry", "United States"), ("iCountry", "1")):
        _put(h, r"Control Panel\International", name, val)
    _put(h, r"Keyboard Layout\Preload", "1", "00000409")
    _put(h, cv + "Internet Settings", "ProxyEnable", 0, winreg.REG_DWORD)
    # следы обычной жизни: на «пустом» ПК осторожный вредонос не работает
    r = _own(5)
    names = [f"{a}_{r.randrange(2, 99)}.{e}" for a in ("Report", "Invoice", "Family", "Lecture", "Budget", "Contract", "Photo", "Notes") for e in r.sample(("docx", "pdf", "jpg", "xlsx", "txt", "png"), 3)]
    for i, name in enumerate(names):
        ext = "." + name.rsplit(".", 1)[1]
        for k, n in (("", i), ("\\" + ext, sum(x.endswith(ext) for x in names[:i]))):
            _put(h, cv + "Explorer\\RecentDocs" + k, str(n), (name + "\0").encode("utf-16le") + b"\0\0", winreg.REG_BINARY)
            _put(h, cv + "Explorer\\RecentDocs" + k, "MRUListEx", b"".join(x.to_bytes(4, "little") for x in range(n, -1, -1)) + b"\xff\xff\xff\xff", winreg.REG_BINARY)
    for i, site in enumerate(r.sample(("youtube.com", "google.com", "amazon.com", "reddit.com", "wikipedia.org", "netflix.com", "github.com", "ebay.com", "weather.com", "twitch.tv"), 7)):
        _put(h, r"Software\Microsoft\Internet Explorer\TypedURLs", f"url{i + 1}", f"https://www.{site}/")
    for i, (c, name) in enumerate((("notepad\\1", "a"), ("cmd\\1", "b"), ("regedit\\1", "c"), ("ncpa.cpl\\1", "d"))):
        _put(h, cv + r"Explorer\RunMRU", name, c)
    _put(h, cv + r"Explorer\RunMRU", "MRUList", "".join(r.sample("abcd", 4)))
    rot = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")
    for g in ("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}"):
        for x in ("Chrome", "Microsoft.Office.WINWORD.EXE.15", r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe", r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\cmd.exe", "Microsoft.Windows.Explorer", "Valve.Steam.Client", "MSEdge", "Telegram.TelegramDesktop",
                  r"{6D809377-6AF0-444B-8957-A3773F02200E}\7-Zip\7zFM.exe", "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"):
            _put(h, cv + rf"Explorer\UserAssist\{g}\Count", x.translate(rot), struct.pack("<4I", 0, r.randrange(3, 300), r.randrange(5, 400), r.randrange(10 ** 5, 10 ** 8)) + struct.pack("<10f", *[-1.0] * 10) + bytes(4) + struct.pack("<QI", int((time.time() + 11644473600 - r.randrange(3600, 86400 * 20)) * 1e7), 0), winreg.REG_BINARY)
    for x in ("{" + str(uuid.UUID(bytes=r.randbytes(16), version=4)) + "}", "E", "D"):
        _put(h, cv + "Explorer\\MountPoints2\\" + x)
    _put(h, cv + "Run", "OneDrive", f'"{HOME}\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" /background')
    _put(h, cv + "Run", "Steam", r'"C:\Program Files (x86)\Steam\steam.exe" -silent')
    _put(h, r"Control Panel\Desktop", "Wallpaper", HOME + r"\Pictures\wallpaper.jpg")
    for k in (r"Software\Google\Chrome\BLBeacon", r"Software\Valve\Steam", r"Software\7-Zip", r"Software\Telegram Desktop", r"Software\Mozilla\Firefox", r"Software\VideoLAN\VLC", r"Software\NVIDIA Corporation\Global", r"Software\Realtek\Audio",
              r"Software\Microsoft\Office\16.0\Word\File MRU", r"Software\Microsoft\Office\16.0\Excel\File MRU", r"Software\Microsoft\Edge\BLBeacon", r"Software\Microsoft\OneDrive", r"Software\Microsoft\Notepad", r"Software\Classes\Local Settings\MuiCache",
              ):
        _put(h, k)
    for k, exe in (("tg", r"\AppData\Roaming\Telegram Desktop\Telegram.exe"), ("discord", r"\AppData\Local\Discord\app-1.0.9175\Discord.exe")):
        _put(h, "Software\\Classes\\" + k, "", f"URL:{k}")
        _put(h, "Software\\Classes\\" + k, "URL Protocol", "")
        _put(h, "Software\\Classes\\" + k + r"\shell\open\command", "", f'"{HOME}{exe}" -- "%1"')
    for i, name in enumerate(x for x in names if x.endswith("docx")):
        _put(h, r"Software\Microsoft\Office\16.0\Word\File MRU", f"Item {i + 1}", f"[F00000000][T{int((time.time() + 11644473600 - r.randrange(86400, 86400 * 60)) * 1e7):016X}][O00000000]*{HOME}\\Documents\\{name}")


def template(base, emit=lambda s: None):
    """Реестр поддельного ПК: собирается один раз (секунды), потом переиспользуется. Возвращает папку."""
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", 0, READ64) as k:
        build = winreg.QueryValueEx(k, "CurrentBuildNumber")[0]
        try:
            build += f".{winreg.QueryValueEx(k, 'UBR')[0]}"
        except OSError:
            pass
    dst = os.path.join(base, f"registry_{VERSION}_{build}_{_H[:3].hex()}{face_zone()[1]}")
    if os.path.exists(os.path.join(dst, "ready")):
        return dst
    emit("Готовлю поддельный компьютер (один раз)…")
    final, dst = dst, f"{dst}_{os.getpid()}_{time.time_ns()}"
    for old in os.listdir(base) if os.path.isdir(base) else ():
        if old.startswith("registry_") and time.time() - os.path.getmtime(os.path.join(base, old)) > 600:
            shutil.rmtree(os.path.join(base, old), ignore_errors=True)
    os.makedirs(dst, exist_ok=True)
    for name, fill in (("SOFTWARE", _software), ("SYSTEM", _system), ("NTUSER.DAT", _user), ("HARDWARE", _hardware)):
        h = _hive(os.path.join(dst, name))
        try:
            fill(h)
            ctypes.WinDLL("advapi32").RegFlushKey(wintypes.HANDLE(h))
        finally:
            winreg.CloseKey(h)
    # Windows отпускает файлы реестра не сразу: собираем в отдельной папке и ставим на место готовое
    for i in range(40):
        try:
            tmp = dst + "_c"
            shutil.rmtree(tmp, ignore_errors=True)
            shutil.copytree(dst, tmp)
            open(os.path.join(tmp, "ready"), "w").close()
            if not os.path.exists(os.path.join(final, "ready")):
                os.replace(tmp, final)
            break
        except (OSError, shutil.Error):
            if os.path.exists(os.path.join(final, "ready")):
                break
            if i == 39:
                raise OSError("Windows не отпустила файлы поддельного ПК")
            time.sleep(0.25)
    shutil.rmtree(dst, ignore_errors=True)
    shutil.rmtree(dst + "_c", ignore_errors=True)
    return final


# ------------------------------------------------------------------ файлы и приманки

FOLDERS = ("windows/temp", "windows/systemtemp", "windows/tasks", "windows/prefetch", "program files/common files", "program files (x86)/common files",
           "program files/google/chrome/application", "programdata/microsoft/windows/start menu/programs/startup", "users/public/desktop",
           "users/public/documents", "users/default")
HOME_FOLDERS = ("desktop", "documents", "downloads", "pictures", "music", "videos", "appdata/locallow", "appdata/local/temp",
                "appdata/local/microsoft/windows/inetcache", "appdata/local/microsoft/windows/inetcookies",
                "appdata/roaming/microsoft/windows/start menu/programs/startup", "appdata/roaming/microsoft/windows/recent")
_WORDS = ("договор", "отчёт", "аренда", "смета", "семья", "проект", "оплата", "meeting", "report", "budget", "notes", "photo", "лекция", "план", "ремонт")


def _base_file(rnd, *tables):
    """Настоящая база SQLite с выдуманными записями: пустышку вор распознаёт и уходит."""
    try:
        import sqlite3
        db = sqlite3.connect(":memory:")
        for sql, rows in tables:
            db.execute(sql)
            t, n = sql.split()[2], sql.count(",") + 1
            db.executemany(f"INSERT INTO {t} VALUES ({','.join('?' * n)})", rows)
        db.commit()
        return db.serialize()
    except (ImportError, AttributeError):
        return b"SQLite format 3\0" + bytes((0x10, 0, 1, 1, 0, 64, 32, 32)) + bytes(4072)


def _secret(home, rnd):
    """Приманки «секреты»: пустышки, похожие на хранилища паролей. {группа: [(путь, содержимое)]}"""
    who = USER.lower() + str(rnd.randrange(10, 99)) + "@example.com"
    sites = ["https://accounts.google.com/", "https://www.facebook.com/", "https://store.steampowered.com/", "https://github.com/"]

    def sealed():
        return b"v10" + rnd.randbytes(44)
    logins = _base_file(rnd, ("CREATE TABLE logins (origin_url TEXT, action_url TEXT, username_element TEXT, username_value TEXT, password_element TEXT, password_value BLOB, "
                              "signon_realm TEXT, date_created INTEGER, times_used INTEGER, date_last_used INTEGER)",
                              [(s, s + "login", "email", who, "password", sealed(), s, 13370000000000000 + i, 9 + i, 13380000000000000 + i) for i, s in enumerate(sites)]))
    cards = _base_file(rnd, ("CREATE TABLE autofill (name TEXT, value TEXT, count INTEGER)", [("email", who, 12)]),
                       ("CREATE TABLE credit_cards (guid TEXT, name_on_card TEXT, expiration_month INTEGER, expiration_year INTEGER, card_number_encrypted BLOB)", []))
    cookies = _base_file(rnd, ("CREATE TABLE cookies (creation_utc INTEGER, host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER)",
                               [(13370000000000000 + i, "." + s.split("/")[2], "sid", "", sealed(), "/", 13450000000000000, 1, 1) for i, s in enumerate(sites)]))
    fox = _base_file(rnd, ("CREATE TABLE moz_cookies (id INTEGER, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER)",
                           [(i, "sid", rnd.randbytes(12).hex(), "." + s.split("/")[2], "/", 1900000000) for i, s in enumerate(sites)]))
    keys = _base_file(rnd, ("CREATE TABLE metaData (id TEXT, item1 BLOB, item2 BLOB)", [("password", rnd.randbytes(20), rnd.randbytes(48))]))
    chrome, edge = "appdata/local/google/chrome/user data", "appdata/local/microsoft/edge/user data"
    state = b'{"os_crypt":{"encrypted_key":"RFBBUEkBAAAA0Iyd3wEV0RGMegDAT8KX6w=="},"profile":{"last_used":"Default"}}'
    ff = "appdata/roaming/mozilla/firefox/profiles/x7k2m9qd.default-release"
    out = {"aux": [], "browser": [], "wallet": [], "messenger": [], "keys": []}
    for b in (chrome, edge):
        out["aux"] += [(b + "/local state", state)]        # это настройки, их читают и честные программы
        out["browser"] += [(b + "/default/login data", logins), (b + "/default/web data", cards),
                           (b + "/default/network/cookies", cookies)]
    out["browser"] += [(ff + "/logins.json", b'{"nextId":3,"logins":[]}'), (ff + "/key4.db", keys), (ff + "/cookies.sqlite", fox)]
    out["wallet"] += [("appdata/roaming/bitcoin/wallet.dat", rnd.randbytes(4096)), ("appdata/roaming/electrum/wallets/default_wallet", rnd.randbytes(900)),
                      ("appdata/roaming/exodus/exodus.wallet/seed.seco", rnd.randbytes(700)),
                      (chrome + "/default/local extension settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log", rnd.randbytes(600))]
    out["messenger"] += [("appdata/roaming/telegram desktop/tdata/key_datas", b"TDF$" + rnd.randbytes(380)),
                         ("appdata/roaming/discord/local storage/leveldb/000005.ldb", rnd.randbytes(800))]
    out["keys"] += [(".ssh/id_rsa", b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + b"A" * 1200 + b"\n-----END OPENSSH PRIVATE KEY-----\n"),
                    (".aws/credentials", b"[default]\n"), ("appdata/roaming/filezilla/recentservers.xml", b"<FileZilla3/>")]
    return {g: [(home + "/" + p, d) for p, d in v] for g, v in out.items()}


def files(root):
    """Разложить папки и приманки в root/filesys/c. → {путь внутри поддельного ПК: (группа, содержимое)}"""
    rnd = random.Random()                             # имена и содержимое каждый раз новые: по ним движок не узнать
    fs = os.path.join(root, "filesys", "c")
    home = "users/" + USER.lower()
    for d in FOLDERS + tuple(home + "/" + x for x in HOME_FOLDERS):
        os.makedirs(os.path.join(fs, d), exist_ok=True)
    plan = {p: ("secret:" + g, d) for g, v in _secret(home, rnd).items() for p, d in v}

    def text(n):
        return " ".join(rnd.choice(_WORDS) for _ in range(n)).encode("utf-8")
    kinds = ((".docx", lambda: b"PK\x03\x04\x14\0\x06\0" + text(500)), (".xlsx", lambda: b"PK\x03\x04\x14\0\x06\0" + text(400)),
             (".pdf", lambda: b"%PDF-1.7\n" + text(600)), (".txt", lambda: text(300)), (".jpg", lambda: b"\xff\xd8\xff\xe0\0\x10JFIF\0" + text(900)),
             (".png", lambda: b"\x89PNG\r\n\x1a\n" + text(700)))
    for folder, exts in (("documents", (0, 1, 2, 3, 0, 1)), ("desktop", (0, 3, 2, 4)), ("pictures", (4, 4, 5, 4)), ("downloads", (2, 5))):
        for i in exts:
            name = f"{rnd.choice(('Договор', 'Report', 'Отчёт', 'Family', 'Смета', 'Notes', 'Scan', 'IMG'))}_{rnd.randrange(100, 9999)}{kinds[i][0]}"
            plan[f"{home}/{folder}/{name.lower()}"] = ("user", kinds[i][1]())
    # недавние файлы: на ПК, которым никто не пользуется, осторожный вирус молчит
    for p in [p for p, v in plan.items() if v[0] == "user"][:14]:
        plan[f"{home}/appdata/roaming/microsoft/windows/recent/{p.rsplit('/', 1)[1]}.lnk"] = ("aux", b"\x4c\0\0\0\1\x14\2\0" + b"\0" * 4 + b"\xc0" + b"\0" * 6 + b"\x46" + b"\0" * 56 + text(20))
    old = time.time() - 86400 * 40
    for p, (_, data) in plan.items():
        full = os.path.join(fs, p)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(data)
        t = old - rnd.randrange(86400 * 300)
        os.utime(full, (t, t))
    return {"c:\\" + p.replace("/", "\\"): v for p, v in plan.items()}


def catalog():
    """Файл каталога компонентов этой Windows (только чтение)."""
    d, found = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Registration"), []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\COM3", 0, READ64) as k:
            found.append(os.path.join(d, f"R{int.from_bytes(winreg.QueryValueEx(k, 'REGDBVersion')[0], 'little'):012x}.clb"))
    except (OSError, TypeError):
        pass
    try:
        found += sorted((os.path.join(d, x) for x in os.listdir(d) if x.lower().endswith(".clb")), reverse=True)
    except OSError:
        pass
    for f in found:
        try:
            with open(f, "rb") as h:
                if h.read(1) and os.path.getsize(f) < 20 << 20:
                    return f
        except OSError:
            continue
    return None


def mounts():
    w = os.environ.get("SystemRoot", r"C:\Windows")
    out = [(os.path.join(w, n), "c:/windows/" + n.lower(), "ro") for n in SYSTEM_DIRS + SYSTEM_FILES if os.path.exists(os.path.join(w, n))]
    for v, g in (("ProgramW6432", "c:/program files/dotnet"), ("ProgramFiles(x86)", "c:/program files (x86)/dotnet")):       # нужен программам на новом .NET
        d = os.path.join(os.environ.get(v) or "?", "dotnet")
        if os.path.isdir(d):
            out.append((d, g, "ro"))
    for v, g in (("CommonProgramW6432", "c:/program files/common files/system/ado"), ("CommonProgramFiles(x86)", "c:/program files (x86)/common files/system/ado")):      # ADODB.Stream: им скрипты пишут скачанное на диск
        d = os.path.join(os.environ.get(v) or "?", "System", "ado")
        if os.path.isdir(d):
            out.append((d, g, "ro"))
    return out


def host_path(root, guest):
    """Путь внутри поддельного ПК → файл на диске в папке прогона (или None, если он не в ней)."""
    g = guest.replace("/", "\\").lower()
    if not g.startswith("c:\\") or ".." in g:
        return None
    base = os.path.realpath(os.path.join(root, "filesys", "c"))
    p = os.path.realpath(os.path.join(base, g[3:]))
    return p if os.path.normcase(p).startswith(os.path.normcase(base) + os.sep) else None
