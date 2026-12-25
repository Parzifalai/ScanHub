"""Поддельный компьютер для «Полигона»: свой реестр, папки и приманки.

Файл, который проверяем, должен думать, что попал на обычный домашний ПК. Настоящие здесь только системные библиотеки Windows,
и они подключены «только чтение». Из реестра берутся лишь технические ветки: ни программ владельца, ни его имени в копии нет.
Права администратора не нужны: файлы реестра создаёт RegLoadAppKey.
"""
import ctypes
import hashlib
import os
import random
import uuid
import shutil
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
SID = "S-1-5-21-1004336348-1177238915-682003330-1001"
READ64 = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
VERSION = 9                                       # поменялось содержимое реестра — собрать заново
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
        for name, val in (("RegisteredOwner", USER), ("RegisteredOrganization", ""), ("ProductId", "00330-80000-00000-AA512")):
            _put(h, d + nt, name, val)
        _put(h, d + nt, "DigitalProductId", b"\0" * 164, winreg.REG_BINARY)
        _put(h, d + nt, "DigitalProductId4", b"\0" * 1272, winreg.REG_BINARY)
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
        for name, who, ver in APPS:
            for k, v in (("DisplayName", name), ("Publisher", who), ("DisplayVersion", ver), ("UninstallString", rf"C:\Program Files\{name.split(' ')[0]}\uninstall.exe")):
                _put(h, d + cv + "\\Uninstall\\" + name, k, v)
        _put(h, d + r"Microsoft\Cryptography", "MachineGuid", str(uuid.UUID(bytes=_H[8:24], version=4)))
    pl = nt + r"\ProfileList"
    for name, val in (("ProfilesDirectory", r"%SystemDrive%\Users"), ("Default", r"%SystemDrive%\Users\Default"),
                      ("Public", r"%SystemDrive%\Users\Public"), ("ProgramData", r"%SystemDrive%\ProgramData")):
        _put(h, pl, name, val, winreg.REG_EXPAND_SZ)
    _put(h, pl + "\\" + SID, "ProfileImagePath", HOME, winreg.REG_EXPAND_SZ)
    _put(h, "Classes")
    for x in (".exe", ".txt", ".lnk", "exefile", "txtfile", r"CLSID\{00021401-0000-0000-C000-000000000046}", r"CLSID\{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}",
              r"CLSID\{4590F811-1D3A-11D0-891F-00AA004B2E24}", r"CLSID\{DC12A687-737F-11CF-884D-00AA004B2E24}"):
        _copy(lm, "SOFTWARE\\Classes\\" + x, h, "Classes\\" + x, 5)
    _com(h)


def _com(h):
    """Части Windows, которыми пользуются скрипты: язык скриптов, работа с файлами, запуск программ, загрузка из сети."""
    root = "SOFTWARE\\Classes\\"
    ids = set()
    for name in ("JScript", "VBScript", "JScript.Encode", "VBScript.Encode", "WScript.Shell", "WScript.Network", "Scripting.FileSystemObject", "Scripting.Dictionary",
                 "Shell.Application", "MSXML2.XMLHTTP", "MSXML2.XMLHTTP.6.0", "MSXML2.ServerXMLHTTP", "MSXML2.ServerXMLHTTP.6.0", "Microsoft.XMLHTTP", "WinHttp.WinHttpRequest.5.1",
                 "MSXML2.DOMDocument", "MSXML2.DOMDocument.6.0", "Microsoft.XMLDOM", "ADODB.Stream", "WbemScripting.SWbemLocator", "Schedule.Service", "htmlfile"):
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
    for x in ids:
        for d in ("", "WOW6432Node\\"):
            _copy(winreg.HKEY_LOCAL_MACHINE, root + d + "CLSID\\" + x, h, "Classes\\" + d + "CLSID\\" + x, 4)
    for x in (".js", ".jse", ".vbs", ".vbe", ".wsf", ".bat", ".cmd", ".ps1", "JSFile", "JSEFile", "VBSFile", "VBEFile", "WSFFile", "batfile", "cmdfile"):
        _copy(winreg.HKEY_LOCAL_MACHINE, root + x, h, "Classes\\" + x, 4)
    # новая библиотека JavaScript в эмуляторе закрывается сама, старая работает: эта настройка Windows возвращает старую
    _put(h, r"Policies\Microsoft\Internet Explorer\Main", "JScriptReplacement", 0, winreg.REG_DWORD)
    # библиотеки типов: без них WScript.Shell и FileSystemObject не отвечают на имена функций
    for x in ("{F935DC20-1CF0-11D0-ADB9-00C04FD58A0B}", "{420B2830-E718-11CF-893D-00A0C9054228}", "{50A7E9B0-70EF-11D1-B75A-00A0C90564FE}", "{00020430-0000-0000-C000-000000000046}"):
        _copy(winreg.HKEY_LOCAL_MACHINE, root + "TypeLib\\" + x, h, "Classes\\TypeLib\\" + x, 5)


def _system(h):
    c, d = "SYSTEM\\CurrentControlSet\\", "ControlSet001\\"
    sm = r"Control\Session Manager"
    for k, n in ((r"Control\Nls", 4), (sm, 0), (sm + r"\KnownDLLs", 0), (sm + r"\Memory Management", 0), (r"Control\ProductOptions", 0),
                 (r"Control\TimeZoneInformation", 0), (r"Control\Lsa", 0), (r"Control\Lsa\FipsAlgorithmPolicy", 0), (r"Control\SecurityProviders", 2),
                 (r"Control\Terminal Server", 0), (r"Control\Windows", 0), (r"Control\Keyboard Layouts", 1), (r"Control\Cryptography", 9),
                 (r"Control\FileSystem", 0), (r"Services\WinSock2", 5), (r"Services\Winsock", 4), (r"Services\crypt32", 1), (r"Control\NetworkProvider", 1), (r"Services\LanmanWorkstation\NetworkProvider", 0),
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
    # «железо» обычного ПК: виртуальной машины здесь не видно
    bios = r"Control\SystemInformation"
    for name, val in (("SystemManufacturer", "ASUSTeK COMPUTER INC."), ("SystemProductName", "TUF GAMING B550-PLUS"), ("BIOSVersion", "3405")):
        _put(h, d + bios, name, val)
    _put(h, d + r"Services\Disk\Enum", "0", r"SCSI\Disk&Ven_NVMe&Prod_Samsung_SSD_980\5&1a2b3c4d&0&000000")
    for s in ("WinDefend", "wuauserv", "VSS", "BITS", "EventLog"):
        _put(h, d + "Services\\" + s, "Start", 2, winreg.REG_DWORD)


APPS = (("Google Chrome", "Google LLC", "131.0.6778.205"), ("Mozilla Firefox (x64 ru)", "Mozilla", "133.0.3"), ("7-Zip 24.08 (x64)", "Igor Pavlov", "24.08"),
        ("Steam", "Valve Corporation", "2.10.91.91"), ("Microsoft Office LTSC 2021 - ru-ru", "Microsoft Corporation", "16.0.14332"), ("VLC media player", "VideoLAN", "3.0.21"),
        ("NVIDIA Graphics Driver 566.36", "NVIDIA Corporation", "566.36"), ("Realtek Audio Driver", "Realtek Semiconductor Corp.", "6.0.9549.1"),
        ("Microsoft Visual C++ 2015-2022 Redistributable (x64)", "Microsoft Corporation", "14.40.33810.0"), ("Notepad++ (64-bit x64)", "Notepad++ Team", "8.7.4"),
        ("qBittorrent", "The qBittorrent project", "5.0.2"), ("OBS Studio", "OBS Project", "30.2.3"), ("Zoom Workplace", "Zoom Communications, Inc.", "6.2.11"),
        ("Epic Games Launcher", "Epic Games, Inc.", "1.3.128.0"), ("Python 3.12.8 (64-bit)", "Python Software Foundation", "3.12.8150.0"), ("Paint.NET", "dotPDN LLC", "5.1.2"))


def _hardware(h):
    """«Железо» обычного домашнего ПК."""
    d = r"DESCRIPTION\System"
    for name, val in (("SystemManufacturer", "ASUSTeK COMPUTER INC."), ("SystemProductName", "TUF GAMING B550-PLUS"), ("SystemFamily", "To be filled by O.E.M."), ("BIOSVendor", "American Megatrends Inc."),
                      ("BIOSVersion", "3405"), ("BIOSReleaseDate", "12/13/2023"), ("BaseBoardManufacturer", "ASUSTeK COMPUTER INC."), ("BaseBoardProduct", "TUF GAMING B550-PLUS")):
        _put(h, d + r"\BIOS", name, val)
    _put(h, d, "Identifier", "AT/AT COMPATIBLE")
    for name in ("SystemBiosVersion", "VideoBiosVersion"):
        _put(h, d, name, ["ALASKA - 1072009", "3405", "American Megatrends - 50011"], winreg.REG_MULTI_SZ)
    for i in range(8):
        k = d + rf"\CentralProcessor\{i}"
        for name, val in (("ProcessorNameString", "Intel(R) Core(TM) i7-4790 CPU @ 3.60GHz"), ("VendorIdentifier", "GenuineIntel"), ("Identifier", "Intel64 Family 6 Model 60 Stepping 3")):
            _put(h, k, name, val)
        _put(h, k, "~MHz", 3592, winreg.REG_DWORD)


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
    for i, name in enumerate(("Договор.docx", "photo_2024.jpg", "setup.exe", "music.mp3", "Курсовая.docx", "invoice.pdf")):
        _put(h, cv + r"Explorer\RecentDocs", str(i), (name + "\0").encode("utf-16le"), winreg.REG_BINARY)


def template(base, emit=lambda s: None):
    """Реестр поддельного ПК: собирается один раз (секунды), потом переиспользуется. Возвращает папку."""
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", 0, READ64) as k:
        build = winreg.QueryValueEx(k, "CurrentBuildNumber")[0]
        try:
            build += f".{winreg.QueryValueEx(k, 'UBR')[0]}"
        except OSError:
            pass
    dst = os.path.join(base, f"registry_{VERSION}_{build}_{_H[:3].hex()}")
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


def mounts():
    w = os.environ.get("SystemRoot", r"C:\Windows")
    out = [(os.path.join(w, n), "c:/windows/" + n.lower(), "ro") for n in SYSTEM_DIRS + SYSTEM_FILES if os.path.exists(os.path.join(w, n))]
    for v, g in (("ProgramW6432", "c:/program files/dotnet"), ("ProgramFiles(x86)", "c:/program files (x86)/dotnet")):       # нужен программам на новом .NET
        d = os.path.join(os.environ.get(v) or "?", "dotnet")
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
