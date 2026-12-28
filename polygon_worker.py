"""Наблюдатель «Полигона»: запускает программу внутри эмулятора и записывает её поступки.

Работает отдельным процессом с урезанными правами (их даёт polygon.py). Сам файл Windows не запускает: процессор и ядро Windows
изображает Sogen, настоящие только системные библиотеки. Здесь нет выводов — только запись; оценивает polygon.py,
который этому отчёту не доверяет.
Запуск: python -I polygon_worker.py задание.json
"""
import base64
import collections
import ctypes
import itertools
import json
import os
import random
import re
import socket
import struct
import sys
import threading
import time
import zlib

MAX_EVENTS = 6000
MAX_DUMP = 24 << 20                              # один снимок памяти
MAX_DUMPS = 64 << 20                             # всего снимков
XOR = bytes(b ^ 0xA5 for b in range(256))        # снимки кладём «перевёрнутыми», чтобы их не хватал антивирус
M64 = (1 << 64) - 1
SELF = {M64, 0xFFFFFFFF}
NEW_PROC, NEW_THREAD = 0x7F0000, 0x7F8000                  # выдуманные номера: чужие и «запущенные» процессы, их потоки
OK, DENIED, UNSUCCESSFUL, TOO_SMALL, INVALID = 0, 0xC0000022, 0xC0000001, 0xC0000004, 0xC000000D
EXEC = 0xF0
YES_RE = re.compile(r"^&?(?:ok|yes|next|install|continue|accept|i agree|agree|finish|run|start|open|ок|да|далее|установить|продолжить|принять|готово|открыть|запустить)\b", re.I)
CATALOG = 0x7D0000
DISK = 0x7E0000                                            # выдуманный номер открытого диска
MODULES = """ntoskrnl.exe hal.dll kd.dll mcupdate_GenuineIntel.dll CLFS.SYS tm.sys PSHED.dll BOOTVID.dll FLTMGR.SYS msrpc.sys ksecdd.sys clipsp.sys cmimcext.sys werkernel.sys ntosext.sys CI.dll cng.sys Wdf01000.sys WDFLDR.SYS
SgrmAgent.sys acpiex.sys WppRecorder.sys ACPI.sys WMILIB.SYS intelpep.sys WindowsTrustedRT.sys WindowsTrustedRTProxy.sys pcw.sys msisadrv.sys pci.sys vdrvroot.sys pdc.sys CEA.sys partmgr.sys spaceport.sys volmgr.sys volmgrx.sys
mountmgr.sys storahci.sys storport.sys EhStorClass.sys fileinfo.sys Wof.sys WdFilter.sys Ntfs.sys Fs_Rec.sys ndis.sys NETIO.SYS ksecpkg.sys tcpip.sys fwpkclnt.sys wfplwfs.sys fvevol.sys volume.sys volsnap.sys rdyboost.sys mup.sys iorate.sys
disk.sys CLASSPNP.SYS crashdmp.sys cdrom.sys filecrypt.sys tbs.sys Null.SYS Beep.SYS dxgkrnl.sys watchdog.sys BasicDisplay.sys BasicRender.sys Npfs.SYS Msfs.SYS CimFS.SYS tdx.sys TDI.SYS netbt.sys afunix.sys afd.sys vwififlt.sys pacer.sys
ndiscap.sys netbios.sys Vid.sys winhvr.sys rdbss.sys csc.sys nsiproxy.sys npsvctrig.sys mssmbios.sys gpuenergydrv.sys dfsc.sys fastfat.SYS bam.sys ahcache.sys CompositeBus.sys kdnic.sys umbus.sys nvlddmkm.sys USBXHCI.SYS ucx01000.sys TeeDriverW10x64.sys
usbehci.sys USBPORT.SYS HDAudBus.sys portcls.sys drmk.sys ks.sys rt640x64.sys serenum.sys wmiacpi.sys intelppm.sys UEFI.sys nvvad64v.sys ksthunk.sys NdisVirtualBus.sys swenum.sys rdpbus.sys nvhda64v.sys RTKVHD64.sys usbhub.sys USBD.SYS UsbHub3.sys
hidusb.sys HIDCLASS.SYS HIDPARSE.SYS mouhid.sys mouclass.sys kbdhid.sys kbdclass.sys usbccgp.sys win32k.sys win32kfull.sys win32kbase.sys dump_storport.sys dump_storahci.sys dump_dumpfve.sys dxgmms2.sys monitor.sys cdd.dll luafv.sys wcifs.sys cldflt.sys
storqosflt.sys lltdio.sys mslldp.sys rspndr.sys wanarp.sys msquic.sys HTTP.sys bowser.sys mpsdrv.sys mrxsmb.sys mrxsmb20.sys srvnet.sys srv2.sys Ndu.sys peauth.sys tcpipreg.sys condrv.sys WdNisDrv.sys""".split()


LOUD = {"mutex", "write_open", "open", "mkdir", "delete", "write", "rename", "device", "reg_del", "reg_probe", "sleep"}      # чем легко забить запись
NOISE = {"mutex", "mkdir", "device", "reg_probe", "sleep"}      # пустые поступки: их не больше 400 каждого вида
MAX_WRITE = 1 << 30                                        # больше за прогон на диск не пишем
SYSTEM_DLLS = ("ntdll.dll", "amsi.dll", "kernelbase.dll", "kernel32.dll")
KUSD = 0x7FFE0000                                          # страница Windows с часами
IDLE = {"NtQueryPerformanceCounter", "NtQuerySystemTime", "NtYieldExecution", "NtUserPeekMessage", "NtQuerySystemInformation", "NtDelayExecution", "NtUserGetAsyncKeyState", "NtUserGetCursorPos"}
PEB, IMAGE = 0x2F0000, 0x7FF5A0000000                      # как выглядит изнутри чужая программа
SERVICES = set("""appinfo audiosrv audioendpointbuilder bfe bits bthserv browser certpropsvc clipsvc cryptsvc dcomlaunch dhcp diagtrack dnscache dosvc dps eventlog
eventsystem fontcache gpsvc ikeext iphlpsvc keyiso lanmanserver lanmanworkstation lmhosts mpssvc msiserver netlogon netman netprofm nlasvc nsi pcasvc plugplay power
profsvc rasman remoteregistry rpceptmapper rpcss samss schedule seclogon securityhealthservice sens sharedaccess shellhwdetection spooler sppsvc ssdpsrv stisvc swprv
sysmain systemeventsbroker tapisrv termservice themes timebrokersvc tokenbroker trkwks trustedinstaller upnphost usosvc vaultsvc vss w32time wbengine wcmsvc wdnissvc
webclient wecsvc wersvc windefend winhttpautoproxysvc winmgmt winrm wlansvc wpnservice wsearch wscsvc wuauserv sense lsm tcpip http""".split())


STUB = b"MZ\x90\0\3\0\0\0\4\0\0\0\xff\xff".ljust(78, b"\0") + b"This program cannot be run in DOS mode.\r\r\n$".ljust(2400, b"\0")      # «скачанная программа»


def firmware(kind, num, hw):
    """Паспорт материнской платы, как у обычного ПК. Пустой или «виртуальный» выдаёт слежку."""
    def smb(typ, body, *words):
        smb.n += 1
        return struct.pack("<BBH", typ, 4 + len(body), smb.n) + body + (b"\0".join(x.encode() for x in words) or b"\0") + b"\0\0"[:2 if words else 1]
    smb.n = -1
    if kind == "RSMB":
        t = smb(0, bytes((1, 2)) + b"\0\xf0" + bytes((3, 127)) + b"\x80\x98\x8b\x3f\1\0\0\0\3\x0d\4\6\xff\xff", "American Megatrends Inc.", hw["bios"], hw["bios_date"])
        t += smb(1, bytes((1, 2, 3, 4)) + bytes.fromhex(hw["uuid"]) + bytes((6, 5, 6)), hw["maker"], hw["board"], "System Version", hw["board_serial"], "All", "To be filled by O.E.M.")
        t += smb(2, bytes((1, 2, 3, 4, 5, 10, 5, 3, 0, 10, 0)), hw["maker"], hw["board"], "Rev X.0x", hw["board_serial"], "To be filled by O.E.M.")
        t += smb(3, bytes((1, 3, 2, 3, 4, 3, 3, 3, 3, 0, 0, 0, 0, 0, 1, 0, 0)), "To be filled by O.E.M.", "To be filled by O.E.M.", "To be filled by O.E.M.", "To be filled by O.E.M.")
        for i in range(12):
            t += smb(8, bytes((1, 0, 2, 0x12, 0x10)), f"J{i}", f"USB{i}")
        for i in range(6):
            t += smb(9, bytes((1, 0xA5, 13, 3, 4, i, 0, 4, 1, 0, 0, 0, i * 8)), f"PCIEX{i}")
        for i, (kb, way, sram) in enumerate(((256, 7, 5), (1024, 7, 5), (8192, 9, 5))):
            t += smb(7, bytes((1, 0x80 + i, 1)) + struct.pack("<HHHH", kb, kb, 0x20, 0x20) + bytes((0, sram, 5, way)), f"CPU Internal L{i + 1}")
        cache = (smb.n - 2, smb.n - 1, smb.n)
        t += smb(4, bytes((1, 3, 0xC6, 2)) + b"\xc3\6\3\0\xff\xfb\xeb\xbf" + bytes((3, 0x8C)) + struct.pack("<HHH", 100, 4000, 3600) + bytes((0x41, 0x2D)) + struct.pack("<HHH", *cache) + b"\0\0\0\4\4\x08\xfc\0\xc6\0", "SOCKET 1150", "Intel(R) Corporation", hw["cpu"])
        t += smb(16, b"\3\3\3\0\0\0\2\xfe\xff\4\0")
        bank = smb.n
        for i in range(4):
            t += smb(17, struct.pack("<H", bank) + b"\xfe\xff\x40\0\x40\0" + (hw["ram"] // 2 if i % 2 else 0).to_bytes(2, "little") + bytes((9, 0, 1, 2, 0x18, 0x80, 0, 0x40, 6, 3, 4, 5, 6, 2)) + struct.pack("<IHHHH", 0, 1600, 1500, 1500, 1500), f"DIMM_{'AB'[i // 2]}{i % 2 + 1}", f"BANK {i}",
                     "Kingston", f"{zlib.crc32((hw['serial'] + str(i)).encode()):08X}", "9876543210", "KHX1600C10D3/8G")
        for typ in (19, 20, 20, 32, 13, 40, 41, 41, 26, 26, 27, 28, 29, 29, 127):
            t += smb(typ, bytes(12) if typ != 127 else b"")
        return struct.pack("<BBBBI", 0, 2, 7, 0, len(t)) + t
    names = [b"FACP", b"APIC", b"FPDT", b"SSDT", b"SSDT", b"MCFG", b"HPET", b"BGRT", b"SLIC", b"ASF!", b"DMAR", b"DSDT"]
    if kind == "list":
        return b"".join(names)
    name = num.to_bytes(4, "little")
    if name not in names:
        return b""
    body = b"\1" * 9 + b"\1" + b"PNP0000 PNP0C0C PNP0C0E PNP0C14 PNP0D80 PNP0C0A".ljust(220, b"\0")
    t = bytearray(name + struct.pack("<IBB", 36 + len(body), 6, 0) + b"ALASKA" + b"A M I   " + struct.pack("<I4sI", 0x1072009, b"AMI ", 0x10013) + body)
    t[9] = -sum(t) & 0xFF                                  # все байты таблицы вместе дают ноль
    return bytes(t)


REAL = ("microsoft.com", "windows.com", "windowsupdate.com", "msftconnecttest.com", "live.com", "office.com", "azureedge.net", "windows.net", "cloudfront.net", "akamaihd.net", "akamaiedge.net", "akamaized.net",
        "fastly.net", "amazonaws.com", "googleapis.com", "googleusercontent.com", "gstatic.com", "google.com", "digicert.com", "github.com", "githubusercontent.com", "trycloudflare.com", "workers.dev",
        "pages.dev", "discordapp.com", "discord.com", "telegram.org")


def odd_name(host):
    """Похоже ли имя сайта на набор случайных букв. Настоящие ПК на такой адрес ответа не получат."""
    host = host.lower().rstrip(".")
    if any(host == r or host.endswith("." + r) for r in REAL):      # у больших сетей случайные имена бывают и настоящие
        return False
    part = max(host.split(".")[:-1] or [host], key=len)
    if len(part) < 10 or part.startswith("xn--"):
        return False
    vowels, digits = sum(c in "aeiouy" for c in part), sum(c.isdigit() for c in part)
    run = max((len(x) for x in re.findall(r"[bcdfghjklmnpqrstvwxz]+", part)), default=0)
    turns = sum(a.isdigit() != b.isdigit() for a, b in zip(part, part[1:]))
    return "-" not in part and (run >= 5 or vowels / len(part) < 0.2 or turns >= 4 and digits < len(part)) or len(part) >= 28 and "-" not in part


_keep = []


def paths_in_cage(drives):
    """В полной клетке часть Windows не говорит программе полный путь к её же файлу: спросить букву диска клетке не дают.
    Эмулятору путь нужен, поэтому отвечаем за Windows сами. Прав это не добавляет: файл к этому моменту уже открыт."""
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.GetModuleHandleW.restype, k.GetModuleHandleW.argtypes = ctypes.c_void_p, [ctypes.c_wchar_p]
    k.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
    k.GetFileInformationByHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    base = k.GetModuleHandleW("sogen.pyd")
    if not base:
        return
    proto = ctypes.WINFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32)
    known = {int(s): d for s, d in drives}

    def u(a, n=4):
        return int.from_bytes(ctypes.string_at(a, n), "little")
    pe = base + u(base + 0x3C)
    rva = u(pe + 24 + 112 + 8) if u(pe + 24, 2) == 0x20B else 0
    if not rva:
        return
    d = base + rva
    while u(d + 12):
        names, cells, i = base + u(d), base + u(d + 16), 0
        while u(d) and (n := u(names + i * 8, 8)):
            if not n >> 63 and ctypes.string_at(base + n + 2) == b"GetFinalPathNameByHandleW":
                cell = ctypes.c_uint64.from_address(cells + i * 8)
                real = proto(cell.value)

                def answer(h, buf, size, flags, real=real):
                    r = real(h, buf, size, flags)
                    if r or flags & 7:
                        return r
                    text, info = ctypes.create_unicode_buffer(4096), (ctypes.c_uint32 * 13)()
                    if not 0 < real(h, ctypes.addressof(text), 4096, 0x4 | 0x8) < 4096 or not k.GetFileInformationByHandle(h, info) or info[7] not in known:
                        return 0
                    full = "\\\\?\\" + known[info[7]] + text.value
                    raw = full.encode("utf-16le", "surrogatepass")
                    n = len(raw) // 2
                    if not buf or size <= n:
                        return n + 1
                    ctypes.memmove(buf, raw + b"\0\0", len(raw) + 2)
                    return n
                f, old = proto(answer), ctypes.c_uint32()
                _keep.append(f)
                if k.VirtualProtect(ctypes.addressof(cell), 8, 4, ctypes.byref(old)):
                    cell.value = ctypes.cast(f, ctypes.c_void_p).value
                    k.VirtualProtect(ctypes.addressof(cell), 8, old.value, ctypes.byref(old))
            i += 1
        d += 20


WIN_NET = {"ws2_32.dll", "mswsock.dll", "wininet.dll", "winhttp.dll", "dnsapi.dll", "iphlpapi.dll", "rpcrt4.dll", "urlmon.dll", "webio.dll", "wldap32.dll", "rasapi32.dll", "rasman.dll", "crypt32.dll", "cryptnet.dll"}
# компоненты Windows, через которые программы делают важное в обход обычных функций (первые 4 байта кода)
COM = {"9f36870f": "планировщик заданий", "11f89045": "WMI"}

class Watch:
    def __init__(self, job):
        self.job, self.ev, self.seen, self.cnt = job, [], collections.Counter(), collections.Counter()
        self.ms, self.cyc, self.asked, self.sleeps = 0.0, 0, 0, 0
        self.h, self.pend, self.exec, self.mods, self.back = {}, {}, {}, [], {}
        self.dumps, self.dumped, self.t0, self.main = [], 0, time.time(), None
        self.asleep, self.timers, self.idle, self.work, self.again, self.ran = {}, {}, {}, {}, {}, 0      # кто до какого часа ждёт; таймеры; сколько команд уже учтено
        self.clips, self.pids, self.noise = [], {}, collections.Counter()
        self.payload, self.kids, self.fake_alloc, self.last_sys = {}, 0, 0x1F0000000, time.time()
        self.catalog = 0
        self.look, self.marks, self.tail = False, {}, b""
        self.near = {m[1].lower().rsplit("/", 1)[-1] for m in job["mounts"] if "/downloads/" in m[1].lower()}
        self.wrote_to, self.disk, self.svc, self.stopped, self.kid = set(), 0, {}, set(), {}
        self.net_left, self.code, self.skip_calls = {}, {}, set(job.get("skip", ()))
        self.decoys = set(job["decoys"])
        # человек за клавиатурой: очередь нажатий для перехватчика, куда вернуться, кнопки окон, где курсор
        f = self.face = job["face"]
        self.hw, self.typed_text, self.shell_pid = f["hw"], f["typed"], f["shell_pid"]
        self.procs = [tuple(x) for x in f["procs"]]        # имя, номер, родитель, сеанс, потоков, память в МБ, закрыта ли от обычной программы
        self.wins = [tuple(x) for x in f["wins"]]
        self.shell = next(x[0] for x in self.wins if x[1] == "Progman")
        self.tids, n = {}, 20000
        for name, pid, _, _, th, *_ in self.procs:
            self.tids[pid] = [pid + 4] + [n + i * 8 for i in range(1, th)]
            n += th * 8
        self.mined, self.traps, self.door, self.broken, self.stubs, self.after = [], {}, 0, None, 0, {}
        self.own_wins, self.lost = [], []                                     # сайты с бессмысленными именами, которые «не нашлись»
        self.acts, self.resume, self.buttons, self.point, self.window, self.key, self.wrote = [], {}, [], None, None, -1, {}

    # ---- чтение памяти программы
    def mem(self, a, n):
        return bytes(self.app.read_memory(a, n)) if a and 0 < n <= MAX_DUMP else b""

    def u(self, a, n=8):
        b = self.mem(a, n)
        return int.from_bytes(b, "little") if len(b) == n else 0

    def put(self, a, v, n=8):
        if a:
            self.app.write_memory(a, (v & ((1 << 8 * n) - 1)).to_bytes(n, "little"))

    def ustr(self, a):
        n, _, _, p = struct.unpack("<HHIQ", self.mem(a, 16)) if a else (0, 0, 0, 0)
        return self.mem(p, n).decode("utf-16le", "replace") if p and n else ""

    def wz(self, a, limit=2048, wide=True):
        """Строка до нуля: читаем по кускам, чтобы не вылезти за край страницы."""
        if not a:
            return ""
        out, w = b"", 2 if wide else 1
        while len(out) < limit * w:
            n = min(256, 4096 - a % 4096)
            try:
                b = self.mem(a, n)
            except Exception:
                break
            if wide:
                i = next((i for i in range(0, len(b) - 1, 2) if b[i] == 0 and b[i + 1] == 0), -1)
            else:
                i = b.find(0)
            if i >= 0:
                out += b[:i]
                break
            out, a = out + b, a + n
        return out.decode("utf-16le" if wide else "cp1251", "replace")

    def note(self, kind, *a, once=True):
        a = [x if isinstance(x, int) else str(x)[:1500] for x in a]
        k = (kind, *a)
        self.seen[k] += 1
        if once and self.seen[k] > 1:
            return
        # приманки записываем всегда: шумом их из журнала не вытеснить
        loud = kind in LOUD and not (a and str(a[0]).lower() in self.decoys)
        if kind in NOISE:
            self.noise[kind] += 1
        if len(self.ev) >= (MAX_EVENTS * 2 // 3 if loud else MAX_EVENTS) or self.noise[kind] > 400:
            return
        self.ev.append([round(time.time() - self.t0, 2), kind, *a])

    def show(self):
        """Коротко для живого окна: сколько чего программа тронула и последние поступки. Только показ, на вывод это не влияет."""
        try:
            ev, n = list(self.ev), len(self.ev)
            row = {"sec": round(time.time() - self.t0, 1), "calls": sum(list(self.cnt.values())), "inside": round((self.ms - self.began) / 1000),
                   "n": n, "kinds": dict(collections.Counter(e[1] for e in ev)), "last": [[n - len(ev[-14:]) + i, *[str(x)[:160] for x in e[1:4]]] for i, e in enumerate(ev[-14:])]}
            f = os.path.join(self.job["out"], "live.json")
            with open(f + ".tmp", "w", encoding="utf-8", errors="replace") as h:
                json.dump(row, h, ensure_ascii=False)
            os.replace(f + ".tmp", f)
        except (OSError, RuntimeError, ValueError):       # журнал как раз меняется или файл читают: покажем в следующий раз
            pass

    # ---- время, которое видит программа
    # Внутри эмулятора часы спешат: команда процессора = миллисекунда. Это выдаёт слежку, поэтому на вопросы программы отвечаем сами:
    # между вопросами проходят доли миллисекунды, сон прибавляется целиком, а кто крутится в ожидании, тому время ускоряем.
    def clock(self, step=1.0):
        self.asked += step
        n = self.app.executed_instructions
        self.ms += min(n - self.ran, 10 ** 9) / 3e6 + (1e-5 if self.asked < 3000 else min(3000, 0.02 * 1.02 ** min(self.asked - 3000, 700)))
        self.ran = n
        return self.ms

    def filetime(self):
        return int((self.born + self.ms / 1000 + 11644473600) * 10 ** 7)

    def own_page(self):
        """Страница, из которой любая программа читает время напрямую. У эмулятора она живёт по его часам (1970 год!), поэтому ставим свою."""
        app, perm = self.app, self.sg.MemoryPermission
        app.setup_process_if_necessary()
        page = bytearray(app.read_memory(KUSD, 4096))
        page[0x3C6:0x3C8] = b"\0\0"                         # счётчик времени спрашивать у системы: ответим сами
        struct.pack_into("<I", page, 4, 0x0FA00000)
        struct.pack_into("<Q", page, 0x300, 10 ** 7)
        struct.pack_into("<I", page, 0x3C0, 8)
        struct.pack_into("<QQ", page, 0x3B0, 0, 0)
        bias = self.face["bias"] * 60 * 10 ** 7
        struct.pack_into("<Iii", page, 0x20, bias & 0xFFFFFFFF, bias >> 32, bias >> 32)
        struct.pack_into("<I", page, 0x240, self.face["season"])
        pages = self.hw["ram"] * 256 - 11031               # часть памяти занимает сама плата
        struct.pack_into("<I", page, 0x2E8, pages)
        app.memory.release_memory(KUSD, 0x1000)
        if app.memory.allocate_memory(0x1000, perm.read, start=KUSD) != KUSD:
            raise OSError("страница времени не встала на место")
        app.write_memory(KUSD, bytes(page))
        self.slots = app.memory.allocate_memory(0x4000, perm.read)
        self.tell()
        self.looks, self.page_hook = 0, None

    def look_at(self, *a):
        self.looks += 1
        self.tell()

    def watch_page(self):
        """Программа молчит: вдруг она крутится на часах, читая их прямо из памяти. Следить так всегда нельзя: это замедляет всё вдвое."""
        if self.page_hook is None:
            self.looks, self.page_hook = 0, [self.app.hooks.memory_read(KUSD + 8, 0x18, self.look_at), self.app.hooks.memory_read(KUSD + 0x320, 12, self.look_at)]
        elif not self.looks:
            for h in self.page_hook or ():
                h.remove()
            self.page_hook = False

    def tell(self):
        ms = self.clock()
        up, now = int(ms * 10000), self.filetime()
        tick = int(ms / 15.625)
        w = self.app.write_memory
        w(KUSD + 8, struct.pack("<IiiIii", up & 0xFFFFFFFF, up >> 32, up >> 32, now & 0xFFFFFFFF, now >> 32, now >> 32))
        w(KUSD + 0x320, struct.pack("<QI", tick, tick >> 32))

    # Ожидания. Эмулятор проматывает простой рывками, поэтому наше время идёт отдельно: запоминаем, до какого часа поток
    # ждёт, и когда он проснулся, переводим часы ровно на этот срок. Так верны и сон, и таймеры, и несколько ожиданий сразу.
    @staticmethod
    def scaled(ms):
        """Срок для часов эмулятора: порядок пробуждений сохраняется, долгий сон не съедает прогон."""
        return int(ms * 1000 if ms <= 60000 else 6e7 + (min(ms, 6e9) - 60000) * 20)

    def when(self, p):
        """Срок из памяти программы → наш час (или None: ждать вечно)."""
        t = struct.unpack("<q", self.mem(p, 8))[0]
        if t == -1 << 63 or t == (1 << 63) - 1:
            return None
        if 0 < t < 10 ** 16:                               # от включения ПК: так считает пул потоков
            return max(self.ms, t / 10000)
        return self.ms - t / 10000 if t <= 0 else max(self.ms, t / 10000 - (self.born + 11644473600) * 1000)

    def slot(self, data, n=0):
        at = self.slots + (self.app.current_thread_id or 0) // 4 % 250 * 64 + n
        self.app.write_memory(at, data)
        return at

    def set_arg(self, i, v):
        R = self.R
        if i <= 4:
            self.app.write_register((R.r10, R.rdx, R.r8, R.r9)[i - 1], v)
        else:
            self.put(self.app.read_register(R.rsp) + 0x28 + (i - 5) * 8, v)

    def waits(self, i, ms=False):
        """Системный вызов, который может ждать: срок — его параметр i (указатель или сразу миллисекунды)."""
        def f(a):
            self.wait(i, a(i), ms)
        return f

    def wait(self, i, v, ms=False):
        end = None
        if ms:
            v &= 0xFFFFFFFF
            if v != 0xFFFFFFFF:
                end = self.ms + v
                self.set_arg(i, min(self.scaled(v), 0x7FFFFFFF))
        elif v:
            end = self.when(v)
            if end is not None:
                self.set_arg(i, self.slot(struct.pack("<q", -self.scaled(end - self.ms) * 10000)))
        # нулевой срок — не сон: часы от него не двигаются
        self.asleep[self.app.current_thread_id] = (end if end is None or end > self.ms else None, self.app.executed_instructions, self.last_call[0])
        self.on_return()
        return end

    def woke(self):
        x = self.asleep.pop(self.app.current_thread_id, None)
        if not x:
            return
        end, was, name = x
        n, r = self.app.executed_instructions, self.app.read_register(self.R.rax) & 0xFFFFFFFF
        w = self.work.pop(self.app.current_thread_id, None)
        if w and r == 0x102 and n - w[0] < self.scaled(end - self.ms):      # эмулятор отпустил поток пула раньше срока: возвращаем ждать дальше
            self.again[self.app.current_thread_id] = w[0]
            for reg, v in w[2]:
                self.app.write_register(reg, v)
            self.app.write_register(self.R.rip, w[1])
            return
        idle, self.ran = n - max(was, self.ran), n
        late = r == 0x102 or name == "NtDelayExecution" and r == 0
        if w and idle < 0x20000:                           # поток пула отдохнул, пока программа работала: её часы это не трогает
            pass
        elif late and end is not None:                       # Windows будит по своим «тикам», ровно срок не выходит никогда
            self.ms = max(self.ms, (int(end / 15.625) + 1) * 15.625 + random.random() / 3)
        elif idle >= 0x20000 and not late:              # все потоки ждали: разбудить мог только таймер
            due = [t[0] for t in self.timers.values() if t[0] is not None]
            if due:
                self.ms = max(self.ms, min(min(due), end if end is not None else 1e18))
        for k, t in list(self.timers.items()):
            if t[0] is not None and t[0] <= self.ms:
                if t[1]:
                    t[0] += t[1] * max(1, (self.ms - t[0]) // t[1] + 1)
                else:
                    del self.timers[k]
        self.asked = 0
        self.tell()

    def on_return(self):
        app = self.app
        ip = app.read_register(self.R.rip)
        ip += 2 if self.mem(ip, 2) in (b"\x0f\x05", b"\xcd\x2e") else 0
        if ip not in self.back:
            self.back[ip] = app.hooks.memory_execution_at(ip, lambda *a: (self.settle(True), self.woke()))

    def sys_timer(self, a):                                # NtSetTimer
        end, per = self.when(a(2)), a(6) & 0xFFFFFFFF
        self.timers[a(1)] = [end, per]
        self.set_arg(2, self.slot(struct.pack("<q", -self.scaled((end or 1e12) - self.ms) * 10000)))
        if per:
            self.set_arg(6, min(self.scaled(per), 0x7FFFFFFF))

    def sys_timerex(self, a):
        if a(2) & 0xFFFFFFFF == 0 and a(4) & 0xFFFFFFFF >= 48:
            b, end = bytearray(self.mem(a(3), 48)), self.when(a(3))
            per = struct.unpack_from("<I", b, 32)[0]
            self.timers[a(1)] = [end, per]
            struct.pack_into("<q", b, 0, -self.scaled((end or 1e12) - self.ms) * 10000)
            struct.pack_into("<I", b, 32, min(self.scaled(per), 0x7FFFFFFF))
            self.set_arg(3, self.slot(bytes(b)))

    def sys_timer2(self, a):
        if not a(2):
            return
        end = self.when(a(2))
        per = self.u(a(3)) / 10000 if a(3) else 0
        self.timers[a(1)] = [end, per]
        self.set_arg(2, self.slot(struct.pack("<q", -self.scaled((end or 1e12) - self.ms) * 10000)))
        if a(3):
            self.set_arg(3, self.slot(struct.pack("<q", self.scaled(per) * 10000), 8))

    def sys_factory(self, a):                              # сколько рабочий поток пула ждёт дела, прежде чем закрыться
        if a(2) & 0xFFFFFFFF in (0, 1, 2) and a(4) & 0xFFFFFFFF == 8:
            t = struct.unpack("<q", self.mem(a(3), 8))[0]
            if -1 << 62 < t < 0:
                if a(2) & 0xFFFFFFFF == 0:
                    self.idle[a(1)] = -t / 10000
                self.set_arg(3, self.slot(struct.pack("<q", -self.scaled(-t / 10000) * 10000)))

    def sys_work(self, a):
        tid, R = self.app.current_thread_id, self.R
        first = self.again.pop(tid, None)
        self.wait(0, 0)
        ip = self.app.read_register(R.rip)
        self.work[tid] = (first or self.app.executed_instructions, ip, [(r, self.app.read_register(r)) for r in (R.rax, R.r10, R.rdx, R.r8, R.r9)])
        self.asleep[tid] = (self.ms + self.idle.get(a(1), 67000), *self.asleep[tid][1:])

    def sys_usertimer(self, a):
        ms = max(10, a(3) & 0xFFFFFFFF)
        self.timers["w", a(1), a(2)] = [self.ms + ms, ms]
        self.set_arg(3, min(self.scaled(ms), 0x7FFFFFFF))

    def sys_time(self, a):
        self.clock()
        self.put(a(1), self.filetime())
        self.tell()
        return self.ret(OK)

    def sys_counter(self, a):
        self.put(a(1), int(self.clock() * 10000))
        self.put(a(2), 10 ** 7)
        if self.cnt["NtQueryPerformanceCounter"] % 16 == 0:
            self.tell()
        return self.ret(OK)

    def net_call(self):
        """Соединение открывает сама программа или .NET, а не библиотеки Windows: у тех свой разговор с сетью."""
        ret = self.u(self.app.read_register(self.R.rsp), 4 if self.wow else 8)
        m = next((m for m in self.mods if m[1] <= ret < m[1] + m[2]), None)
        return not m or bool(self.main and m[1] == self.main[1]) or str(m[0]).lower().rsplit("\\", 1)[-1] not in WIN_NET

    def own_call(self):
        """Спрашивает сама программа, а не библиотека Windows или .NET: у тех свои счёты со временем."""
        ret = self.u(self.app.read_register(self.R.rsp), 4 if self.wow else 8)
        m = next((m for m in self.mods if m[1] <= ret < m[1] + m[2]), None)
        return not m or bool(self.main and m[1] == self.main[1])

    def own_code(self, ip):
        """Код самой программы: её образ, библиотеки из её папки или то, что она распаковала в память."""
        m = next((m for m in self.mods if m[1] <= ip < m[1] + m[2]), None)
        if m:
            return bool(self.main and m[1] == self.main[1]) or m[0].lower() in self.near
        return any(b <= ip < b + n for b, n in self.exec.items())

    def rdtsc(self, _):
        self.cyc += 30 + random.randrange(17)
        v = int(self.clock(0.05) * 3.592e6) + self.cyc
        self.app.write_register(self.R.rax, v & 0xFFFFFFFF)
        self.app.write_register(self.R.rdx, v >> 32 & 0xFFFFFFFF)
        return self.skip

    def cpuid(self, _):
        """Процессор эмулятора сам признаётся, что он виртуальный: стираем признание сразу после команды."""
        app, R = self.app, self.R
        leaf, ip = app.read_register(R.rax) & 0xFFFFFFFF, app.read_register(R.rip)
        self.cyc += 88 + random.randrange(60) + (900 if random.random() < 0.01 else 0)
        if leaf in (1, 4, 11) or 0x80000002 <= leaf <= 0x80000004 or 0x40000000 <= leaf < 0x40010000:
            ip += 2 if self.mem(ip, 2) == b"\x0f\xa2" else 0
            self.leaf[app.current_thread_id, ip] = leaf, app.read_register(R.rcx) & 0xFFFFFFFF
            if ip not in self.cpu:
                self.cpu[ip] = app.hooks.memory_execution_at(ip, lambda *a, ip=ip: self.plain_cpu(ip))
        return self.sg.HookContinuation.run

    def plain_cpu(self, ip):
        x, R = self.leaf.pop((self.app.current_thread_id, ip), None), self.R
        if not x:
            return
        leaf, sub = x
        if leaf == 1:                                      # номер модели и ядер — как у i7-4790
            v = (0x306C3, 0x100800 | (self.app.current_thread_id or 0) // 4 % 8 << 24, self.app.read_register(R.rcx) & 0x7FFFFFFF, 0xBFEBFBFF)
        elif leaf == 4:
            v = {0: (0x1C004121, 0x1C0003F, 0x3F, 0), 1: (0x1C004122, 0x1C0003F, 0x3F, 0), 2: (0x1C004143, 0x1C0003F, 0x1FF, 0), 3: (0x1C03C163, 0x3C0003F, 0x1FFF, 6)}.get(sub, (0,) * 4)
        elif leaf == 11:
            me = (self.app.current_thread_id or 0) // 4 % 8
            v = {0: (1, 2, 0x100, me), 1: (4, 8, 0x201, me)}.get(sub, (0, 0, sub & 0xFF, me))
        elif leaf >= 0x80000002:                           # имя процессора: своё у эмулятора слишком известное
            v = struct.unpack_from("<4I", self.hw["cpu"].encode().ljust(48, b"\0"), (leaf - 0x80000002) * 16)
        else:                                              # настоящий Intel на незнакомый номер отвечает как на последний известный
            v = {0: (7, 0x340, 0x340, 0), 1: (1, 0, 0, 0), 2: (0x100, 0x240, 0, 0)}.get(sub, (0,) * 4)
        for reg, y in zip((R.rax, R.rbx, R.rcx, R.rdx), v):
            self.app.write_register(reg, y)

    # ---- имена и номера
    def oa(self, a):
        """OBJECT_ATTRIBUTES → полный путь."""
        if not a:
            return ""
        _, _, root, name = struct.unpack("<IIQQ", self.mem(a, 24))
        s = self.ustr(name)
        base = self.h.get(root, ("", ""))[1] if root else ""
        return (base.rstrip("\\") + "\\" + s if s else base) if base else s

    @staticmethod
    def path(s):
        for p in ("\\??\\", "\\\\?\\", "\\dosdevices\\", "\\global??\\"):
            if s.lower().startswith(p):
                s = s[len(p):]
        s = s.replace("/", "\\")
        return os.path.normpath(s) if "\\.\\" in s[2:] or "\\.." in s or "\\\\" in s[2:] else s

    def later(self, ptr, kind, name):
        """Номер (handle) система запишет после вызова — прочитаем его при следующем вызове этого потока."""
        app = self.app
        self.pend[app.current_thread_id] = (ptr, kind, name)
        # у 32-битных программ место под номер живёт недолго: читаем его сразу, как только вызов вернулся
        try:
            self.on_return()
        except Exception as e:
            self.cnt["!back " + type(e).__name__] += 1

    def settle(self, back=False):
        p = self.pend.pop(self.app.current_thread_id, None)
        if p and back and self.app.read_register(self.R.rax) & 0x80000000:
            return                                         # вызов не удался: на месте номера лежит что-то старое
        if p:
            try:
                h = self.u(p[0])
                if p[1] == "exec":                         # память сразу «на запись и запуск»: туда распаковываются без лишних вызовов
                    if h and len(self.exec) < 400:
                        self.exec[h] = max(self.u(p[2]), self.exec.get(h, 0))
                    return
                if h and h not in SELF:
                    self.h[h] = (p[1], p[2])
            except Exception:
                pass

    def ret(self, v):
        self.app.write_register(self.R.rax, v)
        return self.skip

    # ---- системные вызовы
    def syscall(self, num, name):
        self.cnt[name] += 1
        self.last_sys = time.time()
        if name not in IDLE:                               # занята делом, а не крутится, глядя на часы
            self.asked = 0
        if self.look:                                      # программа загружена: ищем в ней проверку на виртуальную машину
            self.look = False
            for i in range(0, min(self.main[2], MAX_DUMP), 65536):
                try:
                    self.backdoor(self.main[1] + i, self.mem(self.main[1] + i, min(65536 + 80, self.main[2] - i)))
                except Exception:
                    pass
        if self.pend:
            self.settle()
        self.last_call = name, self.app.read_register(self.R.rdx) & 0xFFFFFFFF, self.cnt[name]
        if self.skip_calls and (f"{name}:{self.last_call[1]}" in self.skip_calls or f"{name}#{self.last_call[2]}" in self.skip_calls):
            return self.ret(0xC0000003 if "Information" in name else 0xC0000002)
        if name in self.skip_calls:                        # эмулятор его не знает: отвечаем «не поддерживается», и программа идёт дальше
            return self.ret(0 if name.startswith(("NtUser", "NtGdi")) else 0xC0000002)
        f = self.handlers.get(name)
        if not f:
            return None
        try:
            app, R = self.app, self.R
            if name in ("NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtCreateThreadEx", "NtMapViewOfSection") and not self.wow and self.own_code(app.read_register(R.rip)):
                self.note("direct", name)                  # обычная программа просит Windows через ntdll, а не сама
            sp = app.read_register(R.rsp)
            regs = (app.read_register(R.r10), app.read_register(R.rdx), app.read_register(R.r8), app.read_register(R.r9))

            def arg(i):                                   # счёт с 1
                return regs[i - 1] if i <= 4 else self.u(sp + 0x28 + (i - 5) * 8)
            return f(arg)
        except Exception as e:
            self.cnt["!" + type(e).__name__] += 1
            return None

    def fake(self, h):
        return NEW_PROC <= h < NEW_THREAD and (h >= NEW_PROC + 0x6004 or h in self.pids)      # закрытый номер больше не действует

    def me(self, h):
        return h in SELF or self.h.get(h, ("",))[0] == "self"

    def victim(self, h):
        return self.h.get(h, ("", "?"))[1]

    def sys_file(self, a, create):
        p, acc = self.path(self.oa(a(3))), a(2) & 0xFFFFFFFF
        disp = a(8) & 0xFFFFFFFF if create else 1
        opts = (a(9) if create else a(6)) & 0xFFFFFFFF
        low = p.lower()
        if re.fullmatch(r"(?:\\\\\.\\)?(?:physicaldrive0|c:)", low) and not acc & 0x50000006:      # спросить о диске можно всем, а читать его напрямую — нет
            self.note("device", p)
            if acc & 0x80000001:
                return self.ret(DENIED)
            self.disks = (getattr(self, "disks", 0) + 1) % 30
            h = DISK + 16 + self.disks * 8
            self.h[h] = ("disk", low)
            self.put(a(1), h)
            self.app.write_memory(a(4), struct.pack("<QQ", 0, 1))
            return self.ret(OK)
        self.later(a(1), "file", p)
        if low.startswith("\\connect"):                       # окно консоли
            return
        write = acc & 0x50000116
        if (write and re.search(r"physicaldrive\d|\\device\\harddisk\d+\\(?:dr|partition0)", low)
                or acc & 0x50000006 and re.search(r"^(?:\\\\\.\\)?(?:[a-z]:|volume\{[^\\]*)$", low)):      # chkdsk просит у тома только «свойства»: это не запись
            self.note("raw_disk", p)
            return self.ret(DENIED)
        if write and low.startswith(("\\device", "\\\\.\\", "\\pipe")):
            self.note("device", p)
        if acc & 0x40000116 or acc & 0x10000000 or disp in (0, 2, 4, 5):       # запись, дописывание или создание
            self.note("mkdir" if opts & 1 else "write_open", p, disp)
        elif low in self.decoys:
            self.note("open", p)
        elif low.startswith(("\\device", "\\\\.\\", "\\pipe")) or "physicaldrive" in low:
            self.note("device", p)
        if opts & 0x1000:
            self.note("delete", p)

    def sys_ioctl(self, a):
        h, code, room = a(1), a(6) & 0xFFFFFFFF, a(10) & 0xFFFFFFFF
        if not DISK <= h < DISK + 0x100:
            return None
        size, d = 1000204886016, b""
        if code == 0x2D1400:                               # как называется диск
            kind = self.u(a(7), 4)
            if kind == 0:
                name, rev, sn = (x.encode() + b"\0" for x in (self.hw["disk"], "RVT04B6Q", self.hw["serial"]))
                d = struct.pack("<IIBBBBIIIIII", 40, 40 + len(name) + len(rev) + len(sn), 0, 0, 0, 1, 0, 40, 40 + len(name), 40 + len(name) + len(rev), 11, 0) + b"\0" * 4 + name + rev + sn
            elif kind == 7:
                d = struct.pack("<III", 12, 12, 0)
            elif kind == 8:
                d = struct.pack("<IIB3x", 12, 12, 1)
        elif code in (0x70000, 0x700A0):
            d = struct.pack("<qIIII", size // (255 * 63 * 512), 12, 255, 63, 512) + (struct.pack("<q", size) if code == 0x700A0 else b"")
        elif code == 0x7405C:
            d = struct.pack("<q", size)
        elif code == 0x2D1080:
            d = struct.pack("<III", 7, 0, 3 if self.h.get(h, ("", ""))[1].endswith("c:") else 0)
        elif code == 0x560000:
            d = struct.pack("<IIIIqq", 1, 0, 0, 0, 122683392 * 4, size - (900 << 20))
        elif code in (0x4D030, 0x7C088):                   # прямые запросы к диску — только администратору
            return self.ret(DENIED)
        if not d:
            return self.ret(0xC0000010)
        n = min(len(d), room)
        if n:
            self.app.write_memory(a(9), d[:n])
        code = OK if n == len(d) or code == 0x2D1400 and n >= 8 else 0x80000005      # у вопроса о названии сначала спрашивают размер
        self.app.write_memory(a(5), struct.pack("<QQ", code, n))
        return self.ret(code)

    def sys_volume(self, a):
        """Размер и номер диска C:. У эмулятора номер нулевой, а размер слишком круглый."""
        h, cls, room = a(1), a(5) & 0xFFFFFFFF, a(4) & 0xFFFFFFFF
        k, p = self.h.get(h, ("", ""))
        if k == "disk" and not p.endswith("c:") or k not in ("file", "disk") or k == "file" and (p.startswith("\\") or p[1:2] == ":" and p[0].lower() != "c"):
            return None
        total, free = 243975424, self.hw["free"] * 262144 - 1777
        d = {1: struct.pack("<qIIB", 133000000000000000 + self.hw["volume"] * 1000, self.hw["volume"], 0, 1) + b"\0", 3: struct.pack("<qqII", total, free, 8, 512), 7: struct.pack("<qqqII", total, free, free, 8, 512)}.get(cls)
        if not d or room < len(d):
            return None
        self.app.write_memory(a(3), d.ljust(24, b"\0")[:max(len(d), 24 if cls == 1 and room >= 24 else 0)])
        self.app.write_memory(a(2), struct.pack("<QQ", 0, 18 if cls == 1 else len(d)))
        return self.ret(OK)

    def sys_display(self, a):
        """Видеокарта и монитор."""
        name, num = self.ustr(a(1)) if a(1) else "", a(2) & 0xFFFFFFFF
        if not a(3):
            return None
        if num or name and name.upper() != "\\\\.\\DISPLAY1":      # второй видеокарты и второго монитора нет
            return self.ret(UNSUCCESSFUL)
        room = self.u(a(3), 4)
        if room < 4 or room > 4096:
            return self.ret(INVALID)
        w = lambda t, n: t.encode("utf-16le").ljust(n * 2, b"\0")      # noqa: E731
        if name:
            row = w("\\\\.\\DISPLAY1\\Monitor0", 32) + w("Generic PnP Monitor", 128) + struct.pack("<I", 3) + w("MONITOR\\DELA0C4\\{4d36e96e-e325-11ce-bfc1-08002be10318}\\0001", 128) + w("\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96e-e325-11ce-bfc1-08002be10318}\\0001", 128)
        else:
            row = w("\\\\.\\DISPLAY1", 32) + w(self.hw["gpu"], 128) + struct.pack("<I", 5) + w(self.hw["gpu_id"], 128) + w("\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\{%s}\\0000" % self.hw["video_guid"], 128)
        self.app.write_memory(a(3) + 4, row[:room - 4])
        return self.ret(OK)

    def exists(self, host):
        """Есть ли такой сайт. Имена из случайных букв первые три раза «не находятся»: так ищут поддельную сеть. Кто перебирает их дальше, тот получит ответ."""
        host = re.sub(r"^\w+://", "", host).split("/")[0].rpartition("@")[2]
        host = (host[1:].split("]")[0] if host[:1] == "[" else host.split(":")[0]).lower()
        if host.endswith((".invalid", ".test", ".example", ".localhost")):
            return False
        if not odd_name(host):
            return True
        if host not in self.lost:
            self.lost.append(host)
        return self.lost.index(host) >= 3

    def sys_createfile(self, a):
        return self.sys_file(a, True)

    def sys_openfile(self, a):
        return self.sys_file(a, False)

    def sys_read(self, a):
        k, p = self.h.get(a(1), ("", ""))
        if k == "file" and p.lower() in self.decoys:
            self.note("read", p)
            self.mark(p)

    def mark(self, p):
        """Запомнить кусочки приманки, которую прочитали: если они уйдут в интернет, это уже кража, а не догадка."""
        if p.lower() in self.marks or len(self.marks) > 60:
            return
        self.marks[p.lower()] = ()
        try:
            with open(os.path.join(self.job["root"], "filesys", "c", p[3:].lower()), "rb") as f:
                b = f.read(1 << 20)
        except OSError:
            return
        n = 24 if len(b) > 256 else 16
        cut = [b[i:i + n] for i in range(32 if len(b) > 256 else 0, len(b) - n + 1, max(n, len(b) // 12))]
        self.marks[p.lower()] = [x for x in cut if len(set(x)) > 8 and not x.startswith(b"SQLite format")]

    def leaving(self, data):
        """Что уходит в интернет: набранный текст и содержимое приманок, прямо или в Base64."""
        if self.key >= 0:
            self.spill("интернет", data[:65536])
        self.tail = self.tail[-8192:] + data[:4 << 20]     # старое уже проверено: от него нужен только стык
        flat, room = [self.tail], 8 << 20
        for m in itertools.islice(re.finditer(rb"[A-Za-z0-9+/_\-]{40,}", self.tail), 40):
            s = m.group(0)[:room].translate(bytes.maketrans(b"-_", b"+/"))
            room -= len(s)
            if re.fullmatch(rb"[0-9A-Fa-f]+", s):
                flat += [bytes.fromhex(s[k:k + (len(s) - k) // 2 * 2].decode()) for k in range(2)]
            flat += [base64.b64decode(s[k:k + (len(s) - k) // 4 * 4]) for k in range(4)]
        for p, cut in list(self.marks.items()):
            if any(x in t for x in cut for t in flat):
                self.note("leak", p)
                self.marks[p] = ()

    def spill(self, where, data):
        """Не попал ли набранный текст в файл или в интернет: перехватчик клавиатуры пишет его по буквам."""
        t = self.wrote[where] = (self.wrote.get(where, "") + re.sub(rb"[^A-Za-z0-9]", b"", data).decode().upper())[-4096:]
        if any((self.typed_text * 2)[i:i + 8] in t for i in range(len(self.typed_text))):
            self.note("typed", where)

    def sys_write(self, a):
        k, p = self.h.get(a(1), ("", ""))
        if k == "file" and p and self.key >= 0:
            self.spill(p, self.mem(a(6), min(a(7) & 0xFFFFFFFF, 65536)))
        self.disk += a(7) & 0xFFFFFFFF
        if self.disk > MAX_WRITE:
            self.note("disk_full")
            return self.ret(0xC000007F)
        if k == "file" and p and p not in self.wrote_to:
            self.wrote_to.add(p)
            self.note("write", p, self.mem(a(6), min(a(7) & 0xFFFFFFFF, 16)).hex())

    def sys_section(self, a):
        """Файл читают через отображение в память, без обычного чтения."""
        k, p = self.h.get(a(7), ("", ""))
        if k == "file" and p.lower() in self.decoys:
            self.note("read", p)
            self.mark(p)

    def sys_setinfo(self, a):
        k, p = self.h.get(a(1), ("", ""))
        cls = a(5) & 0xFFFFFFFF
        if cls in (10, 65):
            n = self.u(a(3) + 16, 4)
            self.note("rename", p, self.path(self.mem(a(3) + 20, min(n, 2048)).decode("utf-16le", "replace")))
        elif cls in (13, 64) and self.u(a(3), 1) & 1:
            self.note("delete", p)
        elif cls in (19, 20) and self.u(a(3)) > MAX_WRITE:
            self.note("disk_full")
            return self.ret(0xC000007F)

    def sys_deletefile(self, a):
        self.note("delete", self.path(self.oa(a(1))))

    def sys_key(self, a):
        self.later(a(1), "key", self.oa(a(3)))

    def sys_setvalue(self, a):
        k, p = self.h.get(a(1), ("", ""))
        typ, n = a(4) & 0xFFFFFFFF, a(6) & 0xFFFFFFFF
        b = self.mem(a(5), min(n, 2048))
        val = b.decode("utf-16le", "replace").rstrip("\0") if typ in (1, 2, 7) else str(int.from_bytes(b[:8], "little")) if typ in (4, 11) else b[:64].hex()
        self.note("reg_set", p, self.ustr(a(2)), val)

    def sys_delkey(self, a):
        self.note("reg_del", self.h.get(a(1), ("", ""))[1])

    def sys_delvalue(self, a):
        self.note("reg_del", self.h.get(a(1), ("", ""))[1], self.ustr(a(2)))

    def sys_queryvalue(self, a):
        p, v = self.h.get(a(1), ("", ""))[1], self.ustr(a(2))
        if any(x in (p + v).lower() for x in ("systeminformation", "\\disk\\enum", "vmware", "virtualbox", "vbox", "machineguid", "digitalproductid")):
            self.note("reg_probe", p, v)

    def sys_procs(self, a):
        """Список процессов: в эмуляторе программа одна, показываем обычный ПК."""
        cls = a(1) & 0xFFFFFFFF
        if cls == 3 and a(2) and a(3) & 0xFFFFFFFF >= 8:      # когда включили Windows и который час
            self.clock()
            boot = int((self.born + 11644473600) * 10 ** 7)
            n = min(48, a(3) & 0xFFFFFFFF)
            self.app.write_memory(a(2), struct.pack("<qqqIIQQ", boot, self.filetime(), self.face["bias"] * 60 * 10 ** 7, self.face["season"], 0, 0, 0)[:n])
            if a(4):
                self.put(a(4), n, 4)
            return self.ret(OK)
        buf, size, rl = a(2), a(3) & 0xFFFFFFFF, a(4)
        pages = self.hw["ram"] * 256 - 11031
        if cls == 0 and size == 64:
            self.app.write_memory(buf, struct.pack("<IIIIIIIIQQQII", 0, 156250, 4096, pages, 1, 0x43EFFF, 65536, 0, 0x10000, 0xFFFEFFFF if self.wow else 0x7FFFFFFEFFFF, 0xFF, 8, 0))
            self.put(rl, 64, 4)
            return self.ret(OK)
        if cls == 182 and size == 56:                      # сколько памяти занято: на живом ПК число всё время немного меняется
            total = pages << 12
            free = int(total * (0.41 + self.ms % 7919 / 7919 * 0.02)) & ~0xFFF
            self.app.write_memory(buf, struct.pack("<7Q", total, free, 0, total - free + (3 << 30), 0, total + (4 << 30), 0))
            self.put(rl, 56, 4)
            return self.ret(OK)
        if cls == 1 and size >= 12:                        # модель процессора
            self.app.write_memory(buf, struct.pack("<HHHHI", 9, 6, 0x3C03, 8, 0x21993DFE)[:12])
            self.put(rl, 12, 4)
            return self.ret(OK)
        if cls in (44, 102):                               # часовой пояс
            d = struct.pack("<i64s8Hi64s8Hi", 300, "Eastern Standard Time".encode("utf-16le"), 0, 11, 1, 2, 0, 0, 0, 0, 0, "Eastern Daylight Time".encode("utf-16le"), 0, 3, 2, 2, 0, 0, 0, 0, -60)
            d += struct.pack("<256sI", "Eastern Standard Time".encode("utf-16le"), 0) if cls == 102 else b""
            self.put(rl, len(d), 4)
            if size < len(d):
                return self.ret(TOO_SMALL)
            self.app.write_memory(buf, d)
            return self.ret(OK)
        if cls == 76 and size >= 16:                       # таблицы материнской платы
            sig, act, num, room = struct.unpack("<4sIII", self.mem(buf, 16))
            sig = sig[::-1]
            d = firmware("list" if act == 0 and sig == b"ACPI" else sig.decode("latin-1"), num, self.hw) if act or sig == b"ACPI" else b"\0" * 4
            if not d:
                return self.ret(0xC0000225)
            self.note("reg_probe", "firmware", sig.decode("latin-1"))
            self.put(rl, 16 + len(d), 4)
            self.put(buf + 12, len(d), 4)
            if room < len(d) or size < 16 + len(d):
                return self.ret(0xC0000023)
            self.app.write_memory(buf + 16, d)
            return self.ret(OK)
        if cls == 11:                                      # драйверы: адреса обычной программе Windows не говорит
            d = struct.pack("<II", len(MODULES), 0)
            for i, n in enumerate(MODULES):
                way = "\\SystemRoot\\system32\\" + ("" if n.endswith((".exe", ".dll")) or n.startswith("win32k") else "drivers\\")
                d += struct.pack("<QQQIIHHHH256s", 0, 0, 0, 0x9000 + zlib.crc32(n.encode()) % 400 * 0x1000, 0x8804000, i, 0, 1, len(way), (way + n).encode())
            self.put(rl, len(d), 4)
            if size < len(d):
                return self.ret(TOO_SMALL)
            self.app.write_memory(buf, d)
            return self.ret(OK)
        if cls not in (5, 57, 252):                        # 57 — то же с подробностями о потоках, 252 — короткий список новых Windows
            return None
        self.note("list_processes")
        teb = self.app.read_register(self.R.gs_base)
        pid, tid = self.u(teb + 0x40), self.u(teb + 0x48)
        rows = self.procs + [(self.job["name"], pid, self.shell_pid, 1, 1, 9, 0)]
        blobs, off = [], 0
        for i, (name, p, parent, ses, threads, mb, _) in enumerate(rows):
            nm = name.encode("utf-16le")
            if cls == 252:
                ln = (0x30 + len(nm) + 2 + 7) & ~7
                b = bytearray(ln)
                struct.pack_into("<IIQQQHHIQ", b, 0, 0 if i == len(rows) - 1 else ln, 0, p, parent, i * 3 + 1, len(nm), len(nm) + 2, 0, buf + off + 0x30 if nm else 0)
                b[0x30:0x30 + len(nm)] = nm
                blobs.append(bytes(b))
                off += ln
                continue
            step = 0x50 if cls == 5 else 0x88
            th = step * threads
            ln = (0x100 + th + len(nm) + 2 + 15) & ~15
            b = bytearray(ln)
            began = self.birth(None if p == pid else p) if p else 0
            used = zlib.crc32(b"%d" % p) % 9000 * 156250
            struct.pack_into("<IIQIIQqqqHHIQ", b, 0, 0 if i == len(rows) - 1 else ln, threads, mb << 19, 0, threads + 2, used * 360, began, used, used // 2, len(nm), len(nm) + 2 if nm else 0, 0, buf + off + 0x100 + th if nm else 0)
            struct.pack_into("<i", b, 0x48, 8)
            struct.pack_into("<QQII", b, 0x50, p, parent, threads * 17 + 40, ses)
            struct.pack_into("<QQIIQQ", b, 0x70, 0x20100000000 + (mb << 21), 0x20100000000 + (mb << 20), mb * 700, 0, mb * 11 << 17, mb << 20)
            struct.pack_into("<QQQ", b, 0xB8, mb << 19, mb * 11 << 16, mb << 19)
            for k, t in enumerate([tid] if p == pid else self.tids[p]):
                at = 0x100 + k * step
                struct.pack_into("<qqqIIQQQiiIII", b, at, used // threads // 2, used // threads, began, 0, 0, 0x7FFB10002680 if p > 200 else 0, p, t, 8, 8, zlib.crc32(b"%d" % t) % 5000, 5, 15 if k % 3 else 6)
            b[0x100 + th:0x100 + th + len(nm)] = nm
            blobs.append(bytes(b))
            off += ln
        self.put(rl, off, 4)
        if size < off:
            return self.ret(TOO_SMALL)
        self.app.write_memory(buf, b"".join(blobs))
        return self.ret(OK)

    def birth(self, pid=None):
        """Когда запустили процесс (None — саму программу): одно и то же время, каким бы способом его ни спросили."""
        i, ses = next(((i, x[3]) for i, x in enumerate(self.procs) if x[1] == pid), (0, 0))
        return int((self.born + (self.began / 1000 if pid is None or pid in [x[0] for x in self.kid.values()] else min(i, 200) * 0.7 + (90 if ses else 0)) + 11644473600) * 10 ** 7)

    def sys_openprocess(self, a):
        pid = self.u(a(4)) if a(4) else 0
        if pid and pid == self.u(self.app.read_register(self.R.gs_base) + 0x40):      # открыла сама себя: это не чужая программа
            self.later(a(1), "self", "")
            return None
        row = next((x for x in self.procs if x[1] == pid and pid), None)
        kid = next((h for h, x in self.kid.items() if x[0] == pid), None)
        if kid:
            self.put(a(1), kid)
            return self.ret(OK)
        if not row:
            return None
        name = row[0]
        self.note("open_process", name, a(2) & 0xFFFFFFFF)
        if row[6] and (a(2) & 0xFFFFFFFF) & ~0x2101000 or name in ("System", "Registry"):      # о системных программах можно узнать только имя
            return self.ret(DENIED)
        self.opened = getattr(self, "opened", 0) + 1       # на каждое открытие новый номер
        h = NEW_PROC + 4 + self.opened * 4 % 0x6000
        self.h[h], self.pids[h] = ("process", name), pid
        self.put(a(1), h)
        return self.ret(OK)

    def image(self):
        return 0x400000 if self.wow else IMAGE

    def sys_openthread(self, a):
        tid = self.u(a(4) + 8) if a(4) else 0
        name, shut = next(((x[0], x[6]) for x in self.procs if tid in self.tids[x[1]]), (None, 0))
        if not name:
            return None
        if shut:
            return self.ret(DENIED)
        self.opened = getattr(self, "opened", 0) + 1
        h = NEW_THREAD + 4 + self.opened * 4 % 0x6FF0
        self.h[h] = ("thread", name)
        self.put(a(1), h)
        return self.ret(OK)

    def context(self, a):
        """Регистры приостановленной чужой программы: по ним внедряющиеся находят её образ в памяти."""
        if not NEW_THREAD <= a(1) < NEW_THREAD + 0x8000:
            return None
        for off, v in ((0x80, self.image() + 0x1000), (0x88, PEB), (0x98, 0x14FE98), (0xF8, 0x7FFB10002680)):
            self.put(a(2) + off, v)
        return self.ret(OK)

    def sys_querythread(self, a):
        if a(2) & 0xFFFFFFFF == 1 and a(4) & 0xFFFFFFFF >= 32 and 0 < a(1) != 0xFFFFFFFFFFFFFFFF:
            self.clock()
            now = self.filetime()
            began = int((self.born + self.began / 1000 + 11644473600) * 10 ** 7)
            used = 156250 + (now - began) // 50 // 156250 * 156250
            self.app.write_memory(a(3), struct.pack("<qqqq", began, 0, used, used * 2))
            self.put(a(5), 32, 4)
            return self.ret(OK)
        if not NEW_THREAD <= a(1) < NEW_THREAD + 0x8000:
            return None
        if a(2) & 0xFFFFFFFF == 0x1D and a(4) & 0xFFFFFFFF >= 0xCC:       # то же для 32-битных
            for off, v in ((0xA4, PEB + 0x1000), (0xB0, self.image() + 0x1000), (0xB8, 0x77A02680), (0xC4, 0x19FFF0)):
                self.put(a(3) + off, v, 4)
        return self.ret(OK)

    def sys_waitmany(self, a, w=8):
        n = min(a(1) & 0xFFFFFFFF, 64)
        for i in range(n):
            h = self.u(a(2) + i * w, w)
            if self.fake(h) or NEW_THREAD <= h < NEW_THREAD + 0x8000:
                return self.ret(i if a(3) & 0xFFFFFFFF else OK)
        self.wait(5, a(5))

    def sys_free(self, a):
        if self.fake(a(1)):
            return self.ret(OK)
        base = self.u(a(2)) if self.me(a(1)) else 0
        if base in self.exec:                              # распакованное хотят стереть: успеваем снять
            self.grab(base, self.exec.pop(base))

    def on_fake(self, a, pos=1, then=OK, note=None):
        h = a(pos)
        if not self.fake(h):
            return None
        if note:
            self.note(note, self.victim(h))
        return self.ret(then)

    def sys_setproc(self, a):
        if self.me(a(1)) and a(2) & 0xFFFFFFFF == 29 and self.u(a(3), 4):      # «без меня Windows упадёт»
            self.note("critical")
            return self.ret(OK)
        return self.on_fake(a)

    def sys_queryproc(self, a):
        h = a(1)
        cls, buf, n = a(2) & 0xFFFFFFFF, a(3), a(4) & 0xFFFFFFFF
        if cls == 4 and n >= 32 and (self.me(h) or self.fake(h)):      # когда запущена и сколько процессора съела
            self.clock()
            now = self.filetime()
            began = self.birth(None if self.me(h) else self.pids.get(h) or self.kid.get(h, (None,))[0])
            used = 312500 + (now - began) // 40 // 156250 * 156250
            self.app.write_memory(buf, struct.pack("<qqqq", began, 0, used, used * 2))
            self.put(a(5), 32, 4)
            return self.ret(OK)
        if self.me(h):
            if cls == 0 and n == 48:                       # у программы, которую запустил человек, родитель — проводник
                teb = self.app.read_register(self.R.gs_base)
                self.app.write_memory(buf, struct.pack("<QQQQQQ", 0x103, self.u(teb + 0x60), 0xFF, 8, self.u(teb + 0x40), self.shell_pid))
                self.put(a(5), 48, 4)
                return self.ret(OK)
            if cls == 30 and n == 8:                       # «нет отладчика»: Windows при этом ещё и стирает номер
                if self.own_call():
                    self.note("odd", "Anti-debug check with ProcessDebugObjectHandle")
                self.put(buf, 0)
                self.put(a(5), 8, 4)
                return self.ret(0xC0000353)
        if not self.fake(h):
            return None
        if cls in (27, 43, 60):                            # где лежит чужая программа и как запущена
            name = self.victim(h)
            way = ("C:\\Windows\\" if name.lower() == "explorer.exe" else self.face["home"] + "\\AppData\\Roaming\\Telegram Desktop\\" if name == "Telegram.exe" else self.face["home"] + "\\AppData\\Local\\Discord\\app-1.0.9175\\" if name == "Discord.exe"
                   else "C:\\Program Files\\Google\\Chrome\\Application\\" if name == "chrome.exe" else "C:\\Program Files (x86)\\Steam\\" if name.startswith("steam") else "C:\\Program Files\\Microsoft Office\\root\\Office16\\" if name == "WINWORD.EXE"
                   else self.face["home"] + "\\AppData\\Local\\Microsoft\\OneDrive\\" if name == "OneDrive.exe" else "C:\\Windows\\System32\\") + name
            t = ("\\Device\\HarddiskVolume3" + way[2:] if cls == 27 else f'"{way}"' if cls == 60 else way).encode("utf-16le")
            self.put(a(5), 18 + len(t), 4)
            if n < 18 + len(t):
                return self.ret(TOO_SMALL)
            self.app.write_memory(buf, struct.pack("<HHIQ", len(t), len(t) + 2, 0, buf + 16) + t + b"\0\0")
            return self.ret(OK)
        if cls == 0 and n >= 48:
            self.app.write_memory(buf, struct.pack("<QQQQQQ", 0 if h in self.kid and not self.kid[h][1] else 0x103, PEB, 0xFF, 8, self.kid[h][0] if h in self.kid else self.pids.get(h, 0), next((x[2] for x in self.procs if x[1] == self.pids.get(h)), self.shell_pid)))
            self.put(a(5), 48, 4)
            return self.ret(OK)
        if cls == 37 and n >= 64:                          # сведения об образе: чужая программа той же разрядности, что и наша
            b = struct.pack("<QQQQIHHIHHHBBIII", self.image() + 0x1000, 0, 0x80000, 0x4000, 2, 0, 10, 10, 0x22, 0x8140 if self.wow else 0xC160, 0x14C if self.wow else 0x8664, 1, 0, 0, 0x50000, 0)
            self.app.write_memory(buf, b.ljust(64, b"\0"))
            self.put(a(5), 64, 4)
            return self.ret(OK)
        if cls == 26:
            self.put(buf, 0x2F1000 if self.wow else 0)
            return self.ret(OK)
        return self.ret(DENIED)

    def sys_dup(self, a):
        h = a(2)
        if self.fake(h) or NEW_THREAD <= h < NEW_THREAD + 0x8000:
            self.put(a(4), h)
            return self.ret(OK)
        if self.me(a(1)) and self.me(a(3)) and a(4):
            if self.me(h):
                self.later(a(4), "self", "")
            elif h in self.h:
                self.later(a(4), *self.h[h])

    def sys_alloc(self, a):
        if self.fake(a(1)):
            size = self.u(a(4))
            base = self.u(a(2)) or self.fake_alloc
            self.fake_alloc += (size + 0x1FFFF) & ~0xFFFF
            self.put(a(2), base)
            self.note("remote_alloc", self.victim(a(1)), a(6) & 0xFFFFFFFF)
            return self.ret(OK)
        if a(6) & EXEC and self.me(a(1)):
            self.later(a(2), "exec", a(4))
        return None

    def sys_allocex(self, a):
        return self.sys_alloc(lambda i: a({4: 3, 6: 5}.get(i, i)))

    def sys_queryvm(self, a):
        """WriteProcessMemory сначала спрашивает, можно ли писать по адресу: отвечаем «да»."""
        if not self.fake(a(1)):
            return None
        if a(3) & 0xFFFFFFFF not in (0, 8) or a(5) < 48:
            return self.ret(INVALID)
        base = a(2) & ~0xFFF
        self.app.write_memory(a(4), struct.pack("<QQIIQIIII", base, base, 0x40, 0, 0x100000, 0x1000, 0x40, 0x20000, 0))
        self.put(a(6), 48)
        return self.ret(OK)

    def symbol(self, mod, addr):
        """Какую функцию библиотеки правят: ближайшая сверху."""
        best = (None, "")
        try:
            for e in mod[3].exports:
                if e.address <= addr and (best[0] is None or e.address > best[0]):
                    best = (e.address, e.name)
        except Exception:
            pass
        return best[1] or hex(addr - mod[1])

    def in_code(self, mod, addr, size=1):
        """Адрес внутри раздела с кодом? Свои данные библиотека при запуске меняет сама, это не правка."""
        if mod[1] not in self.code:
            pe = mod[1] + self.u(mod[1] + 0x3C, 4)
            n, opt = self.u(pe + 6, 2), self.u(pe + 20, 2)
            rows = [struct.unpack("<8sIIIIIIHHI", self.mem(pe + 24 + opt + i * 40, 40)) for i in range(min(n, 40))]
            self.code[mod[1]] = [(mod[1] + x[2], mod[1] + x[2] + x[1]) for x in rows if x[9] & 0x20000000]
        return any(lo < (addr + size + 0xFFF & ~0xFFF) and (addr & ~0xFFF) < hi for lo, hi in self.code[mod[1]])

    def sys_writemem(self, a):
        h, n = a(1), a(4)
        if not self.fake(h):
            at = a(2)
            mod = next((m for m in self.mods if m[1] <= at < m[1] + m[2]), None) if self.me(h) else None
            if mod and mod[0].lower() in SYSTEM_DLLS and self.in_code(mod, at, n) and self.from_main():
                self.note("patch_dll", mod[0], self.symbol(mod, at))
            return None
        self.note("remote_write", self.victim(h))
        data = self.mem(a(3), min(n, MAX_DUMP))
        self.payload[h] = self.payload.get(h, 0) + len(data)
        if len(data) >= 256 and self.payload[h] < MAX_DUMP:
            self.dump(data, "inject")
        self.put(a(5), n)
        return self.ret(OK)

    def sys_readmem(self, a):
        if not self.fake(a(1)):
            return None
        n = min(a(4), 1 << 20)
        at, data = a(2), b"\0" * n
        if self.main and self.image() <= at < self.image() + self.main[2]:      # образ жертвы: показываем настоящий заголовок программы
            try:
                data = self.mem(self.main[1] + at - self.image(), min(n, self.image() + self.main[2] - at)).ljust(n, b"\0")
            except Exception:
                pass
        else:                                              # адрес образа в описании процесса: его читают и отдельно, и вместе со всем описанием
            buf = bytearray(data)
            for where in (PEB + 0x10, PEB + 0x1008):
                for i, x in enumerate(self.image().to_bytes(8, "little")):
                    if 0 <= where + i - at < n:
                        buf[where + i - at] = x
            data = bytes(buf)
        self.app.write_memory(a(3), data)
        self.put(a(5), n)
        return self.ret(OK)

    def sys_protect(self, a):
        if self.fake(a(1)):
            return self.ret(OK)
        base, size, prot = self.u(a(2)), self.u(a(3)), a(4) & 0xFFFFFFFF
        if not self.me(a(1)):
            return None
        mod = next((m for m in self.mods if m[1] <= base < m[1] + m[2]), None)
        if mod and prot & 0xCC and mod[0].lower() in SYSTEM_DLLS:
            if self.in_code(mod, base, size) and self.from_main():
                self.note("patch_dll", mod[0], self.symbol(mod, base))
        elif mod and mod is not self.main and prot & 0xCC and self.in_code(mod, base, size) and self.from_main():
            self.exec[base] = max(size, self.exec.get(base, 0))         # чужая библиотека, поверх которой пишут свой код
        elif not mod and prot & EXEC and size:
            self.exec[base] = max(size, self.exec.get(base, 0))
            self.grab(base, size)
        return None

    def from_main(self):
        """Вызов пришёл из самой программы (или из её памяти), а не из системной библиотеки. Смотрим несколько адресов возврата."""
        sp, w = self.app.read_register(self.R.rsp), 8
        if self.wow:                                       # стек 32-битной программы: его вершина записана в запасе потока (TEB, ячейка 1)
            sp, w = self.u(self.u(self.app.read_register(self.R.gs_base) + 0x1488) + 0xC8, 4), 4
        for i in range(0, 60 if w == 8 else 120):
            v = self.u(sp + i * w, w)
            m = next((m for m in self.mods if m[1] <= v < m[1] + m[2]), None)
            # на стеке лежат и просто адреса — например, того места, которое правят: нужен именно адрес возврата, перед ним команда вызова
            if m and m[0].lower() not in ("ntdll.dll", "kernelbase.dll", "kernel32.dll", "wow64.dll", "wow64cpu.dll") and self.returns(m, v):
                return bool(self.main and m[1] == self.main[1]) or m[0].lower() in self.near
            if not m and any(b <= v < b + n for b, n in self.exec.items()):
                return True                                # код, который программа распаковала себе в память
        return False

    def returns(self, m, v):
        try:
            b = self.mem(v - 7, 7)
        except Exception:
            return False
        return self.in_code(m, v) and len(b) == 7 and (b[2] == 0xE8 or any(b[7 - k] == 0xFF and b[8 - k] >> 3 & 7 == 2 for k in (2, 3, 4, 6, 7)))

    def sys_newthread(self, a):
        h = a(4)
        if not self.fake(h):
            return None
        self.note("remote_thread", self.victim(h))
        t = NEW_THREAD + (h & 0x7FFF)
        self.h[t] = ("thread", self.victim(h))
        self.put(a(1), t)
        return self.ret(OK)

    def sys_catalog(self, a):
        """Общая страница компонентов Windows. Без неё на новых сборках не работает ни один компонент: ни язык скриптов, ни планировщик."""
        name = str(self.oa(a(3)))
        if not name.endswith("ComCatalogCache__"):
            return None
        self.put(a(1), CATALOG)
        return self.ret(OK)

    def sys_mapview(self, a):
        if a(1) == CATALOG:                                   # кто создал, версия каталога, сколько раз открыт
            if not self.catalog:
                self.catalog = self.app.memory.allocate_memory(0x1000, self.sg.MemoryPermission.read, start=0x21000000 if self.wow else 0)
                self.app.write_memory(self.catalog, struct.pack("<QQQ", 1236, 22, 1))
            self.put(a(3), self.catalog)
            self.put(a(7), 0x1000)
            return self.ret(OK)
        h = a(2)
        if not self.fake(h):
            return None
        self.note("remote_write", self.victim(h))
        self.fake_alloc += 0x1000000
        self.put(a(3), self.fake_alloc)
        return self.ret(OK)

    def sys_fakethread(self, kind):
        def f(a):
            if NEW_THREAD <= a(1) < NEW_THREAD + 0x8000:
                if kind:
                    self.note(kind, self.victim(a(1)))
                return self.ret(OK)
        return f

    def sys_setthread(self, a):
        """32-битная программа меняет регистры чужого потока не через NtSetContextThread, а так (класс 0x1D)."""
        if not NEW_THREAD <= a(1) < NEW_THREAD + 0x8000:
            return None
        if a(2) & 0xFFFFFFFF == 0x1D:
            self.note("remote_context", self.victim(a(1)))
        return self.ret(OK)

    def sys_close(self, a):
        h = a(1)
        if h in self.pids:
            del self.pids[h]
            self.h.pop(h, None)
            return self.ret(OK)
        self.timers.pop(h, None)
        if h == CATALOG or self.fake(h) or NEW_THREAD <= h < NEW_THREAD + 0x8000 or DISK <= h < DISK + 0x100:
            return self.ret(OK)
        self.h.pop(h, None)

    def sys_wait(self, a):
        h = a(1)
        if self.fake(h) or NEW_THREAD <= h < NEW_THREAD + 0x8000:
            return self.ret(OK)
        self.wait(3, a(3))

    def sys_exit(self, a):
        h = a(1)
        if self.fake(h):
            self.note("kill_process", self.victim(h))
            return self.ret(OK)
        if h in SELF or h == 0:
            self.snapshot()

    def sys_mutant(self, a):
        n = self.oa(a(3))
        if n:
            self.note("mutex", n)

    def sys_sleep(self, a):
        try:
            t = self.when(a(2)) if a(2) else 0
            if not a(2):
                return self.ret(0xC0000005)                       # Windows на это отвечает ошибкой, и программы так проверяют подмену
        except Exception:
            return self.ret(0xC0000005)
        if t is not None and t - self.ms <= 0.0001:               # Sleep(0): просто уступить место; срок уже прошёл — вернуться сразу
            return self.ret(OK) if struct.unpack("<q", self.mem(a(2), 8))[0] > 0 else None
        t = self.wait(2, a(2))
        if t is not None and t - self.ms > 60000:                 # дольше минуты
            self.note("sleep", int((t - self.ms) // 1000))

    def sys_loaddriver(self, a):
        self.note("load_driver", self.ustr(a(1)))
        return self.ret(DENIED)

    # ---- снимки памяти
    def dump(self, data, kind):
        if len(data) < 256 or self.dumped + len(data) > MAX_DUMPS or len(self.dumps) >= (40 if kind != "exec" else 32) or data.count(0) == len(data):
            return
        key = hash(data)
        if any(d["key"] == key for d in self.dumps):
            return
        name = f"mem{len(self.dumps)}.bin"
        with open(os.path.join(self.job["out"], name), "wb") as f:
            f.write(data.translate(XOR))
        self.dumped += len(data)
        self.dumps.append({"file": name, "kind": kind, "size": len(data), "key": key})

    def grab(self, base, size):
        try:
            data = self.mem(base, min(size, MAX_DUMP))
            self.backdoor(base, data)
            self.dump(data, "exec")
        except Exception:
            pass

    def snapshot(self):
        """Программа к концу прогона распакована: снимаем её образ и всю исполняемую память."""
        if getattr(self, "snapped", False):
            return
        self.snapped = True
        for base, size in list(self.exec.items())[:30]:
            self.grab(base, size)
        if self.main:
            out, a, end = [], self.main[1], self.main[1] + min(self.main[2], MAX_DUMP)
            while a < end:
                n = min(65536, end - a)
                try:
                    out.append(self.mem(a, n))
                except Exception:
                    out.append(b"".join(self.page(a + i) for i in range(0, n, 4096)))
                a += n
            self.dump(b"".join(out), "image")

    def page(self, a):
        try:
            return self.mem(a, 4096)
        except Exception:
            return b"\0" * 4096

    # ---- функции Windows: здесь изображаем успех, чтобы программа показала следующий шаг
    def apis(self):
        app, sg, c = self.app, self.sg, ctypes
        P = c.c_void_p

        def hook(names, params, fn):
            for n in names.split():
                @sg.windows.api_call(cc=sg.CallingConvention.stdcall, params=params)
                def cb(call, p, fn=fn, n=n):
                    try:
                        r = fn(p, n[-1] == "W")
                    except Exception as e:
                        self.cnt["!api " + type(e).__name__] += 1
                        return None
                    if r is None:
                        return None
                    call.return_value = r
                    return sg.ApiContinuation.intercept
                app.hooks.apis[n] = cb
        wide64 = not self.wow
        ptr = 8 if wide64 else 4

        def ask(names, params, fn, always=False):
            hook(names, params, lambda p, w: fn(p) if always or self.own_call() else None)

        def mouse(p):                                      # рука на мыши: курсор каждые полсекунды в новом месте
            k = int(self.ms // 500)
            if self.point:
                app.write_memory(p[0], struct.pack("<ii", self.point[0] + k % 3, self.point[1] + k % 2))
                return 1
            app.write_memory(p[0], struct.pack("<ii", 700 + k * 137 % 500, 400 + k * 89 % 300))
            return 1

        def pressed(p):                                    # GetAsyncKeyState: клавиши нажимаются по одной, как при наборе
            if 0x30 <= p[0] & 0xFF <= 0x5A:                # Shift и мышь спрашивают все, а буквы — не все
                self.note("keys")
            if p[0] & 0xFF == 1:
                return 0x8000 if self.ms % 1400 < 90 else 0
            n = int(self.ms // 150)
            if p[0] & 0xFF != ord(self.typed_text[n % len(self.typed_text)]) or self.ms % 150 > 70:
                return 0
            fresh, self.key = n != self.key, n
            return 0x8001 if fresh else 0x8000

        def window_of(p):
            x = win(p[0])
            if not x:
                return None
            if p[1]:
                self.put(p[1], x[3], 4)
            return self.tids[x[3]][0]

        def win(h):
            return next((x for x in self.wins if x[0] == h & 0xFFFFFFFF), None)

        def words(i):                                      # заголовок (2) или вид окна (1)
            def f(p, w):
                x = win(p[0])
                if not x:
                    return None
                n = p[2] & 0xFFFFFFFF
                if n and p[1]:
                    t = x[i][:n - 1] + "\0"
                    app.write_memory(p[1], t.encode("utf-16le" if w else "cp1252", "replace"))
                return min(len(x[i]), max(n - 1, 0))
            return f

        def find(skip):
            def f(p, w):
                p = p[skip:]
                cls = self.wz(p[0], 80, w).lower() if p[0] > 0xFFFF else None
                name = self.wz(p[1], 200, w).lower() if p[1] else None
                if skip and p[-1] is None or cls is None and name is None:
                    return None
                x = next((x for x in self.wins if (cls is None or x[1].lower() == cls) and (name is None or x[2].lower() == name)), None)
                return x[0] if x else None
            return f

        def front(_):                                      # человек время от времени переключается между окнами
            if self.own_wins:
                return None
            k = int(self.ms // 20000)
            seen = [x for x in self.wins if x[2] and x[1] in ("Chrome_WidgetWin_1", "Qt51517QWindowIcon", "CabinetWClass", "OpusApp", "SDL_app")]
            return seen[k % len(seen)][0]

        def place(p, _):
            if not win(p[0]):
                return None
            kind = win(p[0])[1]
            app.write_memory(p[1], struct.pack("<4i", *{"Shell_TrayWnd": (0, 1032, 1920, 1080), "Progman": (0, 0, 1920, 1080), "WorkerW": (0, 0, 1920, 1080), "IME": (0, 0, 0, 0), "MSCTFIME UI": (0, 0, 0, 0), "tooltips_class32": (0, 0, 0, 0),
                                                   "CabinetWClass": (312, 141, 1448, 823), "Qt51517QWindowIcon": (1030, 96, 1846, 912)}.get(kind, (0, 0, 1920, 1032))))
            return 1
        self.stubs = at = app.memory.allocate_memory(0x1000, sg.MemoryPermission.all, start=0x22000000 if self.wow else 0)
        if wide64:                                         # перебор окон: для каждого вызываем функцию программы
            app.write_memory(at, bytes.fromhex("5356574883EC204889CB4889D748BE") + struct.pack("<Q", at + 0x100) + bytes.fromhex("488B0E4885C9740F4883C6084889FAFFD385C07407EBE9B8010000004883C4205F5E5BC3"))
        else:
            app.write_memory(at, bytes.fromhex("53568B5C240CBE") + struct.pack("<I", at + 0x100) + bytes.fromhex("8B0685C0741083C604FF74241050FFD385C07407EBEAB8010000005E5BC20800"))

        def every(p, _):
            hs = self.own_wins + [x[0] for x in self.wins]
            app.write_memory(at + 0x100, b"".join(h.to_bytes(ptr, "little") for h in hs) + bytes(ptr))
            app.write_register(self.R.rip, at)
        hook("EnumWindows", [P] * 2, every)
        hook("GetWindowTextW GetWindowTextA", [P] * 3, words(2))
        hook("GetClassNameW GetClassNameA", [P] * 3, words(1))
        hook("GetWindowTextLengthW GetWindowTextLengthA", [P], lambda p, w: len(win(p[0])[2]) if win(p[0]) else None)
        hook("IsWindow", [P], lambda p, w: 1 if win(p[0]) else None)
        hook("IsWindowVisible", [P], lambda p, w: int(win(p[0])[1] not in ("IME", "MSCTFIME UI", "tooltips_class32", "WorkerW")) if win(p[0]) else None)
        hook("GetWindowRect", [P] * 2, place)
        hook("FindWindowW FindWindowA", [P] * 2, find(0))
        hook("FindWindowExW FindWindowExA", [P] * 4, lambda p, w: find(2)(p, w) if not p[0] and not p[1] else None)
        ask("GetForegroundWindow", [], front, True)
        ask("GetSystemMetrics", [P], lambda p: 1 if p[0] & 0xFFFFFFFF == 80 else None, True)
        ask("waveOutGetNumDevs", [], lambda p: 1, True)
        ask("GetPhysicallyInstalledSystemMemory", [P], lambda p: (self.put(p[0], self.hw["ram"] << 10, 8), 1)[1], True)
        ask("waveInGetNumDevs", [], lambda p: 1, True)

        def adapters(p):
            """Сетевая карта обычного ПК."""
            hw, z = self.hw, ptr
            mac, ip, gw = bytes.fromhex(hw["mac"]), hw["ip"], hw["gate"]
            sock = lambda t: struct.pack("<HH4s8x", 2, 0, bytes(map(int, t.split("."))))      # noqa: E731
            size, room = 0x600, self.u(p[4], 4)
            self.put(p[4], size, 4)
            if not p[3] or room < size:
                return 111
            b, at = bytearray(size), p[3]
            uni, gat, dns_, s1, s2, name, suf, desc, fr = 0x200, 0x250, 0x280, 0x2B0, 0x2C0, 0x2E0, 0x320, 0x340, 0x3C0
            ln, o = (448, (16, 24, 48, 56, 64, 72, 80, 88, 92, 96, 100, 104, 184, 192, 208, 216, 224, 248, 252, 268)) if z == 8 else (376, (12, 16, 28, 32, 36, 40, 44, 52, 56, 60, 64, 68, 144, 152, 164, 168, 176, 192, 196, 212))
            put = lambda off, v, n=z: b.__setitem__(slice(off, off + n), int(v).to_bytes(n, "little"))      # noqa: E731
            put(0, ln, 4), put(4, 7, 4)
            for off, v in zip(o[:6], (name, uni, dns_, suf, desc, fr)):
                put(off, at + v)
            b[o[6]:o[6] + 6] = mac
            for off, v, n in ((o[7], 6, 4), (o[8], 0xC5, 4), (o[9], 1500, 4), (o[10], 6, 4), (o[11], 1, 4), (o[12], 10 ** 9, 8), (o[13], 10 ** 9, 8), (o[15], 25, 4), (o[16], 0x0006000001000000, 8), (o[17], 1, 4), (o[19], 1, 4)):
                put(off, v, n)
            put(o[14], at + gat if p[1] & 0x80 else 0)
            put(uni, 64 if z == 8 else 48, 4), put(uni + 4, 1, 4)
            k = 32 if z == 8 else 20
            put(uni + 8 + z, at + s1), put(uni + 8 + 2 * z, 16, 4)
            for i, v in enumerate((3, 3, 4, 86000, 86000, 86400)):
                put(uni + k + i * 4, v, 4)
            put(uni + k + 24, 24, 1)
            for q in (gat, dns_):
                put(q, 32 if z == 8 else 24, 4), put(q + 8 + z, at + s2), put(q + 8 + 2 * z, 16, 4)
            b[s1:s1 + 16], b[s2:s2 + 16] = sock(ip), sock(gw)
            for off, t in ((name, hw["net_guid"].encode() + b"\0"), (desc, (hw["net"] + "\0").encode("utf-16le")), (fr, "Ethernet\0".encode("utf-16le"))):
                b[off:off + len(t)] = t
            app.write_memory(at, bytes(b))
            return 0

        def old_adapters(p):
            hw, z = self.hw, ptr
            size = 704 if z == 8 else 640
            room = self.u(p[1], 4)
            self.put(p[1], size, 4)
            if not p[0] or room < size:
                return 111
            b = bytearray(size)
            o = (12, 272, 404, 408, 416, 420, 424, 448, 464, 496, 512, 544, 688, 696) if z == 8 else (8, 268, 400, 404, 412, 416, 420, 432, 448, 472, 488, 512, 632, 636)
            for off, t in ((o[0], hw["net_guid"].encode()), (o[1], hw["net"].encode()), (o[3], bytes.fromhex(hw["mac"])), (o[7], hw["ip"].encode()), (o[8], b"255.255.255.0"), (o[9], hw["gate"].encode()), (o[10], b"255.255.255.255"), (o[11], hw["gate"].encode())):
                b[off:off + len(t)] = t
            for off, v in ((o[2], 6), (o[4], 7), (o[5], 6), (o[6], 1), (o[12], int(self.born)), (o[13], int(self.born) + 86400)):
                b[off:off + 4] = v.to_bytes(4, "little")
            app.write_memory(p[0], bytes(b))
            return 0
        ask("GetAdaptersAddresses", [P] * 5, lambda p: adapters(p) if p[0] & 0xFFFFFFFF in (0, 2) else None, True)
        ask("GetAdaptersInfo", [P] * 2, old_adapters, True)
        ask("GetCursorPos", [P], mouse, True)
        ask("GetLastInputInfo", [P], lambda p: (self.put(p[0] + 4, int(self.ms) // 90 * 90 if self.ms % 4000 < 3000 else int(self.ms // 4000) * 4000 + 2970, 4), 1)[1], True)
        ask("GetPwrCapabilities", [P], lambda p: (app.write_memory(p[0], bytes((1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 5, 100)).ljust(76, b"\0")), 1)[1], True)

        ask("GetAsyncKeyState", [P], pressed)
        ask("GetShellWindow", [], lambda p: self.shell, True)
        ask("GetWindowThreadProcessId", [P, P], window_of, True)

        def kid(exe, line, extra=0):
            self.kids += 1
            h = NEW_PROC + 0x7000 + self.kids * 8
            self.h[h] = ("process", os.path.basename((exe or line.split(" ")[0]).strip('"')) or "?")
            self.h[NEW_THREAD + (h & 0x7FFF)] = ("thread", self.h[h][1])
            self.note("run", exe, line, extra)
            return h

        def create(p, _):
            h = kid(self.wz(p[1]), self.wz(p[2], 8192), p[6] & 0xFFFFFFFF)
            pid = 12000 + self.kids * 8
            self.kid[h] = (pid, bool(p[6] & 4))
            if p[10]:
                app.write_memory(p[10], struct.pack("<QQII" if wide64 else "<IIII", h, NEW_THREAD + (h & 0x7FFF), pid, pid + 4))
            return 1
        hook("CreateProcessInternalW", [P] * 12, create)

        def shell(p, _):
            a = p[0]
            off = (16, 24, 32, 48, 56, 104) if wide64 else (12, 16, 20, 28, 32, 56)
            verb, file, args = (self.wz(self.u(a + o, ptr), 8192) for o in off[:3])
            h = kid(file, f'"{file}" {args}'.strip(), 0)
            self.kid[h] = (12000 + self.kids * 8, False)
            if verb.lower() == "runas":
                self.note("runas", file)
            self.put(a + off[4], 42, ptr)
            if self.u(a + 4, 4) & 0x40:
                self.put(a + off[5], h, ptr)
            return 1
        hook("ShellExecuteExW", [P], shell)

        # службы
        SC = 0x5C0010
        hook("OpenSCManagerW OpenSCManagerA", [P] * 3, lambda p, w: SC)

        def fail(code):                                    # GetLastError: ячейка в описании потока
            teb = app.read_register(self.R.gs_base)
            self.put(teb + (0x2034 if self.wow else 0x68), code, 4)
            return 0

        def service(name):
            h = next((h for h, n in self.svc.items() if n.lower() == name.lower()), SC + 8 + len(self.svc) * 8)
            self.svc[h] = name
            return h

        def open_service(p, w):
            name = self.wz(p[1], wide=w)
            self.note("service_open", name)
            return service(name) if name.lower() in SERVICES or name in self.svc.values() else fail(1060)

        def new_service(p, w):
            self.note("service_new", self.wz(p[1], wide=w), self.wz(p[7], wide=w), p[4] & 0xFFFFFFFF)
            return service(self.wz(p[1], wide=w))

        def state(at, h):
            if at:
                app.write_memory(at, struct.pack("<7I", 0x10, 1 if h in self.stopped else 4, 0 if h in self.stopped else 1, 0, 0, 0, 0))
            return 1

        def control(p, _):
            self.note("service_ctl", self.svc.get(p[0], "?"), p[1] & 0xFFFFFFFF)
            if p[1] & 0xFFFFFFFF == 1:
                self.stopped.add(p[0])
            return state(p[2], p[0])

        def query(p, _):
            self.put(p[4], 36, 4)
            return state(p[2], p[0]) if p[3] & 0xFFFFFFFF >= 36 else fail(122)
        hook("OpenServiceW OpenServiceA", [P] * 3, open_service)
        hook("CreateServiceW CreateServiceA", [P] * 13, new_service)
        hook("StartServiceW StartServiceA", [P] * 3, lambda p, w: (self.note("service_start", self.svc.get(p[0], "?")), self.stopped.discard(p[0]), 1)[2])
        hook("ControlService", [P] * 3, control)
        hook("QueryServiceStatus", [P] * 2, lambda p, w: state(p[1], p[0]))
        hook("QueryServiceStatusEx", [P] * 5, query)
        hook("ChangeServiceConfigW ChangeServiceConfigA", [P] * 11, lambda p, w: (self.note("service_cfg", self.svc.get(p[0], "?"), p[2] & 0xFFFFFFFF),
                                                                                       p[4] and self.note("service_path", self.wz(p[4], wide=w), self.svc.get(p[0], "?")), 1)[2])
        hook("DeleteService", [P], lambda p, w: (self.note("service_ctl", self.svc.get(p[0], "?"), 99), 1)[1])
        hook("CloseServiceHandle", [P], lambda p, w: 1)

        # интернет: настоящей сети нет, «сервер» отвечает коротким безвредным файлом
        NET = 0xCC0000
        self.body = b""

        def answer(url):
            """Ответ, похожий на настоящий: адрес, проверка связи или безвредный обрывок программы, который не запустится."""
            low = url.lower()
            if re.search(r"ipify|icanhazip|ifconfig\.|ipinfo|checkip|myip|api\.ip", low):
                return self.face["ip"].encode()
            if "msftconnecttest" in low or "msftncsi" in low:
                return b"Microsoft Connect Test" if "connecttest" in low else b"Microsoft NCSI"
            return STUB

        def net(url):
            self.note("net", url)
            if not self.exists(url):
                return fail(12007)                         # «сервер не найден»
            self.body = answer(url)
            self.net_left[NET + 16] = len(self.body)
            return NET + 16

        def read(p, _):
            left = self.net_left.get(NET + 16, 0)
            n = min(left, p[2] & 0xFFFFFFFF)
            if n:
                app.write_memory(p[1], self.body[len(self.body) - left:len(self.body) - left + n])
            self.net_left[NET + 16] = left - n
            self.put(p[3], n, 4)
            return 1

        def avail(p, _):
            self.put(p[1], self.net_left.get(NET + 16, 0), 4)
            return 1

        def status(p, w, buf=2, ln=3):
            q = p[1] & 0xFFFFFFFF
            need = 4 if q & 0x20000000 else 8 if w else 4
            if q & 0xFFFF == 19 and p[ln] and (not p[buf] or self.u(p[ln], 4) < need):      # сначала спрашивают, сколько места нужно
                self.put(p[ln], need, 4)
                return fail(122)
            if q & 0xFFFF == 19 and p[buf]:
                if q & 0x20000000:
                    self.put(p[buf], 200, 4)
                    self.put(p[ln], 4, 4)
                else:
                    s = "200\0".encode("utf-16le" if w else "ascii")
                    app.write_memory(p[buf], s)
                    self.put(p[ln], len(s) - (2 if w else 1), 4)
                return 1
            n = len(self.body)
            text = {1: "text/html", 5: str(n), 20: "OK", 21: f"HTTP/1.1 200 OK\0Content-Type: text/html\0Content-Length: {n}\0",
                    22: f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {n}\r\n\r\n"}.get(q & 0xFFFF)
            if text is None or not p[ln]:
                return fail(12150)                         # такого заголовка нет
            if q & 0x28000000:
                if q & 0xFFFF != 5:
                    return fail(12150)
                size = 8 if q & 0x08000000 else 4
                if not p[buf] or self.u(p[ln], 4) < size:
                    self.put(p[ln], size, 4)
                    return fail(122)
                self.put(p[buf], n, size), self.put(p[ln], size, 4)
                return 1
            s, z = (text + "\0").encode("utf-16le" if w else "ascii"), 2 if w else 1
            if not p[buf] or self.u(p[ln], 4) < len(s):
                self.put(p[ln], len(s), 4)
                return fail(122)
            app.write_memory(p[buf], s)
            self.put(p[ln], len(s) - z, 4)
            return 1
        host = {}

        # программа просит сообщать о ходе загрузки своей функцией: зовём её вместо настоящего WinHTTP
        tell, told = {"cb": 0, "ctx": 0, "async": False, "mask": 0}, self.stubs + 0x700
        for i, back in enumerate((28, 8, 16)):
            code = bytes.fromhex("534883EC3048BB") + struct.pack("<Q", told) + bytes.fromhex("488B0B488B5308448B43104C8B4B188B432089442420FF5328B8010000004883C4305BC3") if wide64 else (
                bytes.fromhex("53BB") + struct.pack("<I", told) + bytes.fromhex("FF7320FF7318FF7310FF7308FF33FF5328B8010000005BC2") + struct.pack("<H", back))
            app.write_memory(self.stubs + 0x600 + i * 0x50, code)

        def report(which, code, info=0, size=0):
            if not (tell["async"] and tell["cb"] and tell["mask"] & code):
                return 1
            app.write_memory(told, struct.pack("<6Q", NET + 16, tell["ctx"], code, info, size, tell["cb"]))
            app.write_register(self.R.rip, self.stubs + 0x600 + which * 0x50)
            return None

        def tell_to(p, _):
            old, tell["cb"], tell["mask"] = tell["cb"], p[1], p[2] & 0xFFFFFFFF
            return old

        def option(p, _):
            if p[1] & 0xFFFFFFFF == 45 and p[2]:           # метка, с которой программу позовут
                tell["ctx"] = self.u(p[2], ptr)
            return 1

        def wsend(p, w):
            r = send(p, w)
            if r != 1:
                return r
            tell["ctx"] = p[6] or tell["ctx"]
            return report(0, 0x400000)

        def wread(p, w):
            n = min(self.net_left.get(NET + 16, 0), p[2] & 0xFFFFFFFF)
            if tell["async"]:
                if n:
                    left = self.net_left[NET + 16]
                    app.write_memory(p[1], self.body[len(self.body) - left:len(self.body) - left + n])
                    self.net_left[NET + 16] = left - n
                return report(2, 0x80000, p[1], n)
            return read(p, w)

        def wavail(p, w):
            self.put(told + 0x40, self.net_left.get(NET + 16, 0), 4)
            if p[1]:
                avail(p, w)
            return report(1, 0x40000, told + 0x40, 4)

        def wopen(p, _):
            tell["async"] = bool(p[4] & 0x10000000)
            return NET + 4

        def connect(p, w):
            host["h"] = self.wz(p[1], wide=w)
            self.note("net", host["h"] + ":" + str(p[2] & 0xFFFF))
            return NET + 8

        def request(p, w):
            s = "https" if (p[6] or 0) & 0x800000 else "http"
            verb = self.wz(p[1], wide=w) or "GET"
            path = self.wz(p[2], wide=w)
            self.note("http", verb, s + "://" + host.get("h", "?") + ("" if path.startswith("/") else "/") + path)
            url = s + "://" + host.get("h", "?") + ("" if path.startswith("/") else "/") + path
            return net(url) or NET + 16                    # не найденный сайт выясняется при отправке, а не раньше
        # обычные соединения: на том конце отвечает «сервер», поэтому вор успевает показать, что и куда он шлёт
        talk, slow, native = {}, set(), set()

        def oops(code):
            fail(code)
            return 0xFFFFFFFF

        def greet(port):
            return {21: b"220 FTP server ready\r\n", 25: b"220 mail ESMTP\r\n", 587: b"220 mail ESMTP\r\n", 2525: b"220 mail ESMTP\r\n",
                    22: b"SSH-2.0-OpenSSH_9.6\r\n", 110: b"+OK ready\r\n"}.get(port, b"")

        def peer(p, w):                                    # connect(сокет, адрес, длина)
            s, b = p[0], self.mem(p[1], min(max(p[2] & 0xFFFFFFFF, 16), 28)).ljust(28, b"\0")
            fam, port = int.from_bytes(b[:2], "little"), int.from_bytes(b[2:4], "big")
            if fam not in (2, 23) or s in native:
                return None
            ip = ".".join(map(str, b[4:8])) if fam == 2 else socket.inet_ntop(socket.AF_INET6, b[8:24])
            if ip.startswith(("127.", "0.")) or ip in ("::1", "::"):
                return None
            if s in talk:
                return oops(10056)
            self.note("socket", "connect", f"{ip}:{port}")
            talk[s] = {"ip": ip, "port": port, "addr": bytes(b[:16 if fam == 2 else 28]), "in": greet(port), "out": b"", "data": False, "end": False}
            self.ms += 0 if s in slow else 45
            return oops(10035) if s in slow else 0

        def reply(t, data):
            """Что ответил бы сервер. Почта и FTP нужны потому, что ими часто уносят пароли."""
            t["out"] = (t["out"] + data)[-8192:]
            port = t["port"]
            t["idle"] = 0
            if t.get("half") or re.match(rb"(?i)(?:get|post|put|head)\s", data):      # запрос часто шлют кусками: ждём его целиком
                data = t["half"] = (t.get("half", b"") + data)[:1 << 20]
                head, gap, rest = data.partition(b"\r\n\r\n")
                size = re.search(rb"(?i)\ncontent-length:\s*(\d{1,12})", head)
                if not gap or size and len(rest) < min(int(size.group(1)), 1 << 19):
                    return
                t["half"] = b""
            low = data[:4096].lower()
            m = re.match(rb"(get|post|put|head)\s+(\S{1,900})", low)
            if m:
                h = re.search(rb"\nhost:\s*([^\s:]{1,200})", data[:8192], re.I)
                url = "http://" + (h.group(1).decode("latin1") if h else t["ip"]) + data[m.start(2):m.end(2)].decode("latin1")
                self.note("http", m.group(1).decode().upper(), url)
                body = answer(url)
                t["in"] += b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + (b"" if m.group(1) == b"head" else body)
                t["end"] = True
            elif data[:2] == b"\x16\x03":                   # шифрованное соединение: имя сайта в нём видно
                m = re.search(rb"\0\0(..)(..)\0(..)([a-z0-9.\-]{4,200})", data, re.S | re.I)
                if m and int.from_bytes(m.group(1), "big") == int.from_bytes(m.group(2), "big") + 2 == int.from_bytes(m.group(3), "big") + 5:
                    self.note("net", m.group(4)[:int.from_bytes(m.group(3), "big")].decode("latin1") + f":{port}")
                t["end"] = True
            elif port in (25, 587, 2525):
                if t["data"]:
                    if b"\r\n.\r\n" in t["out"]:
                        t["data"], t["in"] = False, t["in"] + b"250 OK\r\n"
                    return
                if low.startswith((b"ehlo", b"helo")):
                    t["in"] += b"250-mail\r\n250 AUTH LOGIN PLAIN\r\n"
                elif low.startswith(b"auth login"):
                    t["in"] += b"334 UGFzc3dvcmQ6\r\n" if len(low.split()) > 2 else b"334 VXNlcm5hbWU6\r\n"
                    t["ask"] = 0 if len(low.split()) > 2 else 1
                elif t.get("ask") is not None and not low.startswith((b"mail", b"rcpt", b"data", b"quit")):
                    t["in"] += b"334 UGFzc3dvcmQ6\r\n" if t["ask"] else b"235 OK\r\n"
                    t["ask"] = t["ask"] - 1 if t["ask"] else None
                elif low.startswith(b"auth"):
                    t["in"] += b"235 OK\r\n"
                elif low.startswith(b"data"):
                    t["data"], t["out"], t["in"] = True, b"", t["in"] + b"354 go\r\n"
                else:
                    t["in"] += b"221 bye\r\n" if low.startswith(b"quit") else b"250 OK\r\n"
            elif port == 21:
                k = low[:4]
                t["in"] += {b"user": b"331 password\r\n", b"pass": b"230 OK\r\n", b"type": b"200 OK\r\n", b"epsv": b"229 (|||50021|)\r\n", b"syst": b"215 UNIX\r\n", b"quit": b"221 bye\r\n",
                            b"pasv": b"227 (" + t["ip"].replace(".", ",").encode() + b",195,101)\r\n", b"stor": b"150 go\r\n226 done\r\n", b"pwd\r": b'257 "/"\r\n'}.get(k, b"250 OK\r\n")

        def sent(s, data):
            t = talk[s]
            self.note("net_send", len(data))
            self.leaving(data)
            reply(t, data)
            return len(data)

        def got(s, room, peek=False):
            """→ байты, b"" (сервер закрыл) или None (ответа пока нет)"""
            t = talk[s]
            if t["in"]:
                out = t["in"][:room]
                t["in"] = t["in"] if peek else t["in"][len(out):]
                return out
            if t["end"]:
                return b""
            if s in slow:
                return None
            self.ms += 15000                               # сервер помолчал и разорвал соединение
            t["end"] = True
            return b""

        def recv(p, w):
            if p[0] not in talk:
                return None
            d = got(p[0], p[2] & 0x7FFFFFFF, bool(p[3] & 2))
            if d is None:
                return oops(10035)
            if d:
                app.write_memory(p[1], d)
            return len(d)

        def bufs(at, n):                                   # WSABUF: длина и адрес
            for i in range(min(n & 0xFFFFFFFF, 64)):
                b = self.mem(at + i * 2 * ptr, 2 * ptr)
                yield int.from_bytes(b[:4], "little"), int.from_bytes(b[ptr:], "little")

        def done(p, n):                                    # сколько передано: и сразу, и в записи для отложенного ответа
            if p[3]:
                self.put(p[3], n, 4)
            if p[5]:
                app.write_memory(p[5], (0).to_bytes(ptr, "little") + n.to_bytes(ptr, "little"))

        def wsa_send(p, w):
            if p[0] not in talk:
                return None
            done(p, sent(p[0], b"".join(self.mem(a, min(n, 1 << 20)) for n, a in bufs(p[1], p[2]))))
            return 0

        def wsa_recv(p, w):
            if p[0] not in talk:
                return None
            full, peek = 0, bool(p[4] and self.u(p[4], 4) & 2)
            for n, a in bufs(p[1], p[2]):
                d = got(p[0], n, peek) if not full or talk[p[0]]["in"] and not peek else b""
                if d is None:
                    return oops(10035)
                if d:
                    app.write_memory(a, d)
                full += len(d)
                if len(d) < n:
                    break
            if p[4]:
                self.put(p[4], 0, 4)
            done(p, full)
            return 0

        def select(p, w):
            sets = []
            for a in p[1:4]:
                n = min(self.u(a, 4), 64) if a else 0
                sets.append([self.u(a + ptr + i * ptr, ptr) for i in range(n)])
            every = [s for x in sets for s in x]
            if not every or not all(s in talk for s in every):
                return None
            ready = lambda: ([s for s in sets[0] if talk[s]["in"] or talk[s]["end"]], sets[1], [])      # noqa: E731
            r = ready()
            if not any(r):
                b = self.mem(p[4], 8) if p[4] else b""
                span = struct.unpack("<ii", b)[0] * 1000 + struct.unpack("<ii", b)[1] / 1000 if len(b) == 8 else 1e9
                if span < 0:
                    return oops(10022)
                self.ms += min(span, 15000)
                for s in sets[0]:                          # сервер молчит всего 15 секунд, даже если спрашивать его по чуть-чуть
                    talk[s]["idle"] = talk[s].get("idle", 0) + span
                    talk[s]["end"] = talk[s]["idle"] >= 15000
                if any(talk[s]["end"] for s in sets[0]):
                    r = ready()
            for a, x in zip(p[1:4], r):
                if a:
                    self.put(a, len(x), 4)
                    for i, s in enumerate(x):
                        self.put(a + ptr + i * ptr, s, ptr)
            return sum(map(len, r))

        def mode(p, w):                                    # ioctlsocket(FIONBIO) и FIONREAD
            c = p[1] & 0xFFFFFFFF
            if c == 0x8004667E:
                (slow.add if self.u(p[2], 4) else slow.discard)(p[0])
            elif c == 0x4004667F and p[0] in talk:
                self.put(p[2], len(talk[p[0]]["in"]), 4)
                return 0
            return None

        def whom(p, w):
            if p[0] not in talk:
                return None
            a = talk[p[0]]["addr"]
            if self.u(p[2], 4) < len(a):
                return oops(10014)
            app.write_memory(p[1], a)
            self.put(p[2], len(a), 4)
            return 0
        for names, n, fn in (("connect", 3, peer), ("WSAConnect", 7, peer), ("recv", 4, recv), ("WSASend", 7, wsa_send), ("WSARecv", 7, wsa_recv), ("select", 5, select), ("ioctlsocket", 3, mode),
                             ("getpeername", 3, whom), ("send", 4, lambda p, w: sent(p[0], self.mem(p[1], min(p[2] & 0x7FFFFFFF, 4 << 20))) if p[0] in talk else None),
                             ("shutdown", 2, lambda p, w: 0 if p[0] in talk else None),
                             ("WSAEventSelect", 3, lambda p, w: native.add(p[0]) if p[0] not in talk else None), ("WSAAsyncSelect", 4, lambda p, w: native.add(p[0]) if p[0] not in talk else None),
                             ("getsockopt", 5, lambda p, w: (self.put(p[3], 0, 4), 0)[1] if p[0] in talk and p[1] & 0xFFFF == 0xFFFF and p[2] & 0xFFFF == 0x1007 else None)):
            hook(names, [P] * n, lambda p, w, fn=fn: fn(p, w) if self.net_call() else None)

        hook("closesocket", [P], lambda p, w: (talk.pop(p[0], 0), slow.discard(p[0]), native.discard(p[0]), None)[3])

        # снимок экрана: картинку берут прямо с экрана, а не из своего окна
        screens = set()

        def screen_dc(p, _):
            at, wait = self.u(app.read_register(self.R.rsp), ptr), app.current_thread_id

            def back(*_):                                  # из этого же места берут и холст своего окна: верим только тому разу, который ждём
                if (wait_at := (app.current_thread_id, at)) in waits:
                    waits.discard(wait_at)
                    x = app.read_register(self.R.rax) & 0xFFFFFFFF
                    if x and len(screens) < 500:
                        screens.add(x)
            if at:
                waits.add((wait, at))
                if at not in self.after:
                    self.after[at] = app.hooks.memory_execution_at(at, back)

        def ours():
            """Холст просит программа, её библиотека или .NET, а не сама Windows."""
            at = self.u(app.read_register(self.R.rsp), ptr)
            m = next((m for m in self.mods if m[1] <= at < m[1] + m[2]), None)
            return self.own_code(at) or not m or bool(re.search(r"\\(?:assembly|microsoft\.net|gdiplus)", str(m[0]).lower().replace("/", "\\")))
        desk = lambda h: not h or h & 0xFFFFFFFF in tops      # noqa: E731
        tops, waits = set(), set()

        def top(_, __):
            at, who = self.u(app.read_register(self.R.rsp), ptr), app.current_thread_id
            if at and at not in self.after:
                self.after[at] = app.hooks.memory_execution_at(at, lambda *a: tops.add(app.read_register(self.R.rax) & 0xFFFFFFFF) if len(tops) < 3 and who == app.current_thread_id else None)
        hook("GetDesktopWindow", [], top)
        hook("ReleaseDC", [P] * 2, lambda p, w: screens.discard(p[1] & 0xFFFFFFFF))
        hook("DeleteDC", [P], lambda p, w: screens.discard(p[0] & 0xFFFFFFFF))

        def shot(p, _):
            wide, high = (max(p[i] & 0xFFFFFFFF, p[i + 5] & 0xFFFFFFFF if len(p) > 9 else 0) for i in (3, 4))
            if p[5] and p[5] & 0xFFFFFFFF in screens and wide >= 400 and high >= 300:
                self.note("screenshot")
            self.note("bitblt")
        hook("GetDC GetWindowDC", [P], lambda p, w: screen_dc(p, w) if desk(p[0]) and ours() else None)
        hook("GetDCEx", [P] * 3, lambda p, w: screen_dc(p, w) if desk(p[0]) and ours() else None)
        hook("CreateDCW CreateDCA", [P] * 4, lambda p, w: screen_dc(p, w) if (self.wz(p[0], wide=w) if p[0] else "").upper().startswith(("DISPLAY", "\\\\.\\DISPLAY")) and ours() else None)
        hook("StretchBlt", [P] * 11, shot)
        # на экране обычные обои, а не пустота: цвет плавно меняется от точки к точке
        hook("GetPixel", [P] * 3, lambda p, w: (0xFFFFFFFF if p[1] & 0xFFFFFFFF >= 1920 or p[2] & 0xFFFFFFFF >= 1080 else 0x5A3A1E + (p[1] & 0xFFFF) // 24 + ((p[2] & 0xFFFF) // 16 << 8)) if p[0] & 0xFFFFFFFF in screens else None)

        def com(p, _):
            g = self.mem(p[0], 16)
            name = COM.get(g[:4].hex()) if len(g) == 16 else None
            if name:
                self.note("com", name)
        hook("CoCreateInstance", [P] * 5, com)
        hook("CoCreateInstanceEx", [P] * 6, com)
        hook("CoGetClassObject", [P] * 5, com)
        hook("MkParseDisplayName", [P] * 4, lambda p, w: self.note("moniker", self.wz(p[1])))
        hook("CoGetObject", [P] * 4, lambda p, w: self.note("moniker", self.wz(p[0])))
        hook("InternetOpenW InternetOpenA", [P] * 5, lambda p, w: NET + 4)
        hook("InternetConnectW InternetConnectA", [P] * 8, connect)
        hook("HttpOpenRequestW HttpOpenRequestA", [P] * 8, request)
        hook("InternetOpenUrlW InternetOpenUrlA", [P] * 6, lambda p, w: net(self.wz(p[1], wide=w)))

        def fetch(p, w):
            """Скачать сразу в файл: безвредная «скачанная программа» и правда появляется на поддельном диске."""
            url, to = self.wz(p[1], wide=w), self.wz(p[2], wide=w)
            self.note("net", url)
            self.note("download", url, to)
            if not self.exists(url):
                return 0x800C0005
            low = os.path.normpath(to.replace("/", "\\")).lower()
            if re.match(r"c:\\[^:*?\"<>|]+$", low) and ".." not in low:
                at = os.path.join(job_root, "filesys", "c", low[3:])
                try:
                    os.makedirs(os.path.dirname(at), exist_ok=True)
                    with open(at, "wb") as f:
                        f.write(answer(url))
                except OSError:
                    pass
            return 0
        job_root = self.job["root"]

        def stream(p, _):                                  # отправка по частям
            n = p[2] & 0xFFFFFFFF
            self.note("net_send", n)
            self.leaving(self.mem(p[1], min(n, 1 << 20)))
            if p[3]:
                self.put(p[3], n, 4)
            return n
        hook("InternetWriteFile", [P] * 4, lambda p, w: (stream(p, w), 1)[1])
        hook("WinHttpWriteData", [P] * 4, lambda p, w: (self.put(told + 0x40, stream(p, w), 4), report(2, 0x100000, told + 0x40, 4))[1])
        hook("HttpSendRequestExW HttpSendRequestExA", [P] * 5, lambda p, w: 1)
        hook("HttpEndRequestW HttpEndRequestA", [P] * 4, lambda p, w: 1)

        def send(p, _):
            n = p[4] & 0xFFFFFFFF
            if n:                                          # попытка считается, даже если сервер вора не отвечает
                self.note("net_send", n)
                self.leaving(self.mem(p[3], min(n, 1 << 20)))
            return 1 if self.exists(host.get("h", "")) else fail(12007)
        hook("HttpSendRequestW HttpSendRequestA", [P] * 5, send)
        hook("InternetReadFile", [P] * 4, read)
        hook("InternetQueryDataAvailable", [P] * 4, avail)
        hook("HttpQueryInfoW HttpQueryInfoA", [P] * 5, status)
        hook("InternetSetOptionW InternetSetOptionA", [P] * 4, lambda p, w: 1)
        hook("InternetCloseHandle", [P], lambda p, w: 1)
        hook("InternetCheckConnectionW InternetCheckConnectionA", [P] * 3, lambda p, w: 1 if not p[0] else (self.note("net", self.wz(p[0], wide=w)), 1 if self.exists(self.wz(p[0], wide=w)) else fail(12007))[1])
        hook("InternetGetConnectedState", [P] * 2, lambda p, w: (self.put(p[0], 0x12, 4), 1)[1])
        hook("URLDownloadToFileW", [P] * 5, lambda p, w: fetch(p, True))
        hook("URLDownloadToFileA", [P] * 5, lambda p, w: fetch(p, False))
        hook("WinHttpOpen", [P] * 5, wopen)
        hook("WinHttpConnect", [P] * 4, lambda p, w: connect(p, True))
        hook("WinHttpOpenRequest", [P] * 7, lambda p, w: request(p, True))
        hook("WinHttpSendRequest", [P] * 7, wsend)
        hook("WinHttpReceiveResponse", [P] * 2, lambda p, w: report(1, 0x20000))
        hook("WinHttpReadData", [P] * 4, wread)
        hook("WinHttpQueryDataAvailable", [P] * 2, wavail)
        hook("WinHttpQueryHeaders", [P] * 6, lambda p, w: status(p, True, 3, 4))
        hook("WinHttpSetOption", [P] * 4, option)
        hook("WinHttpSetStatusCallback", [P] * 4, tell_to)
        hook("WinHttpAddRequestHeaders", [P] * 4, lambda p, w: 1)
        hook("WinHttpSetCredentials", [P] * 6, lambda p, w: 1)
        hook("WinHttpGetIEProxyConfigForCurrentUser", [P], lambda p, w: (app.write_memory(p[0], bytes(4 * ptr)), 1)[1])
        hook("WinHttpGetProxyForUrl", [P] * 4, lambda p, w: fail(12180))
        hook("HttpAddRequestHeadersW HttpAddRequestHeadersA", [P] * 4, lambda p, w: 1)
        hook("WinHttpSetTimeouts", [P] * 5, lambda p, w: 1)
        hook("WinHttpCloseHandle", [P], lambda p, w: 1)

        # окно с вопросом: нажимаем «Да» или «ОК» за человека
        def box(p, w):
            self.note("message", self.wz(p[1], 300, w), self.wz(p[2], 100, w))
            self.ms += 1700                                # человеку нужно время, чтобы прочитать
            self.asks = getattr(self, "asks", 0) + 1
            return {1: 1, 2: 5, 3: 6, 4: 6, 5: 4 if self.asks < 3 else 2, 6: 11}.get(p[3] & 0xF, 1)
        hook("MessageBoxW MessageBoxA", [P] * 4, box)
        hook("MessageBoxExW MessageBoxExA", [P] * 5, box)

        # подглядывание и пароли — только запись
        hook("CryptUnprotectData", [P] * 7, lambda p, w: self.note("dpapi"))
        def spy(p, _):
            n = p[0] & 0xFFFFFFFF
            self.note("hook", n, p[3] & 0xFFFFFFFF)
            if n in (13, 14) and p[1] and not any(x[0] == p[1] for x in self.acts):
                tid, keys = app.current_thread_id, [(vk, m) for vk in map(ord, self.typed_text) for m in (0x100, 0x101)]
                self.acts += [(p[1], tid, m, vk) for vk, m in keys] if n == 13 else [(p[1], tid, m, 0) for m in (0x200, 0x201, 0x202, 0x201, 0x202)]
        hook("SetWindowsHookExW SetWindowsHookExA", [P] * 4, spy)

        def raw(p, _):                                     # нажатия клавиш мимо перехватчиков, даже когда окно программы не впереди
            step = 16 if wide64 else 12
            for i in range(min(p[1] & 0xFFFFFFFF, 16)):
                page, use, flags = struct.unpack("<HHI", self.mem(p[0] + i * step, 8))
                if page == 1 and use == 6 and flags & 0x100:
                    self.note("hook", 13, 0)
            return 1
        hook("RegisterRawInputDevices", [P] * 3, raw)

        def shown(p, _):                                   # своё окно программы: дальше отвечаем о нём, а не о чужих
            if p[1] & 0xFFFFFFFF and p[0] not in self.own_wins and len(self.own_wins) < 50 and p[0] > 0x5000000:
                self.own_wins.append(p[0])
        hook("ShowWindow ShowWindowAsync", [P] * 2, shown)

        def made(p, w):                                    # окно и его кнопки: запоминаем, на что можно нажать
            style, cls = p[3] & 0xFFFFFFFF, self.wz(p[1], 40, w) if p[1] > 0xFFFF else ""
            if not style & 0x40000000:
                self.window = [x - (x >> 31 << 32) for x in (v & 0xFFFFFFFF for v in p[4:8])]
            elif cls.lower() == "button" and style & 0xF in (0, 1) and p[8] and len(self.buttons) < 40 and YES_RE.match(self.wz(p[2], 60, w) if p[2] > 0xFFFF else ""):
                self.buttons.append((p[8], p[9] & 0xFFFF, self.window, app.current_thread_id))
        hook("CreateWindowExW CreateWindowExA", [P] * 12, made)

        def human(names, params):
            """Программа ждёт событий: даём ей то, что сделал бы человек. Перехватчику клавиш и мыши — нажатия, окну — нажатие «ОК»."""
            for n in names.split():
                @sg.windows.api_call(cc=sg.CallingConvention.stdcall, params=params)
                def cb(call, p):
                    try:
                        return act(call, p)
                    except Exception as e:
                        self.cnt["!human " + type(e).__name__] += 1
                app.hooks.apis[n] = cb

        def act(call, p):
            R, tid, sp = self.R, app.current_thread_id, app.read_register(self.R.rsp)
            if tid in self.resume:                         # перехватчик отработал и вернулся сюда: ставим всё как было
                old, regs, was, back = self.resume[tid]
                if sp not in back:                         # перехватчик ещё работает и сам спросил о событиях: не мешаем ему
                    return None
                del self.resume[tid]
                sp, p = old, was
                app.write_register(R.rsp, sp)
                for x, v in regs:
                    app.write_register(x, v)
            i = next((i for i, x in enumerate(self.acts) if x[1] == tid), None)
            if i is not None:
                proc, _, msg, vk = self.acts.pop(i)
                self.ms += 75
                self.key = max(self.key, 0) if vk else self.key
                regs = [(x, app.read_register(x)) for x in (R.rcx, R.rdx, R.r8, R.r9)] if wide64 else []
                info, top = sp - 0x40, sp - 0x70 if wide64 else sp - 0x50
                self.resume[tid] = (sp, regs, list(p), (top + 8,) if wide64 else (top + 4, top + 16))
                t = int(self.ms) & 0xFFFFFFFF
                app.write_memory(info, struct.pack("<IIIIQ", vk, 0x1E, 0x80 if msg == 0x101 else 0, t, 0) if vk else struct.pack("<iiIIIIQ", 812, 433, 0, 0, t, 0, 0))
                if wide64:
                    app.write_memory(top, struct.pack("<Q", call.address))
                    for x, v in ((R.rcx, 0), (R.rdx, msg), (R.r8, info), (R.rsp, top)):
                        app.write_register(x, v)
                else:
                    app.write_memory(top, struct.pack("<IIII", call.address, 0, msg, info))
                    app.write_register(R.rsp, top)
                app.write_register(R.rip, proc)
                return None
            keep = len(p) == 5 and not p[4] & 1            # «только посмотреть»: событие остаётся в очереди
            def fits(num):
                lo, hi = p[2] & 0xFFFFFFFF, p[3] & 0xFFFFFFFF
                return p[0] and (not lo and not hi or lo <= num <= hi)
            if self.clips and self.clips[0][2] == tid and p[1] in (0, self.clips[0][0]) and fits(self.clips[0][1]):      # «в буфере обмена новое»: этого сообщения ждут и менеджеры буфера, и воры
                wnd, num, _ = self.clips[0] if keep else self.clips.pop(0)
                if not keep:
                    self.ms += 15100
                    clip_number(p)
                app.write_memory(p[0], struct.pack("<QIIQQIiiI", wnd, num, 0, 0, 0, int(self.ms) & 0xFFFFFFFF, 0, 0, 0) if wide64 else struct.pack("<IIIIIii", wnd, num, 0, 0, int(self.ms) & 0xFFFFFFFF, 0, 0))
                call.return_value = 1
                return sg.ApiContinuation.intercept
            if self.buttons and self.buttons[0][3] == tid and p[1] in (0, self.buttons[0][0]) and fits(0x111):
                wnd, num, box_, _ = self.buttons[0] if keep else self.buttons.pop(0)
                self.ms += 0 if keep else 900
                self.note("click", num)
                if box_ and box_[0] > -30000:
                    self.point = (box_[0] + box_[2] // 2, box_[1] + box_[3] // 2)
                app.write_memory(p[0], struct.pack("<QIIQQIiiI", wnd, 0x111, 0, num, 0, int(self.ms) & 0xFFFFFFFF, 0, 0, 0) if wide64 else struct.pack("<IIIIIii", wnd, 0x111, num, 0, int(self.ms) & 0xFFFFFFFF, 0, 0))
                call.return_value = 1
                return sg.ApiContinuation.intercept
            return None
        human("GetMessageW GetMessageA", [P] * 4)
        human("PeekMessageW PeekMessageA", [P] * 5)
        hook("GetTickCount GetTickCount64 GetSystemTimeAsFileTime GetSystemTimePreciseAsFileTime GetSystemTime GetLocalTime RtlGetTickCount QueryInterruptTime QueryUnbiasedInterruptTime QueryInterruptTimePrecise timeGetTime RtlGetSystemTimePrecise",
             [], lambda p, w: self.tell())
        hook("BitBlt", [P] * 9, shot)
        # буфер обмена: человек «скопировал» адрес кошелька. Вор подменит его своим, а обычной программе он ни к чему
        coins = ("bc1q" + "".join(random.choices("023456789acdefghjklmnpqrstuvwxyz", k=38)), "0x" + "".join(random.choices("0123456789abcdef", k=40)),
                 "T" + "".join(random.choices("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", k=33)))
        clip = {"at": 0, "n": 0, "own": None, "len": 0}

        def clip_get(p, _):
            fmt = p[0] & 0xFFFFFFFF
            if fmt not in (1, 13):
                return 0
            if not clip["at"]:
                clip["at"] = app.memory.allocate_memory(0x1000, getattr(sg, "MemoryPermission", None) and sg.MemoryPermission.read_write or sg.windows.MemoryPermission.read_write, start=0x21000000 if self.wow else 0)
            text = clip["own"] if clip["own"] is not None else coins[clip["n"] % 3]
            if clip["own"] is None:                        # своё же, только что записанное, — не добыча
                self.note("clip_get", text[:120])
            data = text.encode("utf-16le" if fmt == 13 else "latin-1", "replace") + b"\0\0"
            app.write_memory(clip["at"], data[:0x1000])
            clip["len"] = min(len(data), 0x1000)
            return clip["at"]

        def clip_set(p, _):
            fmt, h = p[0] & 0xFFFFFFFF, p[1]
            if fmt not in (1, 13) or not h:
                return None
            at = self.u(h, ptr) if h & ptr else h          # у подвижной памяти номер указывает на ячейку с её адресом
            text = self.wz(at, 200, fmt == 13)
            self.note("clip_set", text[:120])
            clip.update(own=text, n=clip["n"] + 1)
            return h

        def clip_number(p):
            if self.ms - clip.get("ms", 0) > 15000:        # человек время от времени копирует что-то новое
                clip.update(ms=self.ms, n=clip["n"] + 1, own=None)
            return 57 + clip["n"]
        hook("OpenClipboard", [P], lambda p, w: 1)
        hook("CloseClipboard EmptyClipboard", [], lambda p, w: 1)
        hook("IsClipboardFormatAvailable", [P], lambda p, w: int(p[0] & 0xFFFFFFFF in (1, 13)))
        hook("GetClipboardSequenceNumber", [], lambda p, w: clip_number(p))
        hook("GetClipboardData", [P], clip_get)
        hook("SetClipboardData", [P] * 2, clip_set)
        hook("GlobalLock", [P], lambda p, w: p[0] if p[0] and p[0] == clip["at"] else None)
        hook("GlobalUnlock", [P], lambda p, w: 1 if p[0] and p[0] == clip["at"] else None)
        hook("GlobalSize", [P], lambda p, w: clip["len"] if p[0] and p[0] == clip["at"] else None)
        hook("AddClipboardFormatListener", [P], lambda p, w: (self.clips.extend([(p[0], 0x31D, app.current_thread_id)] * 3), 1)[1])
        hook("SetClipboardViewer", [P], lambda p, w: (self.clips.extend([(p[0], 0x308, app.current_thread_id)] * 3), 0)[1])
        hook("CryptEncrypt", [P] * 7, lambda p, w: self.note("encrypt"))
        hook("BCryptEncrypt", [P] * 10, lambda p, w: self.note("encrypt"))
        hook("IsDebuggerPresent", [], lambda p, w: self.note("antidebug", "IsDebuggerPresent"))
        hook("ExitWindowsEx", [P] * 2, lambda p, w: (self.note("reboot"), 1)[1])
        hook("RtlSetProcessIsCritical", [P] * 3, lambda p, w: (self.note("critical"), 0)[1])

    # ---- прогон
    def run(self):
        import sogen
        paths_in_cage(self.job.get("drives", ()))
        job, self.sg, self.R = self.job, sogen, sogen.Register
        self.skip = sogen.HookContinuation.skip
        with open(job["sample"], "rb") as f:
            head = f.read(1 << 20)
        pe = struct.unpack_from("<I", head, 0x3C)[0] if head[:2] == b"MZ" and len(head) > 64 else len(head)      # скрипт бывает и в 20 байт
        self.wow = head[pe + 4:pe + 6] == b"\x4c\x01" if pe + 6 <= len(head) else False
        kw = {}
        if job.get("command_line"):
            kw["command_line"] = job["command_line"]
        env = dict(job["env"])
        if self.wow:
            self.fake_alloc = 0x20000000
            env.update({"PROCESSOR_ARCHITECTURE": "x86", "PROCESSOR_ARCHITEW6432": "AMD64", "ProgramFiles": r"C:\Program Files (x86)"})

        def dns(host, family):
            self.note("dns", host)
            if not self.exists(host):
                return []
            n = zlib.crc32(host.lower().encode())          # у каждого сайта свой обычный адрес; сети всё равно нет
            return [f"{(23, 34, 45, 52, 76, 89, 104, 142, 151, 185)[n % 10]}.{n >> 8 & 0x7F | 0x10}.{n >> 16 & 0xFF}.{(n >> 24) % 250 + 2}"]
        res = {"error": None}
        try:
            self.app = app = sogen.windows.create_application(
                job["guest"], emulation_root=job["root"], root_mode="rw", mounts=[tuple(m) for m in job["mounts"]], use_relative_time=True,
                disable_logging=True, dns_resolver=dns, environment=env, number_of_processors=8, network="offline",
                working_directory=job["cwd"], **kw)
        except Exception as e:
            return {"error": f"{type(e).__name__}: {e}"[:400], "events": [], "counts": {}, "dumps": []}
        S = self
        self.handlers = {
            "NtCreateFile": S.sys_createfile, "NtOpenFile": S.sys_openfile, "NtReadFile": S.sys_read, "NtWriteFile": S.sys_write,
            "NtSetInformationFile": S.sys_setinfo, "NtDeleteFile": S.sys_deletefile, "NtDeviceIoControlFile": S.sys_ioctl, "NtQueryVolumeInformationFile": S.sys_volume, "NtUserEnumDisplayDevices": S.sys_display, 
            "NtGdiGetDeviceCaps": lambda a: S.ret(60) if a(2) & 0xFFFFFFFF == 116 else None, "NtOpenKey": S.sys_key, "NtOpenKeyEx": S.sys_key,
            "NtCreateKey": S.sys_key, "NtSetValueKey": S.sys_setvalue, "NtDeleteKey": S.sys_delkey, "NtDeleteValueKey": S.sys_delvalue,
            "NtQueryValueKey": S.sys_queryvalue, "NtQuerySystemInformation": S.sys_procs, "NtOpenProcess": S.sys_openprocess, "NtOpenThread": S.sys_openthread, "NtCreateSection": S.sys_section,
            "NtWaitForMultipleObjects": S.sys_waitmany, "NtWaitForMultipleObjects32": lambda a: S.sys_waitmany(a, 4),
            "NtQueryInformationProcess": S.sys_queryproc, "NtAllocateVirtualMemory": S.sys_alloc, "NtAllocateVirtualMemoryEx": S.sys_allocex, "NtMapViewOfSectionEx": S.sys_mapview, "NtWriteVirtualMemory": S.sys_writemem,
            "NtReadVirtualMemory": S.sys_readmem, "NtProtectVirtualMemory": S.sys_protect, "NtCreateThreadEx": S.sys_newthread,
            "NtMapViewOfSection": S.sys_mapview, "NtUnmapViewOfSection": lambda a: S.ret(OK) if S.catalog and a(2) == S.catalog else S.on_fake(a, note="remote_unmap"),
            "NtUnmapViewOfSectionEx": lambda a: S.ret(OK) if S.catalog and a(2) == S.catalog else None,
            "NtFreeVirtualMemory": S.sys_free, "NtFlushInstructionCache": S.on_fake, "NtQueryVirtualMemory": S.sys_queryvm,
            "NtSetInformationProcess": S.sys_setproc, "NtOpenProcessToken": lambda a: S.on_fake(a, then=DENIED), "NtOpenProcessTokenEx": lambda a: S.on_fake(a, then=DENIED),
            "NtSuspendProcess": lambda a: S.on_fake(a, note="kill_process"), "NtResumeProcess": S.on_fake,
            "NtSetInformationThread": S.sys_setthread, "NtResumeThread": S.sys_fakethread(None), "NtSetContextThread": S.sys_fakethread("remote_context"), "NtGetContextThread": S.context,
            "NtQueueApcThread": S.sys_fakethread("remote_thread"), "NtQueueApcThreadEx": S.sys_fakethread("remote_thread"),
            "NtSuspendThread": S.sys_fakethread(None), "NtDuplicateObject": S.sys_dup, "NtQueryInformationThread": S.sys_querythread, "NtClose": S.sys_close, "NtWaitForSingleObject": S.sys_wait, "NtTerminateProcess": S.sys_exit,
            "NtCreateMutant": S.sys_mutant, "NtDelayExecution": S.sys_sleep, "NtLoadDriver": S.sys_loaddriver,
            **{n: S.waits(i) for n, i in (("NtWaitForAlertByThreadId", 2), ("NtRemoveIoCompletion", 5), ("NtRemoveIoCompletionEx", 5), ("NtSignalAndWaitForSingleObject", 4),
                                          ("NtWaitForKeyedEvent", 4))},
            "NtUserMsgWaitForMultipleObjectsEx": S.waits(3, True), "NtUserGetMessage": lambda a: S.wait(0, 0), "NtWaitForWorkViaWorkerFactory": S.sys_work, "NtSetInformationWorkerFactory": S.sys_factory,
            "NtSetTimer": S.sys_timer, "NtSetTimerEx": S.sys_timerex, "NtSetTimer2": S.sys_timer2, "NtUserSetTimer": S.sys_usertimer,
            "NtCancelTimer": lambda a: S.timers.pop(a(1), None) and None, "NtCancelTimer2": lambda a: S.timers.pop(a(1), None) and None,
            "NtUserKillTimer": lambda a: S.timers.pop(("w", a(1), a(2)), None) and None,
            "NtQuerySystemTime": S.sys_time, "NtQueryPerformanceCounter": S.sys_counter,
            "NtYieldExecution": lambda a: S.ret(0x40000024), "NtShutdownSystem": lambda a: (S.note("reboot"), S.ret(DENIED))[1],
            # каталог компонентов: у эмулятора его нет, а без него компоненты Windows не находятся
            "NtOpenSection": S.sys_catalog,
            "NtRaiseHardError": lambda a: (S.note("hard_error"), S.ret(DENIED))[1],
        }
        cb = app.callbacks
        cb.on_module_load = self.on_module
        cb.on_syscall = self.syscall
        cb.on_suspicious_activity = lambda s: self.note("odd", s)
        cb.on_socket_activity = lambda act, addr: self.note("socket", act, addr)
        if job.get("debug"):
            self.say = []
            cb.on_stdout = lambda s: self.say.append(s[:2000]) if len(self.say) < 100 else None
        # вывод программы не слушаем: кривые байты в нём обрывали прогон, и вирус мог бы так прятаться
        self.born, self.ms = time.time(), 11.2e6 + time.time() % 1 * 9e6      # Windows «включили» 3–6 часов назад
        self.cpu, self.leaf, self.born = {}, {}, self.born - self.ms / 1000
        for kind, f in ((sogen.Instruction.rdtsc, self.rdtsc), (sogen.Instruction.rdtscp, self.rdtsc), (sogen.Instruction.cpuid, self.cpuid)):
            try:
                setattr(self, "i" + str(kind).rsplit(".", 1)[-1], app.hooks.instruction(kind, f))
            except Exception as e:
                self.cnt["!instr " + type(e).__name__] += 1
        self.began = self.ms - 40
        self.apis()
        why = {"stop": None}
        try:
            app.setup_process_if_necessary()               # без своих библиотек программа не соберётся: об этом надо сказать как есть, тогда будет вторая попытка
        except Exception as e:
            return {"error": f"{type(e).__name__}: {e}"[:400], "events": [], "counts": {}, "dumps": []}
        try:
            self.own_page()
            self.watch_door()
        except Exception as e:
            self.cnt["!page " + type(e).__name__ + str(e)[:80]] += 1
        why = {"stop": None}

        def guard():
            last, still = 0, 0
            tries = 0
            while not why["stop"]:
                time.sleep(0.5)
                t = time.time()
                self.show()
                if self.busy and t - max(self.last_sys, self.busy) > 1 and (tries == 0 and self.page_hook is None or tries == 1 and self.page_hook and not self.looks):
                    tries += 1
                    self.peek, self.busy = True, 0
                    app.stop()
                    continue
                if t - self.t0 > job["limit"]:
                    why["stop"] = "time"
                elif t - self.last_sys > 3:                       # часы бегут, а программа молчит: ждёт человека или сети
                    n = app.executed_instructions
                    still = still + 1 if n - last > 5e8 else 0
                    last = n
                    if still >= 4:
                        why["stop"] = "idle"
                else:                                             # снова работает: прежние паузы не в счёт
                    last, still = app.executed_instructions, 0
                if why["stop"]:
                    app.stop()
        self.t0, self.busy, self.peek = time.time(), 0, False
        threading.Thread(target=guard, daemon=True).start()
        again, seen_n = 0, 0
        try:
            while True:
                self.peek, self.busy = False, time.time()
                app.start()
                if why["stop"] or app.process.exit_status is not None:
                    break
                if self.peek:
                    self.watch_page()
                    continue
                # эмулятор остановился сам, хотя программа не закончила: так бывает после редких ошибок процессора. Едем дальше, пока есть куда
                again, seen_n = again + (app.executed_instructions - seen_n < 1000), app.executed_instructions
                self.cnt["!resumed"] += 1
                if again > 20 or self.cnt["!resumed"] > 5000:
                    break
        except Exception as e:
            res["error"] = f"{type(e).__name__}: {e}"[:400]
        sec = time.time() - self.t0
        stop, why["stop"] = why["stop"], "done"
        self.snapshot()
        st = app.process.exit_status
        res.update(sec=round(sec, 2), exit=None if st is None else st & 0xFFFFFFFF, stop=stop or ("exit" if st is not None else "break"),
                   reason=str(app.last_stop_reason), detail=str(app.last_stop_detail)[:300], last=list(getattr(self, "last_call", ())), instructions=app.executed_instructions,
                   calls=sum(self.cnt.values()), counts=dict(self.cnt.most_common(60)), events=self.ev, wow=self.wow,
                   dumps=[{k: d[k] for k in ("file", "kind", "size")} for d in self.dumps],
                   modules=[m[0] for m in self.mods][:200], say="".join(getattr(self, "say", ()))[:3000], errors={k: v for k, v in self.cnt.items() if k[0] == "!"},
                   repeats={k[0]: n for k, n in self.seen.most_common(40) if k[0] in ("keys", "bitblt", "encrypt")})
        return res

    def backdoor(self, base, data):
        """Старый приём против виртуальных машин: команда «in» с паролем VMware. На обычном ПК она всегда заканчивается ошибкой,
        а эмулятор её молча выполняет. Подставляем вместо неё другую запрещённую команду, на которую Windows ответит той же ошибкой."""
        for m in re.finditer(rb"\x68\x58\x4d\x56", data):
            for k in range(m.end(), min(m.end() + 64, len(data))):
                if data[k] == 0xED and base + k not in self.traps and len(self.traps) < 200:
                    self.traps[base + k] = self.app.hooks.memory_execution_at(base + k, lambda *a, at=base + k: self.trap(at))

    def trap(self, at):
        R, app = self.R, self.app
        if app.read_register(R.rax) & 0xFFFFFFFF != 0x564D5868 or app.read_register(R.rdx) & 0xFFFF not in (0x5658, 0x5659) or self.mem(at, 1) != b"\xed":
            return
        self.note("odd", "VMware backdoor")
        self.fault(at, 0xC0000096)

    def fault(self, at, code):
        """Ошибка процессора в этом месте. Второй подряд такой ошибки эмулятор не выдерживает и останавливается, а вирус этим мог бы
        оборвать проверку. Поэтому ставим вместо команды «неизвестную», её он сообщает всегда, а номер ошибки тут же исправляем."""
        app = self.app
        self.broken = at, self.mem(at, 2), code
        app.write_memory(at, b"\x0f\x0b")
        cell = self.stubs + 0x800                          # через прыжок туда и обратно: иначе выполнилась бы ещё старая команда
        app.write_memory(cell, b"\xff\x25" + (cell + 8 if self.wow else 2).to_bytes(4, "little") + b"\x90\x90" + at.to_bytes(8, "little"))
        app.write_register(self.R.rip, cell)

    def watch_door(self):
        """Дверь, через которую Windows сообщает программе об ошибках."""
        nt = [m for m in self.mods if str(m[0]).lower().replace("/", "\\").rsplit("\\", 1)[-1] == "ntdll.dll"]
        nt = max(nt, key=lambda m: m[1])
        self.door = next(e.address for e in nt[3].exports if e.name == "KiUserExceptionDispatcher")
        self.app.hooks.memory_execution_at(self.door, lambda *a: self.renumber())

    def mine(self, at):
        """Была первая ошибка процессора: следующие такие же команды рядом подменяем заранее."""
        m = next((m for m in self.mods if m[1] <= at < m[1] + m[2]), None) or next(((0, b, n) for b, n in self.exec.items() if b <= at < b + n), None) or (0, at & ~0xFFF, 0x1000)
        lo, hi = max(m[1], at - 0x8000), min(m[1] + m[2], at + 0x8000)
        if any(a <= at < b for a, b in self.mined) or len(self.mined) > 8:
            return
        self.mined.append((lo, hi))
        data = b""
        for p in range(lo & ~0xFFF, hi, 0x1000):
            try:
                data += self.mem(p, 0x1000)
            except Exception:
                data += bytes(0x1000)
        for x in itertools.islice(re.finditer(rb"[\xf4\xfa\xfb\xe4-\xe7\xec-\xef\x6c-\x6f]|\x0f[\x06\x08\x09\x20-\x23\x30\x32\x33\x35]|[\xf6\xf7][\xf0-\xff]", data), 6000):
            p = (lo & ~0xFFF) + x.start()
            if p not in self.traps:
                self.traps[p] = self.app.hooks.memory_execution_at(p, lambda *a, p=p: self.early(p))

    def early(self, at):
        if self.broken:
            return
        code = self.wrong(at)
        if code == 0xC0000094:                             # деление: ошибка только на ноль
            b, before = self.mem(at, 2), self.mem(at - 1, 1)[0]
            rex, n, R = before if not self.wow and before & 0xF0 == 0x40 else 0, b[1] & 7, self.R
            if b[0] == 0xF6 and not rex and n > 3:         # старшая половина ah, ch, dh, bh
                v = self.app.read_register((R.rax, R.rcx, R.rdx, R.rbx)[n - 4]) >> 8 & 0xFF
            else:
                v = self.app.read_register(((R.rax, R.rcx, R.rdx, R.rbx, R.rsp, R.rbp, R.rsi, R.rdi), (R.r8, R.r9, R.r10, R.r11, R.r12, R.r13, R.r14, R.r15))[rex & 1][n]) & (0xFF if b[0] == 0xF6 else 0xFFFFFFFFFFFFFFFF if rex & 8 else 0xFFFFFFFF)
            if v:
                return
        if code != 0xC0000005:
            self.fault(at, code)

    def renumber(self):
        rec = self.app.read_register(self.R.rsp) + 0x4F0
        if not self.broken:
            code = self.u(rec, 4)
            if code in (0xC0000094, 0xC0000095, 0xC0000096) or code == 0xC0000005 and self.u(rec + 40) == 0xFFFFFFFFFFFFFFFF:
                self.mine(self.u(rec + 16))
            return
        at, was, code = self.broken
        self.app.write_memory(at, was)
        self.broken = None
        if self.u(rec + 16) == at:
            self.put(rec, code, 4)
            if code == 0xC0000005:
                self.app.write_memory(rec + 24, struct.pack("<IIQQ", 2, 0, 0, 0xFFFFFFFFFFFFFFFF))

    def wrong(self, at):
        """Чем закончилась бы эта команда на настоящем ПК."""
        b = bytearray(self.mem(at, 15))
        while len(b) > 3 and (b[0] in (0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65) or not self.wow and b[0] & 0xF0 == 0x40):
            del b[0]
        if b[0] in (0xF6, 0xF7) and b[1] >> 3 & 7 in (6, 7):
            return 0xC0000094
        if b[0] in (0xF4, 0xFA, 0xFB, *range(0xE4, 0xE8), *range(0xEC, 0xF0), *range(0x6C, 0x70)) or b[0] == 0x0F and b[1] in (0, 1, 6, 8, 9, 0x20, 0x21, 0x22, 0x23, 0x30, 0x32, 0x33, 0x35):
            return 0xC0000096
        return 0xC0000005

    def on_module(self, m):
        row = (m.name, m.image_base, m.size_of_image, m)
        self.mods.append(row)
        if not self.main and m.name.lower() == self.job["name"].lower():
            self.main = row
            self.look = True


def main(path):
    with open(path, encoding="utf-8") as f:
        job = json.load(f)
    sys.path.insert(0, job["pkg"])
    try:
        r = Watch(job).run()
    except Exception as e:
        r = {"error": f"{type(e).__name__}: {e}"[:400], "events": [], "counts": {}, "dumps": []}
    tmp = os.path.join(job["out"], "report.tmp")
    with open(tmp, "w", encoding="utf-8", errors="replace") as f:
        json.dump(r, f, ensure_ascii=False)
    os.replace(tmp, os.path.join(job["out"], "report.json"))
    os._exit(0)                                   # эмулятор не разбираем: процесс всё равно одноразовый


if __name__ == "__main__":
    main(sys.argv[1])
