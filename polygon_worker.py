"""Наблюдатель «Полигона»: запускает программу внутри эмулятора и записывает её поступки.

Работает отдельным процессом с урезанными правами (их даёт polygon.py). Сам файл Windows не запускает: процессор и ядро Windows
изображает Sogen, настоящие только системные библиотеки. Здесь нет выводов — только запись; оценивает polygon.py,
который этому отчёту не доверяет.
Запуск: python -I polygon_worker.py задание.json
"""
import collections
import ctypes
import json
import os
import random
import re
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
PROCESSES = (("System", 4, 0), ("smss.exe", 412, 4), ("csrss.exe", 624, 412), ("wininit.exe", 712, 412), ("services.exe", 792, 712),
             ("lsass.exe", 824, 712), ("winlogon.exe", 884, 412), ("svchost.exe", 1016, 792), ("svchost.exe", 1204, 792), ("dwm.exe", 1288, 884),
             ("svchost.exe", 1520, 792), ("spoolsv.exe", 2212, 792), ("MsMpEng.exe", 2904, 792), ("sihost.exe", 4120, 1204), ("explorer.exe", 4688, 4600),
             ("SearchHost.exe", 5316, 1016), ("RuntimeBroker.exe", 5520, 1016), ("chrome.exe", 7012, 4688), ("chrome.exe", 7100, 7012),
             ("Telegram.exe", 7788, 4688), ("steam.exe", 8040, 4688), ("ctfmon.exe", 6204, 1204), ("Registry", 124, 4), ("fontdrvhost.exe", 1000, 884),
             *(("svchost.exe", 1600 + i * 68, 792) for i in range(18)), ("audiodg.exe", 5980, 1600), ("NVDisplay.Container.exe", 2348, 792), ("dasHost.exe", 3020, 1600),
             ("SecurityHealthService.exe", 6340, 792), ("SecurityHealthSystray.exe", 7420, 4688), ("StartMenuExperienceHost.exe", 5204, 1016),
             ("TextInputHost.exe", 6604, 1016), ("RuntimeBroker.exe", 5640, 1016), ("ShellExperienceHost.exe", 6080, 1016), ("taskhostw.exe", 4300, 1204),
             ("OneDrive.exe", 7560, 4688), ("chrome.exe", 7180, 7012), ("chrome.exe", 7236, 7012), ("chrome.exe", 7372, 7012), ("steamwebhelper.exe", 8216, 8040),
             ("Discord.exe", 8460, 4688), ("Discord.exe", 8524, 8460), ("WINWORD.EXE", 9012, 4688), ("conhost.exe", 9120, 8040), ("dllhost.exe", 6780, 1016))
TYPED = "KVARTIRA88PAROL"                                   # что «набирает» человек за поддельным ПК: ищем это в файлах и отправках
YES_RE = re.compile(r"^&?(?:ok|yes|next|install|continue|accept|i agree|agree|finish|run|start|open|ок|да|далее|установить|продолжить|принять|готово|открыть|запустить)\b", re.I)
SHELL, SHELL_TID = 0x10074, 4692                           # «рабочий стол» поддельного ПК


LOUD = {"mutex", "write_open", "open", "mkdir", "delete", "write", "rename", "device", "reg_del", "reg_probe", "sleep"}      # чем легко забить запись
NOISE = {"mutex", "mkdir", "device", "reg_probe", "sleep"}      # пустые поступки: их не больше 400 каждого вида
MAX_WRITE = 1 << 30                                        # больше за прогон на диск не пишем
SYSTEM_DLLS = ("ntdll.dll", "amsi.dll", "kernelbase.dll", "kernel32.dll")
PEB, IMAGE = 0x2F0000, 0x7FF5A0000000                      # как выглядит изнутри чужая программа
SERVICES = set("""appinfo audiosrv audioendpointbuilder bfe bits bthserv browser certpropsvc clipsvc cryptsvc dcomlaunch dhcp diagtrack dnscache dosvc dps eventlog
eventsystem fontcache gpsvc ikeext iphlpsvc keyiso lanmanserver lanmanworkstation lmhosts mpssvc msiserver netlogon netman netprofm nlasvc nsi pcasvc plugplay power
profsvc rasman remoteregistry rpceptmapper rpcss samss schedule seclogon securityhealthservice sens sharedaccess shellhwdetection spooler sppsvc ssdpsrv stisvc swprv
sysmain systemeventsbroker tapisrv termservice themes timebrokersvc tokenbroker trkwks trustedinstaller upnphost usosvc vaultsvc vss w32time wbengine wcmsvc wdnissvc
webclient wecsvc wersvc windefend winhttpautoproxysvc winmgmt winrm wlansvc wpnservice wsearch wscsvc wuauserv sense lsm tcpip http""".split())


STUB = b"MZ\x90\0\3\0\0\0\4\0\0\0\xff\xff".ljust(78, b"\0") + b"This program cannot be run in DOS mode.\r\r\n$".ljust(2400, b"\0")      # «скачанная программа»


def firmware(kind, num=0):
    """Паспорт материнской платы, как у обычного ПК. Пустой или «виртуальный» выдаёт слежку."""
    def smb(typ, body, *words):
        smb.n += 1
        return struct.pack("<BBH", typ, 4 + len(body), smb.n) + body + (b"\0".join(x.encode() for x in words) or b"\0") + b"\0\0"[:2 if words else 1]
    smb.n = 0
    if kind == "RSMB":
        t = smb(0, bytes((1, 2)) + b"\0\xf0" + bytes((3, 255)) + b"\x80\x98\x8b\x3f\1\0\0\0\3\x0d\5\x1b\xff\xff", "American Megatrends Inc.", "3607", "03/22/2024")
        t += smb(1, bytes((1, 2, 3, 4)) + bytes(range(65, 81)) + bytes((6, 5, 6)), "ASUS", "System Product Name", "System Version", "System Serial Number", "SKU", "To be filled by O.E.M.")
        t += smb(2, bytes((1, 2, 3, 4, 5, 10, 6, 3, 0, 10, 0)), "ASUSTeK COMPUTER INC.", "PRIME B550M-A", "Rev X.0x", "231147852600913", "Default string", "Default string")
        t += smb(3, bytes((1, 3, 2, 3, 4, 3, 3, 3, 3, 0, 0, 0, 0, 0, 1, 0, 0)), "Default string", "Default string", "Default string", "Default string")
        for i in range(12):
            t += smb(8, bytes((1, 0, 2, 0x12, 0x10)), f"J{i}", f"USB{i}")
        for i in range(8):
            t += smb(9, bytes((1, 0xA5, 13, 3, 4, i, 0, 4, 1, 0, 0, 0, i * 8)), f"PCIEX{i}")
        for i in range(3):
            t += smb(7, bytes((1, 0x80 + i, 1, 0, 2, 0, 2, 0x20, 0, 0x20, 0, 0, 5, 5, 7)), f"L{i + 1} - Cache")
        t += smb(4, bytes((1, 3, 0x6B, 2)) + b"\x12\x0f\xa2\0\xff\xfb\x8b\x17" + bytes((3, 0x8E, 0x64, 0, 0x68, 0x10, 0x10, 0x0E, 0x41, 0x31)), "AM4", "Advanced Micro Devices, Inc.", "AMD Ryzen 5 5600X")
        t += smb(16, b"\3\3\3\0\0\0\2\xfe\xff\4\0")
        for i in range(4):
            t += smb(17, b"\0\x10\xfe\xff\x40\0\x40\0" + (8192 if i % 2 else 0).to_bytes(2, "little") + bytes((9, 0, 1, 2, 0x1A, 0x80, 0, 0x80, 0x0C, 3, 4, 5, 6)), f"DIMM {i}", "P0 CHANNEL A", "Kingston", f"7C2F1A0{i}", "Not Specified", "KF3200C16D4/8GX")
        for typ in (19, 20, 20, 32, 13, 40, 41, 41, 126, 126, 126, 26, 26, 27, 28, 29, 29, 127):
            t += smb(typ, bytes(12))
        return struct.pack("<BBBBI", 0, 3, 3, 0, len(t)) + t
    names = [b"FACP", b"APIC", b"FIDT", b"SSDT", b"MCFG", b"HPET", b"BGRT", b"TPM2", b"WSMT", b"CRAT", b"CDIT", b"FPDT"]
    if kind == "list":
        return b"".join(names)
    name = num.to_bytes(4, "little")
    if name not in names:
        return b""
    body = b"\1" * 9 + b"\1" + b"PNP0000 PNP0C0C PNP0C0E PNP0C14 PNP0D80 PNP0C0A".ljust(220, b"\0")
    return name + struct.pack("<IBB", 36 + len(body), 6, 0x5A) + b"ALASKA" + b"A M I   " + struct.pack("<I4sI", 0x1072009, b"AMI ", 0x10013) + body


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


class Watch:
    def __init__(self, job):
        self.job, self.ev, self.seen, self.cnt = job, [], collections.Counter(), collections.Counter()
        self.ms, self.cyc, self.asked, self.sleeps = 0.0, 0, 0, 0
        self.h, self.pend, self.exec, self.mods, self.back = {}, {}, {}, [], {}
        self.dumps, self.dumped, self.t0, self.main = [], 0, time.time(), None
        self.clips, self.pids, self.noise = [], {}, collections.Counter()
        self.payload, self.kids, self.fake_alloc, self.last_sys = {}, 0, 0x1F0000000, time.time()
        self.near = {m[1].lower().rsplit("/", 1)[-1] for m in job["mounts"] if "/downloads/" in m[1].lower()}
        self.wrote_to, self.disk, self.svc, self.stopped, self.kid = set(), 0, {}, set(), {}
        self.net_left, self.code, self.skip_calls = {}, {}, set(job.get("skip", ()))
        self.decoys = set(job["decoys"])
        # человек за клавиатурой: очередь нажатий для перехватчика, куда вернуться, кнопки окон, где курсор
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

    # ---- время, которое видит программа
    # Внутри эмулятора часы спешат: команда процессора = миллисекунда. Это выдаёт слежку, поэтому на вопросы программы отвечаем сами:
    # между вопросами проходят доли миллисекунды, сон прибавляется целиком, а кто крутится в ожидании, тому время ускоряем.
    def clock(self, own=True):
        self.asked += own
        self.ms += 0.02 if self.asked < 3000 or not own else min(3000, 0.02 * 1.1 ** min(self.asked - 3000, 200))
        return self.ms

    def filetime(self):
        return int((self.born + self.clock(self.own_call()) / 1000 + 11644473600) * 10 ** 7)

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
        ip = self.app.read_register(self.R.rip)
        if not self.main or not self.own_code(ip):
            return self.sg.HookContinuation.run
        self.cyc += 38 if self.cyc < 200000 else 5 * 10 ** 7
        v = int((self.born % 10 ** 6 * 1000 + self.ms) * 3.6e6) + self.cyc
        self.app.write_register(self.R.rax, v & 0xFFFFFFFF)
        self.app.write_register(self.R.rdx, v >> 32 & 0xFFFFFFFF)
        return self.skip

    def cpuid(self, _):
        """Процессор эмулятора сам признаётся, что он виртуальный: стираем признание сразу после команды."""
        app, R = self.app, self.R
        leaf, ip = app.read_register(R.rax) & 0xFFFFFFFF, app.read_register(R.rip)
        if leaf == 1 or 0x40000000 <= leaf < 0x40010000:
            ip += 2 if self.mem(ip, 2) == b"\x0f\xa2" else 0
            self.leaf[ip] = leaf
            if ip not in self.cpu:
                self.cpu[ip] = app.hooks.memory_execution_at(ip, lambda *a, ip=ip: self.plain_cpu(ip))
        return self.sg.HookContinuation.run

    def plain_cpu(self, ip):
        leaf, R = self.leaf.pop(ip, None), self.R
        if leaf == 1:
            self.app.write_register(R.rcx, self.app.read_register(R.rcx) & 0x7FFFFFFF)
        elif leaf:
            for r in (R.rax, R.rbx, R.rcx, R.rdx):
                self.app.write_register(r, 0)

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
            ip = app.read_register(self.R.rip)
            ip += 2 if self.mem(ip, 2) in (b"\x0f\x05", b"\xcd\x2e") else 0
            if ip not in self.back:
                self.back[ip] = app.hooks.memory_execution_at(ip, lambda *a: self.settle(True))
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
        return NEW_PROC <= h < NEW_THREAD

    def me(self, h):
        return h in SELF or self.h.get(h, ("",))[0] == "self"

    def victim(self, h):
        return self.h.get(h, ("", "?"))[1]

    def sys_file(self, a, create):
        p, acc = self.path(self.oa(a(3))), a(2) & 0xFFFFFFFF
        disp = a(8) & 0xFFFFFFFF if create else 1
        opts = (a(9) if create else a(6)) & 0xFFFFFFFF
        self.later(a(1), "file", p)
        low = p.lower()
        if low.startswith("\\connect"):                       # окно консоли
            return
        write = acc & 0x50000116
        if (write and re.search(r"physicaldrive\d|\\device\\harddisk\d+\\(?:dr|partition0)", low)
                or acc & 0x50000006 and re.search(r"^(?:\\\\\.\\)?(?:[a-z]:|volume\{[^\\]*)$", low)):      # chkdsk просит у тома только «свойства»: это не запись
            self.note("raw_disk", p)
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

    def sys_createfile(self, a):
        self.sys_file(a, True)

    def sys_openfile(self, a):
        self.sys_file(a, False)

    def sys_read(self, a):
        k, p = self.h.get(a(1), ("", ""))
        if k == "file" and p.lower() in self.decoys:
            self.note("read", p)

    def spill(self, where, data):
        """Не попал ли набранный текст в файл или в интернет: перехватчик клавиатуры пишет его по буквам."""
        t = self.wrote[where] = (self.wrote.get(where, "") + re.sub(rb"[^A-Za-z0-9]", b"", data).decode().upper())[-4096:]
        if any((TYPED * 2)[i:i + 8] in t for i in range(len(TYPED))):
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
        if cls not in (5, 57):                             # 57 — то же с подробностями о потоках
            return None
        self.note("list_processes")
        th = 0x50 if cls == 5 else 0x88
        teb = self.app.read_register(self.R.gs_base)
        pid, tid = self.u(teb + 0x40), self.u(teb + 0x48)
        rows = list(PROCESSES) + [(self.job["name"], pid, 4688)]
        buf, size, rl = a(2), a(3) & 0xFFFFFFFF, a(4)
        blobs, off = [], 0
        for i, (name, p, parent) in enumerate(rows):
            nm = name.encode("utf-16le")
            ln = (0x100 + th + len(nm) + 2 + 15) & ~15
            b = bytearray(ln)
            struct.pack_into("<II", b, 0, 0 if i == len(rows) - 1 else ln, 1)
            struct.pack_into("<HHIQ", b, 0x38, len(nm), len(nm) + 2, 0, buf + off + 0x100 + th)
            struct.pack_into("<i", b, 0x48, 8)
            struct.pack_into("<QQII", b, 0x50, p, parent, 120, 0 if parent < 1000 else 1)
            struct.pack_into("<QQ", b, 0x100 + 0x28, p, tid if p == pid else p + 4)
            struct.pack_into("<ii", b, 0x100 + 0x38, 8, 8)
            b[0x100 + th:0x100 + th + len(nm)] = nm
            blobs.append(bytes(b))
            off += ln
        self.put(rl, off, 4)
        if size < off:
            return self.ret(TOO_SMALL)
        self.app.write_memory(buf, b"".join(blobs))
        return self.ret(OK)

    def sys_openprocess(self, a):
        pid = self.u(a(4)) if a(4) else 0
        if pid and pid == self.u(self.app.read_register(self.R.gs_base) + 0x40):      # открыла сама себя: это не чужая программа
            self.later(a(1), "self", "")
            return None
        name = next((n for n, p, _ in PROCESSES if p == pid), None)
        kid = next((h for h, x in self.kid.items() if x[0] == pid), None)
        if kid:
            self.put(a(1), kid)
            return self.ret(OK)
        if not name:
            return None
        self.note("open_process", name, a(2) & 0xFFFFFFFF)
        if pid < 1000 or name == "MsMpEng.exe":
            return self.ret(DENIED)
        h = NEW_PROC + pid * 4 % 0x7000
        self.h[h], self.pids[h] = ("process", name), pid
        self.put(a(1), h)
        return self.ret(OK)

    def image(self):
        return 0x400000 if self.wow else IMAGE

    def sys_openthread(self, a):
        tid = self.u(a(4) + 8) if a(4) else 0
        name = next((n for n, p, _ in PROCESSES if p + 4 == tid and p >= 1000 and n != "MsMpEng.exe"), None)
        if not name:
            return None
        h = NEW_THREAD + (tid * 4 & 0x7FFC)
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
        if not self.fake(h):
            return None
        cls, buf, n = a(2) & 0xFFFFFFFF, a(3), a(4) & 0xFFFFFFFF
        if cls == 0 and n >= 48:
            self.app.write_memory(buf, struct.pack("<QQQQQQ", 0 if h in self.kid and not self.kid[h][1] else 0x103, PEB, 0xFF, 8, self.kid[h][0] if h in self.kid else self.pids.get(h, 0), 4688))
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

    def sys_mapview(self, a):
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
        if self.fake(h) or NEW_THREAD <= h < NEW_THREAD + 0x8000:
            return self.ret(OK)
        self.h.pop(h, None)

    def sys_wait(self, a):
        h = a(1)
        if self.fake(h) or NEW_THREAD <= h < NEW_THREAD + 0x8000:
            return self.ret(OK)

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
        t = struct.unpack("<q", self.mem(a(2), 8))[0]
        if t == -1 << 63:                                         # «спать вечно»: часы это не двигает
            return
        d = -t if t < 0 else t - int((self.born + self.ms / 1000 + 11644473600) * 10 ** 7)      # спать «столько-то» или «до такого-то часа»
        d = min(d, 60 * 86400 * 10 ** 7)
        if d > 9999:
            self.ms, self.asked, self.sleeps = min(self.ms + d / 10000, 3e11), 0, self.sleeps + 1
        if d > 600000000:                                         # дольше минуты
            self.note("sleep", int(d // 10000000))
        if t > 0:                                                 # свои часы у эмулятора другие: до «такого-то часа» он ждал бы по-настоящему
            return self.ret(OK)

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
            self.dump(self.mem(base, min(size, MAX_DUMP)), "exec")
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
        P, D = c.c_void_p, c.c_uint32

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

        def tick64(p):
            t = int(self.clock())
            if self.wow:
                app.write_register(self.R.rdx, t >> 32)
            return t if wide64 else t & 0xFFFFFFFF

        def systime(p, shift=0):
            ts = self.born + self.clock(self.own_call()) / 1000 + shift
            t = time.gmtime(ts)
            app.write_memory(p[0], struct.pack("<8H", t.tm_year, t.tm_mon, (t.tm_wday + 1) % 7, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec, int(ts * 1000) % 1000))
            return 1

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
            if p[0] & 0xFF != ord(TYPED[n % len(TYPED)]) or self.ms % 150 > 70:
                return 0
            fresh, self.key = n != self.key, n
            return 0x8001 if fresh else 0x8000

        def window_of(p):
            if p[0] != SHELL:
                return None
            if p[1]:
                self.put(p[1], 4688, 4)
            return SHELL_TID
        ask("GetTickCount timeGetTime", [], lambda p: int(self.clock()) & 0xFFFFFFFF)
        ask("GetTickCount64", [], tick64)
        ask("QueryPerformanceCounter", [P], lambda p: (self.put(p[0], int(self.clock() * 10000), 8), 1)[1])
        ask("QueryPerformanceFrequency", [P], lambda p: (self.put(p[0], 10 ** 7, 8), 1)[1])
        ask("GetSystemTimeAsFileTime GetSystemTimePreciseAsFileTime", [P], lambda p: (self.put(p[0], self.filetime(), 8), 1)[1], True)
        ask("GetSystemTime", [P], systime, True)
        ask("GetLocalTime", [P], lambda p: systime(p, 10800), True)
        ask("GetCursorPos", [P], mouse, True)
        ask("GetLastInputInfo", [P], lambda p: (self.put(p[0] + 4, int(self.ms) // 90 * 90 if self.ms % 4000 < 3000 else int(self.ms // 4000) * 4000 + 2970, 4), 1)[1])
        ask("GetPwrCapabilities", [P], lambda p: (app.write_memory(p[0], bytes((1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 5, 100)).ljust(76, b"\0")), 1)[1])

        def table(p):
            sig = (p[0] & 0xFFFFFFFF).to_bytes(4, "big")
            data = firmware("RSMB") if sig == b"RSMB" else firmware("ACPI", p[1] & 0xFFFFFFFF) if sig == b"ACPI" else b""
            if data and p[2] and p[3] & 0xFFFFFFFF >= len(data):
                app.write_memory(p[2], data)
            return len(data)

        def tables(p):
            data = firmware("list") if p[0] & 0xFFFFFFFF == 0x41435049 else b"\0" * 4
            if p[1] and p[2] & 0xFFFFFFFF >= len(data):
                app.write_memory(p[1], data)
            return len(data)
        ask("GetSystemFirmwareTable", [P] * 4, table)
        ask("EnumSystemFirmwareTables", [P] * 3, tables)
        ask("GetAsyncKeyState", [P], pressed)
        ask("GetShellWindow", [], lambda p: SHELL, True)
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
                return b"84.15.120.33"
            if "msftconnecttest" in low or "msftncsi" in low:
                return b"Microsoft Connect Test" if "connecttest" in low else b"Microsoft NCSI"
            return STUB

        def net(url):
            self.note("net", url)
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
            return 0
        host = {}

        def connect(p, w):
            host["h"] = self.wz(p[1], wide=w)
            self.note("net", host["h"] + ":" + str(p[2] & 0xFFFF))
            return NET + 8

        def request(p, w):
            s = "https" if (p[6] or 0) & 0x800000 else "http"
            verb = self.wz(p[1], wide=w) or "GET"
            path = self.wz(p[2], wide=w)
            self.note("http", verb, s + "://" + host.get("h", "?") + ("" if path.startswith("/") else "/") + path)
            return net(s + "://" + host.get("h", "?") + ("" if path.startswith("/") else "/") + path)
        hook("InternetOpenW InternetOpenA", [P] * 5, lambda p, w: NET + 4)
        hook("InternetConnectW InternetConnectA", [P] * 8, connect)
        hook("HttpOpenRequestW HttpOpenRequestA", [P] * 8, request)
        hook("InternetOpenUrlW InternetOpenUrlA", [P] * 6, lambda p, w: net(self.wz(p[1], wide=w)))

        def fetch(p, w):
            """Скачать сразу в файл: безвредная «скачанная программа» и правда появляется на поддельном диске."""
            url, to = self.wz(p[1], wide=w), self.wz(p[2], wide=w)
            self.note("net", url)
            self.note("download", url, to)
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
            if self.key >= 0:
                self.spill("интернет", self.mem(p[1], min(n, 65536)))
            self.put(p[3], n, 4)
            return 1
        hook("WinHttpWriteData InternetWriteFile", [P] * 4, stream)
        hook("HttpSendRequestExW HttpSendRequestExA", [P] * 5, lambda p, w: 1)
        hook("HttpEndRequestW HttpEndRequestA", [P] * 4, lambda p, w: 1)

        def send(p, _):
            n = p[4] & 0xFFFFFFFF
            if n:
                self.note("net_send", n)
                if self.key >= 0:
                    self.spill("интернет", self.mem(p[3], min(n, 65536)))
            return 1
        hook("HttpSendRequestW HttpSendRequestA", [P] * 5, send)
        hook("InternetReadFile", [P] * 4, read)
        hook("InternetQueryDataAvailable", [P] * 4, avail)
        hook("HttpQueryInfoW HttpQueryInfoA", [P] * 5, status)
        hook("InternetSetOptionW InternetSetOptionA", [P] * 4, lambda p, w: 1)
        hook("InternetCloseHandle", [P], lambda p, w: 1)
        hook("InternetCheckConnectionW InternetCheckConnectionA", [P] * 3, lambda p, w: (self.note("net", self.wz(p[0], wide=w)), 1)[1])
        hook("InternetGetConnectedState", [P] * 2, lambda p, w: (self.put(p[0], 0x12, 4), 1)[1])
        hook("URLDownloadToFileW", [P] * 5, lambda p, w: fetch(p, True))
        hook("URLDownloadToFileA", [P] * 5, lambda p, w: fetch(p, False))
        hook("WinHttpOpen", [P] * 5, lambda p, w: NET + 4)
        hook("WinHttpConnect", [P] * 4, lambda p, w: connect(p, True))
        hook("WinHttpOpenRequest", [P] * 7, lambda p, w: request(p, True))
        hook("WinHttpSendRequest", [P] * 7, send)
        hook("WinHttpReceiveResponse", [P] * 2, lambda p, w: 1)
        hook("WinHttpReadData", [P] * 4, read)
        hook("WinHttpQueryDataAvailable", [P] * 2, avail)
        hook("WinHttpQueryHeaders", [P] * 6, lambda p, w: status(p, True, 3, 4))
        hook("WinHttpSetOption", [P] * 4, lambda p, w: 1)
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
                tid, keys = app.current_thread_id, [(vk, m) for vk in map(ord, TYPED) for m in (0x100, 0x101)]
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
        hook("BitBlt", [P] * 9, lambda p, w: self.note("bitblt"))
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
            "NtSetInformationFile": S.sys_setinfo, "NtDeleteFile": S.sys_deletefile, "NtOpenKey": S.sys_key, "NtOpenKeyEx": S.sys_key,
            "NtCreateKey": S.sys_key, "NtSetValueKey": S.sys_setvalue, "NtDeleteKey": S.sys_delkey, "NtDeleteValueKey": S.sys_delvalue,
            "NtQueryValueKey": S.sys_queryvalue, "NtQuerySystemInformation": S.sys_procs, "NtOpenProcess": S.sys_openprocess, "NtOpenThread": S.sys_openthread, "NtCreateSection": S.sys_section,
            "NtWaitForMultipleObjects": S.sys_waitmany, "NtWaitForMultipleObjects32": lambda a: S.sys_waitmany(a, 4),
            "NtQueryInformationProcess": S.sys_queryproc, "NtAllocateVirtualMemory": S.sys_alloc, "NtAllocateVirtualMemoryEx": S.sys_allocex, "NtMapViewOfSectionEx": S.sys_mapview, "NtWriteVirtualMemory": S.sys_writemem,
            "NtReadVirtualMemory": S.sys_readmem, "NtProtectVirtualMemory": S.sys_protect, "NtCreateThreadEx": S.sys_newthread,
            "NtMapViewOfSection": S.sys_mapview, "NtUnmapViewOfSection": lambda a: S.on_fake(a, note="remote_unmap"),
            "NtFreeVirtualMemory": S.sys_free, "NtFlushInstructionCache": S.on_fake, "NtQueryVirtualMemory": S.sys_queryvm,
            "NtSetInformationProcess": S.sys_setproc, "NtOpenProcessToken": lambda a: S.on_fake(a, then=DENIED), "NtOpenProcessTokenEx": lambda a: S.on_fake(a, then=DENIED),
            "NtSuspendProcess": lambda a: S.on_fake(a, note="kill_process"), "NtResumeProcess": S.on_fake,
            "NtSetInformationThread": S.sys_setthread, "NtResumeThread": S.sys_fakethread(None), "NtSetContextThread": S.sys_fakethread("remote_context"), "NtGetContextThread": S.context,
            "NtQueueApcThread": S.sys_fakethread("remote_thread"), "NtQueueApcThreadEx": S.sys_fakethread("remote_thread"),
            "NtSuspendThread": S.sys_fakethread(None), "NtDuplicateObject": S.sys_dup, "NtQueryInformationThread": S.sys_querythread, "NtClose": S.sys_close, "NtWaitForSingleObject": S.sys_wait, "NtTerminateProcess": S.sys_exit,
            "NtCreateMutant": S.sys_mutant, "NtDelayExecution": S.sys_sleep, "NtLoadDriver": S.sys_loaddriver,
            "NtYieldExecution": lambda a: S.ret(0x40000024), "NtShutdownSystem": lambda a: (S.note("reboot"), S.ret(DENIED))[1],
            # каталог компонентов: эмулятор отвечает «не поддерживается», а Windows — «нет такого», и программа читает его из файла
            "NtOpenSection": lambda a: S.ret(0xC0000034) if str(S.oa(a(3))).endswith("ComCatalogCache__") else None,
            "NtRaiseHardError": lambda a: (S.note("hard_error"), S.ret(DENIED))[1],
        }
        cb = app.callbacks
        cb.on_module_load = self.on_module
        cb.on_syscall = self.syscall
        cb.on_suspicious_activity = lambda s: self.note("odd", s)
        cb.on_socket_activity = lambda act, addr: self.note("socket", act, addr)
        if job.get("debug"):
            self.say = []
            cb.on_stdout = lambda s: self.say.append(s[:300]) if len(self.say) < 100 else None
        # вывод программы не слушаем: кривые байты в нём обрывали прогон, и вирус мог бы так прятаться
        self.born, self.ms = time.time(), 11.2e6 + time.time() % 1 * 9e6      # Windows «включили» 3–6 часов назад
        self.cpu, self.leaf, self.born = {}, {}, self.born - self.ms / 1000
        for kind, f in ((sogen.Instruction.rdtsc, self.rdtsc), (sogen.Instruction.rdtscp, self.rdtsc), (sogen.Instruction.cpuid, self.cpuid)):
            try:
                setattr(self, "i" + str(kind).rsplit(".", 1)[-1], app.hooks.instruction(kind, f))
            except Exception as e:
                self.cnt["!instr " + type(e).__name__] += 1
        self.apis()
        why = {"stop": None}

        def guard():
            last, still = 0, 0
            while not why["stop"]:
                time.sleep(0.5)
                t = time.time()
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
        threading.Thread(target=guard, daemon=True).start()
        self.t0 = time.time()
        try:
            app.start()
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

    def on_module(self, m):
        row = (m.name, m.image_base, m.size_of_image, m)
        self.mods.append(row)
        if not self.main and m.name.lower() == self.job["name"].lower():
            self.main = row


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
