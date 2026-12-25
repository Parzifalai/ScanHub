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
import struct
import sys
import threading
import time

MAX_EVENTS = 6000
MAX_DUMP = 24 << 20                              # один снимок памяти
MAX_DUMPS = 64 << 20                             # всего снимков
XOR = bytes(b ^ 0xA5 for b in range(256))        # снимки кладём «перевёрнутыми», чтобы их не хватал антивирус
M64 = (1 << 64) - 1
SELF = {M64, 0xFFFFFFFF}
NEW_PROC, NEW_THREAD, KID = 0x7F0000, 0x7F8000, 0x7FC000       # выдуманные номера: чужие процессы, потоки, «запущенные» программы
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
SHELL, SHELL_TID = 0x10074, 4692                           # «рабочий стол» поддельного ПК


class Watch:
    def __init__(self, job):
        self.job, self.ev, self.seen, self.cnt = job, [], collections.Counter(), collections.Counter()
        self.ms, self.cyc, self.asked, self.sleeps = 0.0, 0, 0, 0
        self.h, self.pend, self.exec, self.mods, self.back = {}, {}, {}, [], {}
        self.dumps, self.dumped, self.t0, self.main = [], 0, time.time(), None
        self.payload, self.kids, self.fake_alloc, self.last_sys = {}, 0, 0x1F0000000, time.time()
        self.net_left, self.code, self.skip_calls = {}, {}, set(job.get("skip", ()))
        self.decoys = set(job["decoys"])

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
        if (once and self.seen[k] > 1) or len(self.ev) >= MAX_EVENTS:
            return
        self.ev.append([round(time.time() - self.t0, 2), kind, *a])

    # ---- время, которое видит программа
    # Внутри эмулятора часы спешат: команда процессора = миллисекунда. Это выдаёт слежку, поэтому на вопросы программы отвечаем сами:
    # между вопросами проходят доли миллисекунды, сон прибавляется целиком, а кто крутится в ожидании, тому время ускоряем.
    def clock(self):
        self.asked += 1
        self.ms += 0.02 if self.asked < 300 else min(60000, 0.02 * 1.1 ** min(self.asked - 300, 200))
        return self.ms

    def filetime(self):
        return int((self.born + self.clock() / 1000 + 11644473600) * 10 ** 7)

    def own_call(self):
        """Спрашивает сама программа, а не библиотека Windows или .NET: у тех свои счёты со временем."""
        ret = self.u(self.app.read_register(self.R.rsp), 4 if self.wow else 8)
        m = next((m for m in self.mods if m[1] <= ret < m[1] + m[2]), None)
        return not m or bool(self.main and m[1] == self.main[1])

    def rdtsc(self, _):
        ip = self.app.read_register(self.R.rip)
        if not self.main or not self.main[1] <= ip < self.main[1] + self.main[2]:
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
        for p in ("\\??\\", "\\\\?\\", "\\DosDevices\\"):
            if s.startswith(p):
                s = s[len(p):]
        return s.replace("/", "\\")

    def later(self, ptr, kind, name):
        """Номер (handle) система запишет после вызова — прочитаем его при следующем вызове этого потока."""
        app = self.app
        self.pend[app.current_thread_id] = (ptr, kind, name)
        # у 32-битных программ место под номер живёт недолго: читаем его сразу, как только вызов вернулся
        try:
            ip = app.read_register(self.R.rip)
            ip += 2 if self.mem(ip, 2) == b"\x0f\x05" else 0
            if ip not in self.back:
                self.back[ip] = app.hooks.memory_execution_at(ip, lambda *a: self.settle())
        except Exception as e:
            self.cnt["!back " + type(e).__name__] += 1

    def settle(self):
        p = self.pend.pop(self.app.current_thread_id, None)
        if p:
            try:
                h = self.u(p[0])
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
            sp = app.read_register(R.rsp)
            regs = (app.read_register(R.r10), app.read_register(R.rdx), app.read_register(R.r8), app.read_register(R.r9))

            def arg(i):                                   # счёт с 1
                return regs[i - 1] if i <= 4 else self.u(sp + 0x28 + (i - 5) * 8)
            return f(arg)
        except Exception as e:
            self.cnt["!" + type(e).__name__] += 1
            return None

    def fake(self, h):
        return NEW_PROC <= h < NEW_PROC + 0x10000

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
        if acc & 0x40000116 or acc & 0x10000000 or disp in (0, 2, 4, 5):       # запись, дописывание или создание
            self.note("mkdir" if opts & 1 else "write_open", p, disp)
        elif low in self.decoys:
            self.note("open", p)
        elif low.startswith(("\\device", "\\\\.\\", "\\pipe")) or "physicaldrive" in low:
            self.note("device", p)
        if acc & 0x40000116 and "physicaldrive" in low:
            self.note("raw_disk", p)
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

    def sys_write(self, a):
        k, p = self.h.get(a(1), ("", ""))
        if k == "file" and p:
            self.note("write", p, self.mem(a(6), min(a(7) & 0xFFFFFFFF, 16)).hex())

    def sys_setinfo(self, a):
        k, p = self.h.get(a(1), ("", ""))
        cls = a(5) & 0xFFFFFFFF
        if cls in (10, 65):
            n = self.u(a(3) + 16, 4)
            self.note("rename", p, self.path(self.mem(a(3) + 20, min(n, 2048)).decode("utf-16le", "replace")))
        elif cls in (13, 64) and self.u(a(3), 1) & 1:
            self.note("delete", p)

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
        if cls != 5:
            return None
        self.note("list_processes")
        teb = self.app.read_register(self.R.gs_base)
        pid, tid = self.u(teb + 0x40), self.u(teb + 0x48)
        rows = list(PROCESSES) + [(self.job["name"], pid, 4688)]
        buf, size, rl = a(2), a(3) & 0xFFFFFFFF, a(4)
        blobs, off = [], 0
        for i, (name, p, parent) in enumerate(rows):
            nm = name.encode("utf-16le")
            ln = (0x100 + 0x50 + len(nm) + 2 + 15) & ~15
            b = bytearray(ln)
            struct.pack_into("<II", b, 0, 0 if i == len(rows) - 1 else ln, 1)
            struct.pack_into("<HHIQ", b, 0x38, len(nm), len(nm) + 2, 0, buf + off + 0x150)
            struct.pack_into("<i", b, 0x48, 8)
            struct.pack_into("<QQII", b, 0x50, p, parent, 120, 0 if parent < 1000 else 1)
            struct.pack_into("<QQ", b, 0x100 + 0x28, p, tid if p == pid else p + 4)
            struct.pack_into("<ii", b, 0x100 + 0x38, 8, 8)
            b[0x150:0x150 + len(nm)] = nm
            blobs.append(bytes(b))
            off += ln
        self.put(rl, off, 4)
        if size < off:
            return self.ret(TOO_SMALL)
        self.app.write_memory(buf, b"".join(blobs))
        return self.ret(OK)

    def sys_openprocess(self, a):
        pid = self.u(a(4)) if a(4) else 0
        name = next((n for n, p, _ in PROCESSES if p == pid), None)
        if not name:
            return None
        self.note("open_process", name, a(2) & 0xFFFFFFFF)
        if pid < 1000 or name == "MsMpEng.exe":
            return self.ret(DENIED)
        h = NEW_PROC + pid * 4 % 0x7000
        self.h[h] = ("process", name)
        self.put(a(1), h)
        return self.ret(OK)

    def on_fake(self, a, pos=1, then=OK, note=None):
        h = a(pos)
        if not self.fake(h):
            return None
        if note:
            self.note(note, self.victim(h))
        return self.ret(then)

    def sys_queryproc(self, a):
        h = a(1)
        if not self.fake(h):
            return None
        cls, buf, n = a(2) & 0xFFFFFFFF, a(3), a(4) & 0xFFFFFFFF
        if cls == 0 and n >= 48:
            self.app.write_memory(buf, struct.pack("<QQQQQQ", 0x103, 0x7FF5A0000000, 0xFF, 8, (h - NEW_PROC) // 4, 4688))
            self.put(a(5), 48, 4)
            return self.ret(OK)
        if cls == 37 and n >= 64:                          # сведения об образе: чужая программа той же разрядности, что и наша
            b = struct.pack("<QQQQIHHIHHHBBIII", 0x401000 if self.wow else 0x7FF5A0001000, 0, 0x80000, 0x4000, 2, 0, 10, 10, 0x22, 0x8140 if self.wow else 0xC160, 0x14C if self.wow else 0x8664, 1, 0, 0, 0x50000, 0)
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

    def sys_alloc(self, a):
        if self.fake(a(1)):
            size = self.u(a(4))
            base = self.u(a(2)) or self.fake_alloc
            self.fake_alloc += (size + 0x1FFFF) & ~0xFFFF
            self.put(a(2), base)
            self.note("remote_alloc", self.victim(a(1)), a(6) & 0xFFFFFFFF)
            return self.ret(OK)
        if a(6) & EXEC and a(1) in SELF:
            self.pend_exec = True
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

    def in_code(self, mod, addr):
        """Адрес внутри раздела с кодом? Свои данные библиотека при запуске меняет сама, это не правка."""
        if mod[1] not in self.code:
            pe = mod[1] + self.u(mod[1] + 0x3C, 4)
            n, opt = self.u(pe + 6, 2), self.u(pe + 20, 2)
            rows = [struct.unpack("<8sIIIIIIHHI", self.mem(pe + 24 + opt + i * 40, 40)) for i in range(min(n, 40))]
            self.code[mod[1]] = [(mod[1] + x[2], mod[1] + x[2] + x[1]) for x in rows if x[9] & 0x20000000]
        return any(lo <= addr < hi for lo, hi in self.code[mod[1]])

    def sys_writemem(self, a):
        h, n = a(1), a(4)
        if not self.fake(h):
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
        self.app.write_memory(a(3), b"\0" * n)
        self.put(a(5), n)
        return self.ret(OK)

    def sys_protect(self, a):
        if self.fake(a(1)):
            return self.ret(OK)
        base, size, prot = self.u(a(2)), self.u(a(3)), a(4) & 0xFFFFFFFF
        if a(1) not in SELF:
            return None
        mod = next((m for m in self.mods if m[1] <= base < m[1] + m[2]), None)
        if mod and prot & 0xCC and mod[0].lower() in ("ntdll.dll", "amsi.dll", "kernelbase.dll", "kernel32.dll"):
            if self.in_code(mod, base) and self.from_main():
                self.note("patch_dll", mod[0], self.symbol(mod, base))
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
            if m and m[0].lower() not in ("ntdll.dll", "kernelbase.dll", "kernel32.dll", "wow64.dll", "wow64cpu.dll"):
                return self.main and m[1] == self.main[1]
        return False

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
        if t < -9999:
            self.ms, self.asked, self.sleeps = self.ms + -t / 10000, 0, self.sleeps + 1
        if t < -600000000:                                        # дольше минуты
            self.note("sleep", int(-t // 10000000))

    def sys_loaddriver(self, a):
        self.note("load_driver", self.ustr(a(1)))
        return self.ret(DENIED)

    # ---- снимки памяти
    def dump(self, data, kind):
        if len(data) < 256 or self.dumped + len(data) > MAX_DUMPS or len(self.dumps) >= 40 or not any(data[:65536]):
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
            t = time.gmtime(self.born + self.clock() / 1000 + shift)
            app.write_memory(p[0], struct.pack("<8H", t.tm_year, t.tm_mon, (t.tm_wday + 1) % 7, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec, int(self.ms) % 1000))
            return 1

        def mouse(p):                                      # рука на мыши: курсор каждые полсекунды в новом месте
            k = int(self.ms // 500)
            app.write_memory(p[0], struct.pack("<ii", 700 + k * 137 % 500, 400 + k * 89 % 300))
            return 1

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
        ask("GetLastInputInfo", [P], lambda p: (self.put(p[0] + 4, int(self.ms) - 300 & 0xFFFFFFFF, 4), 1)[1])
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
            if p[10]:
                app.write_memory(p[10], struct.pack("<QQII" if wide64 else "<IIII", h, NEW_THREAD + (h & 0x7FFF), 9000 + self.kids * 4, 9002 + self.kids * 4))
            return 1
        hook("CreateProcessInternalW", [P] * 12, create)

        def shell(p, _):
            a = p[0]
            off = (16, 24, 32, 48, 56, 104) if wide64 else (12, 16, 20, 28, 32, 56)
            verb, file, args = (self.wz(self.u(a + o, ptr), 8192) for o in off[:3])
            h = kid(file, f'"{file}" {args}'.strip(), 0)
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
        hook("OpenServiceW OpenServiceA", [P] * 3, lambda p, w: (self.note("service_open", self.wz(p[1], wide=w)), self.h.__setitem__(SC + 8, ("svc", self.wz(p[1], wide=w))), SC + 8)[2])
        hook("CreateServiceW CreateServiceA", [P] * 13, lambda p, w: (self.note("service_new", self.wz(p[1], wide=w), self.wz(p[7], wide=w), p[4] & 0xFFFFFFFF), SC + 8)[1])
        hook("StartServiceW StartServiceA", [P] * 3, lambda p, w: 1)
        hook("ControlService", [P] * 3, lambda p, w: (self.note("service_ctl", self.h.get(SC + 8, ("", "?"))[1], p[1] & 0xFFFFFFFF), 1)[1])
        hook("ChangeServiceConfigW ChangeServiceConfigA", [P] * 11, lambda p, w: (self.note("service_cfg", self.h.get(SC + 8, ("", "?"))[1], p[2] & 0xFFFFFFFF), 1)[1])
        hook("DeleteService", [P], lambda p, w: (self.note("service_ctl", self.h.get(SC + 8, ("", "?"))[1], 99), 1)[1])
        hook("CloseServiceHandle", [P], lambda p, w: 1)

        # интернет: настоящей сети нет, «сервер» отвечает коротким безвредным файлом
        NET = 0xCC0000
        body = b"MZ" + b"ScanHub polygon: not a real program. " * 60

        def net(url):
            self.note("net", url)
            self.net_left[NET + 16] = len(body)
            return NET + 16

        def read(p, _):
            left = self.net_left.get(NET + 16, 0)
            n = min(left, p[2] & 0xFFFFFFFF)
            if n:
                app.write_memory(p[1], body[len(body) - left:len(body) - left + n])
            self.net_left[NET + 16] = left - n
            self.put(p[3], n, 4)
            return 1

        def avail(p, _):
            self.put(p[1], self.net_left.get(NET + 16, 0), 4)
            return 1

        def status(p, w, buf=2, ln=3):
            q = p[1] & 0xFFFFFFFF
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
            s = "https" if (p[7 if len(p) > 7 else 6] or 0) & 0x800000 else "http"
            verb = self.wz(p[1], wide=w) or "GET"
            path = self.wz(p[2], wide=w)
            self.note("http", verb, s + "://" + host.get("h", "?") + ("" if path.startswith("/") else "/") + path)
            return net("http://" + host.get("h", "?") + ("" if path.startswith("/") else "/") + path)
        hook("InternetOpenW InternetOpenA", [P] * 5, lambda p, w: NET + 4)
        hook("InternetConnectW InternetConnectA", [P] * 8, connect)
        hook("HttpOpenRequestW HttpOpenRequestA", [P] * 8, request)
        hook("InternetOpenUrlW InternetOpenUrlA", [P] * 6, lambda p, w: net(self.wz(p[1], wide=w)))
        hook("HttpSendRequestW HttpSendRequestA", [P] * 5, lambda p, w: (self.note("net_send", p[4] & 0xFFFFFFFF) if p[4] else 0, 1)[1])
        hook("InternetReadFile", [P] * 4, read)
        hook("InternetQueryDataAvailable", [P] * 4, avail)
        hook("HttpQueryInfoW HttpQueryInfoA", [P] * 5, status)
        hook("InternetSetOptionW InternetSetOptionA", [P] * 4, lambda p, w: 1)
        hook("InternetCloseHandle", [P], lambda p, w: 1)
        hook("InternetCheckConnectionW InternetCheckConnectionA", [P] * 3, lambda p, w: (net(self.wz(p[0], wide=w)), 1)[1])
        hook("InternetGetConnectedState", [P] * 2, lambda p, w: (self.put(p[0], 0x12, 4), 1)[1])
        hook("URLDownloadToFileW", [P] * 5, lambda p, w: (net(self.wz(p[1])), self.note("download", self.wz(p[1]), self.wz(p[2])), 0)[2])
        hook("URLDownloadToFileA", [P] * 5, lambda p, w: (net(self.wz(p[1], wide=False)), self.note("download", self.wz(p[1], wide=False), self.wz(p[2], wide=False)), 0)[2])
        hook("WinHttpOpen", [P] * 5, lambda p, w: NET + 4)
        hook("WinHttpConnect", [P] * 4, lambda p, w: connect(p, True))
        hook("WinHttpOpenRequest", [P] * 7, lambda p, w: request(p, True))
        hook("WinHttpSendRequest", [P] * 7, lambda p, w: (self.note("net_send", p[4] & 0xFFFFFFFF) if p[4] else 0, 1)[1])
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
            return {1: 1, 2: 5, 3: 6, 4: 6, 5: 4, 6: 11}.get(p[3] & 0xF, 1)
        hook("MessageBoxW MessageBoxA", [P] * 4, box)
        hook("MessageBoxExW MessageBoxExA", [P] * 5, box)

        # подглядывание и пароли — только запись
        hook("CryptUnprotectData", [P] * 7, lambda p, w: self.note("dpapi"))
        hook("SetWindowsHookExW SetWindowsHookExA", [P] * 4, lambda p, w: self.note("hook", p[0] & 0xFFFFFFFF, p[3] & 0xFFFFFFFF))
        hook("BitBlt", [P] * 9, lambda p, w: self.note("bitblt"))
        hook("GetClipboardData", [P], lambda p, w: self.note("clip_read"))
        hook("SetClipboardData", [P] * 2, lambda p, w: self.note("clip_write"))
        hook("CryptEncrypt", [P] * 7, lambda p, w: self.note("encrypt"))
        hook("BCryptEncrypt", [P] * 10, lambda p, w: self.note("encrypt"))
        hook("IsDebuggerPresent", [], lambda p, w: self.note("antidebug", "IsDebuggerPresent"))
        hook("ExitWindowsEx", [P] * 2, lambda p, w: (self.note("reboot"), 1)[1])
        hook("RtlSetProcessIsCritical", [P] * 3, lambda p, w: (self.note("critical"), 0)[1])

    # ---- прогон
    def run(self):
        import sogen
        job, self.sg, self.R = self.job, sogen, sogen.Register
        self.skip = sogen.HookContinuation.skip
        with open(job["sample"], "rb") as f:
            head = f.read(4096)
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
            return ["203.0.113.7"]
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
            "NtQueryValueKey": S.sys_queryvalue, "NtQuerySystemInformation": S.sys_procs, "NtOpenProcess": S.sys_openprocess,
            "NtQueryInformationProcess": S.sys_queryproc, "NtAllocateVirtualMemory": S.sys_alloc, "NtAllocateVirtualMemoryEx": S.sys_allocex, "NtMapViewOfSectionEx": S.sys_mapview, "NtWriteVirtualMemory": S.sys_writemem,
            "NtReadVirtualMemory": S.sys_readmem, "NtProtectVirtualMemory": S.sys_protect, "NtCreateThreadEx": S.sys_newthread,
            "NtMapViewOfSection": S.sys_mapview, "NtUnmapViewOfSection": lambda a: S.on_fake(a, note="remote_unmap"),
            "NtFreeVirtualMemory": S.on_fake, "NtFlushInstructionCache": S.on_fake, "NtQueryVirtualMemory": S.sys_queryvm,
            "NtSetInformationProcess": S.on_fake, "NtOpenProcessToken": lambda a: S.on_fake(a, then=DENIED), "NtOpenProcessTokenEx": lambda a: S.on_fake(a, then=DENIED),
            "NtSuspendProcess": lambda a: S.on_fake(a, note="kill_process"), "NtResumeProcess": S.on_fake,
            "NtSetInformationThread": S.sys_setthread, "NtResumeThread": S.sys_fakethread(None), "NtSetContextThread": S.sys_fakethread("remote_context"), "NtGetContextThread": S.sys_fakethread(None),
            "NtQueueApcThread": S.sys_fakethread("remote_thread"), "NtQueueApcThreadEx": S.sys_fakethread("remote_thread"),
            "NtSuspendThread": S.sys_fakethread(None), "NtDuplicateObject": S.sys_dup, "NtQueryInformationThread": S.sys_fakethread(None), "NtClose": S.sys_close, "NtWaitForSingleObject": S.sys_wait, "NtTerminateProcess": S.sys_exit,
            "NtCreateMutant": S.sys_mutant, "NtDelayExecution": S.sys_sleep, "NtLoadDriver": S.sys_loaddriver,
            "NtUserGetAsyncKeyState": lambda a: S.note("keys"), "NtShutdownSystem": lambda a: (S.note("reboot"), S.ret(DENIED))[1],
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
                   repeats={k[0]: n for k, n in self.seen.most_common(40) if k[0] in ("keys", "bitblt", "encrypt", "clip_read", "clip_write")})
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
