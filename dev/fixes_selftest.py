"""Проверка исправлений 2.6: ложные тревоги, копии перед удалением, ссылки на папки, обновление с откатом.

Всё — во временной папке и на подменённых функциях. Реестр, настройки Windows и настоящие файлы не трогаются.
Запуск:  python -X utf8 dev\\fixes_selftest.py
"""
import ctypes
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)
import pcclean  # noqa: E402
import scanhub  # noqa: E402
import services  # noqa: E402
import system  # noqa: E402
import tweaks  # noqa: E402
import uninstall  # noqa: E402

OK, FAIL = [], []
# AppData поиск мусора пропускает нарочно, поэтому там тест ничего бы не проверил
T = tempfile.mkdtemp(prefix="sh_fix_", dir=os.environ.get("PUBLIC") if "\\appdata\\" in tempfile.gettempdir().lower() + "\\" else None)
real_run = subprocess.run


def check(name, cond, detail=""):
    (OK if cond else FAIL).append(name)
    print(("  ok   " if cond else "  FAIL ") + name + (f"  → {detail}" if detail != "" and not cond else ""))


def mk(*p, data=b"x"):
    p = os.path.join(T, *p)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
    return p


def junction(link, target):
    real_run(["cmd", "/c", "mklink", "/J", link, target], capture_output=True)
    assert os.path.isjunction(link)


def t_circl():
    f = mk("circl", "hello.txt", data=b"hello")
    real = services.request
    for trust, bad, want in ((100, True, "unknown"), (20, True, "suspicious"), (100, False, "clean")):
        body = {"SHA-1": "x", "hashlookup:trust": trust, "FileName": "a"} | ({"KnownMalicious": "src"} if bad else {})
        services.request = lambda *a, **k: (200, body)
        try:
            code, v = services.run("circl", "lookup", "", f, lambda s: None, lambda: False)
        finally:
            services.request = real
        check(f"CIRCL: доверие {trust}, отметка {bad} → {want}", v[0] == want, v)


def t_defender():
    d = system.defender_code
    check("Defender: нашёл угрозу", d(2, ["Scan starting...", "Scanning C:\\a found 1 threats."]) == 2)
    check("Defender: нет файла — не угроза", d(2, ["CmdTool: Failed with hr = 0x80070002. Check C:\\x.log"]) == -2)
    check("Defender: угроза и ошибка рядом — угроза", d(2, ["found 3 threats.", "Failed with hr = 0x1"]) == 2)
    check("Defender: непонятный ответ — перестраховка", d(2, ["???"]) == 2)
    check("Defender: чисто", d(0, []) == 0)


def t_dups():
    a = mk("d", "a.bin", data=os.urandom(1 << 21))
    os.link(a, os.path.join(T, "d", "hard.bin"))
    check("дубликаты: жёсткая ссылка — не копия", pcclean.duplicates(os.path.join(T, "d"))["groups"] == [])
    mk("d2", "real", "x.bin", data=os.urandom(1 << 21))
    junction(os.path.join(T, "d2", "lnk"), os.path.join(T, "d2", "real"))
    check("дубликаты: та же папка через ссылку — не копия", pcclean.duplicates(os.path.join(T, "d2"))["groups"] == [])
    b = os.urandom(1 << 21)
    mk("d3", "1.bin", data=b)
    mk("d3", "sub", "2.bin", data=b)
    check("дубликаты: настоящие копии находятся", len(pcclean.duplicates(os.path.join(T, "d3"))["groups"]) == 1)


def t_empty():
    os.makedirs(os.path.join(T, "out", "e1", "e2"))
    os.makedirs(os.path.join(T, "root", "really", "empty"))
    mk("root", "full", "f.txt")
    junction(os.path.join(T, "root", "link"), os.path.join(T, "out"))
    os.makedirs(os.path.join(T, "root", "has"))
    junction(os.path.join(T, "root", "has", "l"), os.path.join(T, "out"))
    r = [os.path.relpath(f["path"], os.path.join(T, "root")) for f in pcclean.empty_folders(os.path.join(T, "root"))["folders"]]
    check("пустые папки: только настоящие, без ссылок", r == ["really"], r)
    pcclean.remove_empty([os.path.join(T, "root", x) for x in ("really", "full", "link", "has")])
    check("пустые папки: удалилась только пустая", sorted(os.listdir(os.path.join(T, "root"))) == ["full", "has", "link"])
    check("пустые папки: за ссылкой всё цело", os.path.isdir(os.path.join(T, "out", "e1", "e2")))


def t_reg_backup():
    calls = []

    class R:
        returncode = 0
        stdout = b""

    def fake(cmd, **k):
        calls.append(cmd)
        r = R()
        if cmd[1] == "export":
            r.returncode = 1 if fail else 0
            if not fail:
                with open(cmd[3], "wb") as f:
                    f.write(b"0" * 200)
        return r
    keep_b, keep_sp = pcclean.BACKUPS, uninstall.subprocess
    pcclean.BACKUPS = os.path.join(T, "bak")
    uninstall.subprocess = type("S", (), {"run": staticmethod(fake), "TimeoutExpired": subprocess.TimeoutExpired})
    try:
        items = [{"kind": "regkey", "path": f"HK{h}\\Software\\ShxFake{i}"} for i in range(3) for h in ("CU", "LM")]
        fail, el = False, []
        uninstall.remove_leftovers(items, lambda ops, **k: el.extend(ops) or [{"ok": True, "code": 0}] * len(ops))
        exp = [c[3] for c in calls if c[1] == "export"]
        check("реестр: у каждого раздела своя копия", len(exp) == 6 == len(set(map(str.lower, exp))), exp)
        check("реестр: права администратора — только для общих разделов", len(el) == 3 and all("reg.exe delete" in o["cmd"][3] for o in el))
        calls.clear()
        el.clear()
        fail = True
        r = uninstall.remove_leftovers(items, lambda ops, **k: el.extend(ops) or [])
        check("реестр: нет копии — ничего не удаляем", all(c[1] == "export" for c in calls) and not el and len(r["errors"]) == 6, calls)
        fail = False
        shutil.rmtree(pcclean.BACKUPS)

        def denied(ops, **k):
            raise PermissionError("нет")
        uninstall.remove_leftovers(items, denied)
        check("реестр: UAC отменён — лишних копий не остаётся", len(os.listdir(pcclean.BACKUPS)) == 3)
    finally:
        pcclean.BACKUPS, uninstall.subprocess = keep_b, keep_sp
    # настоящий раздел: копия и удаление одной командой, как их выполнит помощник
    key = "HKEY_CURRENT_USER\\Software\\ShxTest'\u2019 $x"
    subprocess.run(["reg", "add", key, "/v", "a", "/d", "1", "/f"], capture_output=True)
    bak = os.path.join(T, "it's.reg")
    r = subprocess.run(uninstall._reg_op(key, bak)["cmd"], capture_output=True)
    gone = subprocess.run(["reg", "query", key], capture_output=True).returncode != 0
    check("реестр: копия и удаление одной командой", r.returncode == 0 and gone and os.path.getsize(bak) > 60, r)
    r = subprocess.run(uninstall._reg_op("HKEY_CURRENT_USER\\Software\\ShxNoSuch", bak)["cmd"], capture_output=True)
    check("реестр: копия не снялась — до удаления не доходит", r.returncode == 9, r)


def t_sessions():
    import scanhub
    s = scanhub._sessions()
    k = ctypes.windll.kernel32
    v = ctypes.c_ulong()
    k.ProcessIdToSessionId(os.getpid(), ctypes.byref(v))
    check("сеансы: свой определяется верно", s.get(os.getpid()) == v.value, (s.get(os.getpid()), v.value))
    check("сеансы: видны и чужие процессы", len(set(s.values())) > 1, set(s.values()))


def t_shortcuts():
    import json
    keep = pcclean.BACKUPS, pcclean.HOME
    pcclean.BACKUPS, pcclean.HOME = os.path.join(T, "bak2"), T
    try:
        a, b = mk("desk", "Игра.lnk", data=b"one"), mk("menu", "Игра.lnk", data=b"two")
        r = pcclean.shortcuts_remove([a, b], lambda ops: [])
        m = json.load(open(os.path.join(r["backup"], pcclean.LNK_MAP), encoding="utf-8"))
        got = [open(os.path.join(r["backup"], m[p]), "rb").read() for p in (a, b)]
        check("ярлыки: одинаковые имена не затирают друг друга", got == [b"one", b"two"] and r["removed"] == 2, got)
    finally:
        pcclean.BACKUPS, pcclean.HOME = keep


def t_tweaks():
    reg = {"A": 0, "B": 0}
    keep = tweaks.TWEAK_BAK, tweaks.reg_get, tweaks.apply_ops
    tweaks.TWEAK_BAK = os.path.join(T, "tweaks.json")
    tweaks.reg_get = lambda r, k, n: (True, "dword", reg[n])
    ops = {n: [{"root": "HKLM", "key": "k", "name": n, "kind": "dword", "value": 1}] for n in reg}

    def half(o, run):
        reg["A"] = 1
        raise RuntimeError("вторая не применилась")
    tweaks.apply_ops = half
    try:
        for n in reg:
            tweaks._backup_ops("privacy:" + n, ops[n])
        try:
            tweaks._apply_or_forget(set(), ops["A"] + ops["B"], None)
        except RuntimeError:
            pass
        left = list(tweaks.load(tweaks.TWEAK_BAK, {}))
        check("настройки: копия применённой части остаётся, лишняя убирается", left == ["privacy:A"], left)
    finally:
        tweaks.TWEAK_BAK, tweaks.reg_get, tweaks.apply_ops = keep
    # команды PowerShell: какая из них сработала, известно по ответу помощника
    try:
        tweaks.apply_ops([{"ps": "one"}, {"service": "x", "start": 4}, {"ps": "two"}],
                         lambda el: [{"ok": True, "code": 0}, {"ok": True}, {"ok": True, "code": 0}, {"ok": True, "code": 1, "out": "нет"}])
        check("настройки: ошибка команды замечена", False)
    except RuntimeError as e:
        check("настройки: известно, что применилось", [o["ps"] for o in e.done] == ["one"], e.done)


def t_other_av():
    """Bitdefender — другой антивирус, хотя в его названии есть «defender»."""
    ps = open(os.path.join(ROOT_DIR, "registry", "defender.json"), encoding="utf-8").read()
    for where, text in (("registry", json.loads(ps)["source"]["status_ps"]), ("system", open(os.path.join(ROOT_DIR, "system.py"), encoding="utf-8").read())):
        rx = re.search(r"displayName -notmatch '([^']+)'", text)[1]
        out = subprocess.run(["powershell", "-NoProfile", "-Command", "'Windows Defender','Microsoft Defender Antivirus','Bitdefender Antivirus','Kaspersky' | ? { $_ -notmatch '" + rx + "' }"],
                             capture_output=True, text=True).stdout.split("\n")
        check(f"другой антивирус ({where}): Bitdefender и Kaspersky, но не Defender", [x.strip() for x in out if x.strip()] == ["Bitdefender Antivirus", "Kaspersky"], out)
    import deepscan
    check("подпись: издатель читается", deepscan._signed_by(os.path.join(os.environ["WINDIR"], "explorer.exe"), "Microsoft"))


def t_refused():
    """Сайт автора отвечает 403 — и на вопрос о версии, и на скачивание: человек видит причину, а не «HTTP Error»."""
    import http.server
    import threading
    import scanhub

    class No(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_error(403)
        do_HEAD = do_GET

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), No)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}/x.exe"
    for what, f in (("версия", lambda: scanhub.latest_direct({"source": {"url": url}})),
                    ("скачивание", lambda: scanhub.download(url, os.path.join(tempfile.gettempdir(), "scanhub_403.tmp"), lambda s: None))):
        try:
            f()
            msg = ""
        except Exception as e:
            msg = str(e)
        check(f"отказ сайта понятными словами: {what}", "не отдаёт файл" in msg, msg)
    srv.shutdown()


def t_security():
    """«Вернуть как было» остаётся ровно у того, что применилось."""
    keep = tweaks.TWEAK_BAK, tweaks.SECURITY, tweaks.security_status
    tweaks.TWEAK_BAK = os.path.join(T, "sec.json")
    tweaks.SECURITY = [{"id": n, "ps": n, "ps_revert": "назад " + n} for n in ("a", "b")]
    tweaks.security_status = lambda: None

    def go(run):
        if os.path.exists(tweaks.TWEAK_BAK):
            os.remove(tweaks.TWEAK_BAK)
        try:
            tweaks.security_apply(["a", "b"], run)
        except Exception:
            pass
        return sorted(tweaks.load(tweaks.TWEAK_BAK, {}))

    def raises(e):
        def f(ops):
            raise e
        return f
    try:
        check("защита: применилось всё", go(lambda el: [{"ok": True, "code": 0}] * 2) == ["security:a", "security:b"])
        check("защита: применилась половина", go(lambda el: [{"ok": True, "code": 0}, {"ok": True, "code": 1}]) == ["security:a"])
        check("защита: UAC отменён — откатывать нечего", go(raises(PermissionError("нет"))) == [])
        check("защита: помощник не ответил — откат остаётся", go(raises(RuntimeError("?"))) == ["security:a", "security:b"])
    finally:
        tweaks.TWEAK_BAK, tweaks.SECURITY, tweaks.security_status = keep


def _update_case(name):
    """Папка «ScanHub» со старыми файлами и новые файлы рядом."""
    root = os.path.join(T, name)
    work = os.path.join(root, "data", "update")
    for rel in ("scanhub.py", "a.py", "ui\\x.js"):
        mk(name, rel, data=b"old")
    for rel in ("scanhub.py", "a.py", "ui\\x.js", "new.py"):
        mk(name, "data", "update", "new", rel, data=b"new")
    return root, work, ["scanhub.py", "a.py", "ui\\x.js", "new.py"]


def _state(root):
    return {r: open(os.path.join(root, r), "rb").read() for r in ("scanhub.py", "a.py", "ui\\x.js", "new.py") if os.path.exists(os.path.join(root, r))}


OLD = {"scanhub.py": b"old", "a.py": b"old", "ui\\x.js": b"old"}


def t_https():
    """Новая Windows не знает корневого сертификата: спрашиваем её и пробуем ещё раз, а отказ остаётся отказом."""
    import http.client
    import ssl
    import quiet
    real, ask, n = quiet._connect, quiet.ask_windows, []

    def stub(fail, code):
        def f(self):
            n.append(1)
            if len(n) <= fail:
                e = ssl.SSLCertVerificationError(1, "нет корня")
                e.verify_code = code
                raise e
        return f

    def go(fail, code, learned):
        n.clear()
        quiet._connect, quiet.ask_windows = stub(fail, code), lambda h, p: learned
        try:
            http.client.HTTPSConnection("example.com").connect()
            return True
        except ssl.SSLCertVerificationError:
            return False
    try:
        check("сертификат: Windows подгрузила корень — вторая попытка", go(1, 20, True) and len(n) == 2)
        check("сертификат: Windows сайту не верит — отказ", not go(1, 20, False) and len(n) == 1)
        check("сертификат: просрочен или чужое имя — отказ без второй попытки", not go(1, 10, True) and not go(1, 62, True) and len(n) == 1)
    finally:
        quiet._connect, quiet.ask_windows = real, ask


def t_update_paths():
    import quiet
    ok = quiet._inside
    check("обновление: пути наружу не принимаются", ok("ui\\app.js") and not any(map(ok, ("..\\x.dll", "C:\\x.dll", "\\x.dll", "/x", "a/../../b", ""))))


def t_tidy():
    import time
    import scanhub as S
    keep = S.DATA, S.LOGS, S.HISTORY_FILE, S.ULTRA_FILE
    d = os.path.join(T, "tidy")
    for n in ("aaaaaaaaaa.log", "bbbbbbbbbb.log", "cccccccccc.log", "мой.log"):
        mk("tidy", "logs", n, data=b"1")
    mk("tidy", "history.json", data=b'[{"id": "bbbbbbbbbb"}]')
    for n in ("elev_" + "a" * 32 + ".started", "elev_" + "b" * 32 + ".started", "config.json"):
        mk("tidy", n, data=b"{}")
    old = time.time() - 40 * 86400
    for n in ("logs\\aaaaaaaaaa.log", "logs\\bbbbbbbbbb.log", "logs\\мой.log", "elev_" + "a" * 32 + ".started", "config.json"):
        os.utime(os.path.join(d, n), (old, old))
    try:
        S.DATA, S.LOGS, S.HISTORY_FILE, S.ULTRA_FILE = d, os.path.join(d, "logs"), os.path.join(d, "history.json"), os.path.join(d, "ultra.json")
        n = S.tidy()
        left = sorted(os.listdir(d)) + sorted(os.listdir(S.LOGS))
        check("уборка за собой: только старые журналы вне истории", n == 2 and "bbbbbbbbbb.log" in left and "cccccccccc.log" in left and "мой.log" in left and "config.json" in left and "aaaaaaaaaa.log" not in left, left)
    finally:
        S.DATA, S.LOGS, S.HISTORY_FILE, S.ULTRA_FILE = keep
    import metrics
    check("простой считается и с геймпадом", isinstance(metrics.idle_seconds(), float))


def t_python():
    """Обновление встроенного Python: качаем только когда нужно, чужое не ставим."""
    import hashlib
    import io
    import urllib.request
    import zipfile
    import scanhub as S
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n in ("python.exe", "python314._pth", "../evil.dll"):
            z.writestr(n, "new")
    data, asked = b.getvalue(), []

    class Net(io.BytesIO):
        pass

    def net(req, timeout=0):
        asked.append(req.full_url)
        return Net(data)
    v = sys.version_info
    new, sha = f"{v[0]}.{v[1]}.{v[2] + 1}", hashlib.sha256(data).hexdigest()
    keep = S.sys.executable, S.ROOT, urllib.request.urlopen
    code = lambda ver, s: f'PY_EMBED = ("{ver}", "{s}")\n'
    try:
        urllib.request.urlopen, S.ROOT = net, os.path.join(T, "py")
        d = os.path.join(T, "pynew")
        check("Python: установленный человеком не трогаем", S.fresh_python(code(new, sha), d) == [] and not asked)
        S.sys.executable = os.path.join(S.ROOT, "python", "pythonw.exe")
        check("Python: та же версия и другой 3.x не ставятся", S.fresh_python(code("%d.%d.%d" % v[:3], sha), d) == [] and S.fresh_python(code(f"3.{v[1] + 1}.0", sha), d) == [] and not asked)
        check("Python: чужой архив не ставится", S.fresh_python(code(new, "0" * 64), d) == [] and not os.path.exists(os.path.join(d, "python")))
        check("Python: новый ставится, пути ScanHub и лишние файлы не трогаются", S.fresh_python(code(new, sha), d) == [os.path.join("python", "python.exe")] and "python.org" in asked[0], asked)
    finally:
        S.sys.executable, S.ROOT, urllib.request.urlopen = keep


def t_update():
    import json
    import quiet
    root, work, files = _update_case("u1")
    quiet.swap_files(root, work, files)
    check("обновление: все файлы новые", set(_state(root).values()) == {b"new"} and len(_state(root)) == 4)
    root, work, files = _update_case("u2")
    os.remove(os.path.join(work, "new", "scanhub.py"))              # последний файл «пропал» — ошибка посреди замены
    try:
        quiet.swap_files(root, work, files)
        check("обновление: ошибка замечена", False)
    except RuntimeError as e:
        check("обновление: при ошибке вернулась прежняя версия", _state(root) == OLD and "Вернул" in str(e), (_state(root), e))
    root, work, files = _update_case("u3")
    put, n = quiet._put, []

    def dies(src, dst):
        n.append(dst)
        if len(n) == 3:
            raise KeyboardInterrupt                                  # будто выключили питание
        put(src, dst)
    quiet._put = dies
    try:
        quiet.swap_files(root, work, files)
    except KeyboardInterrupt:
        pass
    finally:
        quiet._put = put
    check("обновление: обрыв оставил смесь файлов", _state(root) != OLD)
    check("обновление: следующий запуск вернул прежнюю версию", quiet.recover_update(root) and _state(root) == OLD, _state(root))
    check("обновление: второй раз возвращать нечего", quiet.recover_update(root) is False)
    # обрыв, после которого новые модули не загружаются: прежние должны вернуться раньше, чем ScanHub начнёт их загружать
    root = os.path.join(T, "u5")
    os.makedirs(os.path.join(root, "data", "update", "old"))
    for f in ("scanhub.py", "quiet.py"):
        shutil.copy2(os.path.join(ROOT_DIR, f), root)
    mk("u5", "atomtraits.py", data=b"def broken(")
    mk("u5", "data", "update", "old", "atomtraits.py", data=b"ok = 1")
    mk("u5", "data", "update", "swap.json", data=json.dumps({"pid": 0, "files": ["atomtraits.py"]}).encode())
    r = subprocess.run([sys.executable, "-I", os.path.join(root, "scanhub.py")], capture_output=True, timeout=60)
    check("обновление: смесь файлов чинится до загрузки модулей", r.returncode == 0 and open(os.path.join(root, "atomtraits.py"), "rb").read() == b"ok = 1", r.stderr[-300:])
    root = os.path.join(T, "u6")                    # другая папка: перезапущенный выше ScanHub ещё может работать с u5
    mk("u6", "data", "update", "swap.json", data=json.dumps({"pid": 0, "files": ["atomtraits.py"]}).encode())
    undo, quiet._undo = quiet._undo, lambda *a: ["atomtraits.py"]
    check("обновление: вернулось не всё — без вечного перезапуска, копия цела", quiet.recover_update(root) is False and os.path.exists(os.path.join(root, "data", "update", "swap.json")))
    quiet._undo = undo
    root, work, files = _update_case("u4")
    exe = os.path.join(root, "a.py")
    import ctypes
    ctypes.windll.kernel32.CreateFileW.restype = ctypes.c_void_p
    h = ctypes.windll.kernel32.CreateFileW(exe, 0x80000000, 1 | 4, None, 3, 0, None)      # занят, как работающий ScanHub.exe: удалить нельзя, переименовать можно
    try:
        quiet.swap_files(root, work, files)
        check("обновление: занятый файл тоже заменился", _state(root)["a.py"] == b"new")
    finally:
        ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(h))
    t_python()
    t_tidy()
    t_update_paths()
    t_https()
    p = os.path.join(T, "j.json")
    quiet.save_json(p, {"a": 1})
    try:
        quiet.save_json(p, {"a": object()})
    except TypeError:
        pass
    check("запись: ошибка не портит старый файл", json.load(open(p, encoding="utf-8")) == {"a": 1} and
          not [x for x in os.listdir(T) if x.endswith(".tmp")])


def t_names():
    import i18n
    i18n._load()
    s = r"C:\Users\Новая\проверка.txt готово"
    check("перевод: путь остаётся как есть", r"C:\Users\Новая\проверка.txt" in i18n.tr(s), i18n.tr(s))
    check("перевод: имя файла не переводится", "проверка.txt" in i18n.tr("Файл «проверка.txt» — угроз нет"), i18n.tr("Файл «проверка.txt» — угроз нет"))
    for n in ("C:\\Новая проверка\\setup.exe", "проверка.7z", "\u2068Новая проверка\u2069"):
        check("перевод: не меняется " + n.strip("\u2068\u2069"), n in i18n.tr(n + " — угроз нет"), i18n.tr(n + " — угроз нет"))


def t_drivers():
    import drvfix
    p = mk("inf", "a.inf", data=b"%x% = y, ACPI\\INT3400\r\n%z% = y, PCI\\VEN_8086&DEV_15F3&SUBSYS_1\r\n")
    d = lambda k: {"номера_оборудования": [], "номер_для_поиска": k}
    check("драйвер: похожий номер не подходит", not drvfix.match([p], [d("ACPI\\INT34")]))
    check("драйвер: свой номер подходит", bool(drvfix.match([p], [d("PCI\\VEN_8086&DEV_15F3")])))


def t_server():
    import http.client
    import threading
    import scanhub
    scanhub.PORT = 8796
    srv = scanhub.Server((scanhub.HOST, scanhub.PORT), scanhub.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def get(path, **h):
        c = http.client.HTTPConnection("127.0.0.1", scanhub.PORT, timeout=15)
        c.putrequest("GET", path, skip_host=True)
        c.putheader("Host", f"127.0.0.1:{scanhub.PORT}")
        for k, v in h.items():
            c.putheader(k.replace("_", "-"), v)
        c.endheaders()
        r = c.getresponse()
        r.read()
        return r.status
    try:
        check("сервер: своя страница открывается", get("/") == 200)
        check("сервер: без ключа — отказ", get("/api/jobs") == 403)
        check("сервер: с ключом — ответ", get("/api/jobs", X_Token=scanhub.TOKEN) == 200)
        check("сервер: //api мимо проверки не проходит", get("//api/jobs") in (400, 403))
        check("сервер: чужой сайт — отказ даже с ключом", get("/api/jobs", X_Token=scanhub.TOKEN, Origin="https://evil.example") == 403)
        check("сервер: свой Origin — можно", get("/api/jobs", X_Token=scanhub.TOKEN, Origin=f"http://127.0.0.1:{scanhub.PORT}") == 200)
        real = scanhub._other_session
        scanhub._other_session = lambda port: True
        check("сервер: другому пользователю ПК страница не отдаётся", get("/") == 403)
        scanhub._other_session = real
    finally:
        srv.shutdown()


def cleanup():
    for r, dirs, _ in os.walk(T):
        for d in list(dirs):
            p = os.path.join(r, d)
            if os.path.isjunction(p):
                os.rmdir(p)
                dirs.remove(d)
    shutil.rmtree(T, ignore_errors=True)


def t_send_missing():
    """Файла нет в базах: отправляется сам, только если это разрешили, и только программы и скрипты."""
    real, nap = services.request, services.nap
    sent = []

    def fake(url, headers, data=None, method=None, timeout=120):
        if data:
            sent.append(url)
            return (200, {"data_id": "7"}) if fake.ok else (500, {})
        if "/file/7" in url:
            return 200, {"scan_results": {"progress_percentage": 100, "total_avs": 2, "scan_details": {"A": {"scan_result_i": 0}, "B": {"scan_result_i": 0}}}}
        return 404, {}
    services.request, services.nap = fake, lambda *a: None
    services._speed.update(bps=0, at=0)
    try:
        with tempfile.TemporaryDirectory() as d:
            exe, doc = os.path.join(d, "a.exe"), os.path.join(d, "b.docx")
            for f in (exe, doc):
                with open(f, "wb") as h:
                    h.write(b"MZ")

            def go(f, on, ok=True):
                fake.ok, det = ok, []
                sent.clear()
                return services.run("metadefender", "lookup", "k", f, lambda s: None, lambda: False, details=det, send_missing=on)[1][0], len(sent), det
            check("нет в базе, отправка выключена: файл не уходит", go(exe, False)[:2] == ("unknown", 0))
            r = go(exe, True)
            check("нет в базе, отправка включена: файл проверен", r[:2] == ("clean", 1) and r[2][0].get("sent") and len(r[2]) == 1, r)
            check("документ сам не отправляется", go(doc, True)[:2] == ("unknown", 0))
            check("папка сама не отправляется", go(d, True)[1] == 0)
            r = go(exe, True, False)
            check("отправка не удалась: «нет в базе», а не ошибка", r[0] == "unknown" and r[2][0].get("send_error"), r)
            services._speed.update(bps=0.001, at=time.time())
            r = go(exe, True)
            check("медленный интернет: остальным сервисам не шлём и объясняем", r[:2] == ("unknown", 0) and "медленный" in r[2][0].get("send_error", ""), r)
            services._speed.update(bps=0, at=0)
    finally:
        services.request, services.nap = real, nap


def t_code_everywhere():
    """Код программы (Electron) уходит во все сервисы, даже через медленный интернет; обрыв связи во время ожидания не теряет ответ"""
    real, nap, find, pack = services.request, services.nap, services.appcode.find, services.appcode.pack
    log = []

    def fake(url, headers, data=None, method=None, timeout=120):
        if data:
            log.append("send")
            return 200, {"data_id": "7", "flow_id": "7"}
        if "/file/7" in url or "/scan/7" in url:
            log.append("ask")
            if fake.drop:
                fake.drop -= 1
                raise ConnectionResetError("Remote end closed connection without response")
            return 200, {"scan_results": {"progress_percentage": 100, "total_avs": 1, "scan_details": {"A": {"scan_result_i": 0}}},
                         "allFinished": True, "reports": {"1": {"finalVerdict": {"verdict": fake.fs}}}}
        return 404, {}
    fake.drop, fake.fs = 0, "no_threat"
    services.request, services.nap = fake, lambda *a: None
    services.appcode.find = lambda p: p + ".asar"

    def fake_pack(a, out, stopped=None, kept=None):
        with open(out, "wb") as h:
            h.write(b"PK" + bytes(5000))
        return 1
    services.appcode.pack = fake_pack
    try:
        with tempfile.TemporaryDirectory() as d:
            exe = os.path.join(d, "big.exe")
            with open(exe, "wb") as h:
                h.write(b"MZ")
                h.truncate(services.MAX_UPLOAD + 10)
            for svc in ("filescan", "metadefender"):
                for drop in (0, 3, 99):
                    log.clear()
                    fake.drop, det = drop, []
                    services._speed.update(bps=30000, at=time.time())
                    out = services.run(svc, "lookup", "k", exe, lambda s: None, lambda: False, details=det, send_missing=True)[1]
                    name = f"{svc}, обрывов {drop}"
                    if drop < 99:
                        check(f"код ушёл и ответ получен: {name}", out == ["clean", "Код программы чист"] and log.count("send") == 1 and det[0].get("part") == "code", (out, log, det))
                    else:
                        check(f"связь не вернулась — «отправлен, но ответа нет»: {name}", out[0] == "unknown" and det[0].get("no_answer") and log.count("send") == 1, (out, det))
            fake.drop, fake.fs = 0, "unknown"
            out = services.run("filescan", "lookup", "k", exe, lambda s: None, lambda: False, details=[], send_missing=True)[1]
            check("Filescan без вывода — не «нет в базе»", out == ["unknown", "Вывода нет"], out)
    finally:
        services.request, services.nap, services.appcode.find, services.appcode.pack = real, nap, find, pack
        services._speed.update(bps=0, at=0)


def t_few_engines():
    """В базе MetaDefender старый ответ двух антивирусов: файл отправляется заново; без разрешения — честная пометка"""
    real, nap = services.request, services.nap

    def rep(n):
        return 200, {"scan_results": {"progress_percentage": 100, "total_avs": n, "scan_details": {f"A{i}": {"scan_result_i": 0} for i in range(n)}}}

    def fake(url, headers, data=None, method=None, timeout=120):
        if data:
            fake.sent += 1
            return (200, {"data_id": "7"}) if fake.ok else (500, {})
        return rep(21) if "/file/7" in url else rep(fake.base)
    services.request, services.nap = fake, lambda *a: None
    try:
        with tempfile.TemporaryDirectory() as d:
            exe = os.path.join(d, "a.exe")
            with open(exe, "wb") as h:
                h.write(b"MZ")

            def go(on, ok=True, base=2):
                fake.sent, fake.ok, fake.base, det = 0, ok, base, []
                v = services.run("metadefender", "lookup", "k", exe, lambda s: None, lambda: False, details=det, send_missing=on)[1][0]
                return v, fake.sent, len(det), det[0]["total"], bool(det[0].get("few")), bool(det[0].get("refreshed")), bool(det[0].get("old_only"))
            check("старый ответ двух антивирусов: файл проверен заново", go(True) == ("clean", 1, 1, 21, False, True, False), go(True))
            check("отправка запрещена: файл не уходит, пометка есть", go(False) == ("clean", 0, 1, 2, True, False, False), go(False))
            check("отправить не вышло: старый ответ с пометкой", go(True, False) == ("clean", 1, 1, 2, True, False, True), go(True, False))
            check("полный ответ в базе: ничего не отправляем", go(True, True, 21) == ("clean", 0, 1, 21, False, False, False))
    finally:
        services.request, services.nap = real, nap


def t_verdict_speed():
    """Тревог нет — агент отвечает сразу, без поиска; есть тревога — не больше четырёх запросов"""
    import assistant
    job = {"id": "x", "steps": [], "no_web": True, "calls_left": 1}
    check("поиск закрыт, когда тревог нет", "ошибка" in assistant.agent_call(job, {}, "web_search", {"query": "a"}))
    real = assistant.run_tool
    assistant.run_tool = lambda *a: "ok"
    try:
        job = {"id": "x", "steps": [], "calls_left": 4}
        r = [assistant.agent_call(job, {}, "web_search", {"query": "a"}) for _ in range(6)]
        check("после четырёх запросов агент должен отвечать", r[:4] == ["ok"] * 4 and all("закончились" in x for x in r[4:]), r)
        job = {"id": "x", "steps": []}
        check("в обычном разговоре предела нет", all(assistant.agent_call(job, {}, "web_search", {"query": "a"}) == "ok" for _ in range(9)))
    finally:
        assistant.run_tool = real
    old = dict(scanhub.jobs)
    try:
        scanhub.jobs.clear()
        for i, v in enumerate(("clean", "clean", "unknown")):
            scanhub.jobs[str(i)] = {"id": str(i), "tool": "yara", "tool_name": "YARA", "status": "done", "verdict": [v, v], "batch": "b", "target": "", "lines": [], "mode_label": ""}
        ask = lambda: scanhub._verdict_payload({"scope": "check", "jobs": ["0", "1", "2"], "target": ""})["calm"]
        check("незнакомый файл без подписи — агент разбирается подробно", ask() is False)
        scanhub.jobs["0"].update(tool="virustotal", details=[{"name": "a", "missing": True}])
        check("файла нет в VirusTotal — тоже подробно", ask() is False)
        scanhub.jobs["0"]["details"] = [{"name": "a", "total": 60, "part": "code"}]
        check("антивирусы видели только код — тоже подробно", ask() is False)
        scanhub.jobs["0"]["details"] = [{"name": "a", "total": 70, "positives": 0}]
        check("чистая проверка знакомого файла — спокойная", ask() is True)
        scanhub.jobs["2"]["details"] = [{"positives": 1}]
        check("одна тревога антивируса — уже не спокойная", ask() is False)
        del scanhub.jobs["2"]["details"]
        scanhub.jobs["1"]["verdict"] = ["error", "сбой"]
        check("проверил только один сканер — не спокойная", ask() is False)
    finally:
        scanhub.jobs.clear()
        scanhub.jobs.update(old)


def t_body():
    """Файл отправляется кусками: ничего не теряется, повтор начинается с начала, «Остановить» работает."""
    with tempfile.TemporaryDirectory() as d:
        p, stop = os.path.join(d, "a.bin"), []
        raw = os.urandom(100_000)
        with open(p, "wb") as f:
            f.write(raw)
        b, _ = services.multipart({"x": "1"}, "file", p, lambda: bool(stop))
        one = b"".join(iter(lambda: b.read(8192), b""))
        b.rewind()
        check("отправка кусками: тело целое, длина верная, повтор тот же", raw in one and len(one) == len(b) and one == b"".join(iter(lambda: b.read(), b"")))
        b.rewind()
        stop.append(1)
        try:
            b.read(10)
            check("отправка: «Остановить» прерывает", False)
        except services.ServiceError:
            check("отправка: «Остановить» прерывает", True)
        b.close()


def t_slow_auto():
    """Сам ScanHub не начинает отправку на часы, а по кнопке отправляет сколько нужно."""
    class S:
        size, auto, said = 200 << 20, True, []
        progress = said.append
    keep, s = dict(services._speed), S()
    go = services.sending(s, s.size)
    go.t0 = time.time() - 60
    try:
        go(0.01)
        check("медленная отправка: сам ScanHub останавливается", False)
    except services.ServiceError as e:
        check("медленная отправка: сам ScanHub останавливается", "кнопкой" in str(e), str(e))
    s.auto = False
    go(0.01)
    check("медленная отправка: по кнопке продолжает", "1%" in S.said[-1], str(S.said))
    s.auto = True
    go(0.5)
    check("отправка на полчаса и меньше не прерывается", "50%" in S.said[-1])
    services._speed.update(keep)


def t_carry():
    """Базы ClamAV переживают обновление самого ClamAV."""
    with tempfile.TemporaryDirectory() as d:
        a, b = os.path.join(d, "1"), os.path.join(d, "2")
        os.makedirs(os.path.join(a, "database", "tmp.1"))
        os.makedirs(b)
        with open(os.path.join(a, "database", "daily.cvd"), "w") as f:
            f.write("x")
        scanhub.carry_data(scanhub.manifest("clamav"), a, b)
        check("обновление ClamAV: базы переехали, черновики нет", os.listdir(os.path.join(b, "database")) == ["daily.cvd"])
        scanhub.carry_data(scanhub.manifest("clamav"), None, b)
        scanhub.carry_data(scanhub.manifest("clamav"), b, b)
        check("первая установка и та же папка ничего не ломают", os.listdir(os.path.join(b, "database")) == ["daily.cvd"])


def t_atom():
    """Atomdrift обновился — модели и правила проверяются сразу, а не через сутки."""
    import atomtraits as a
    keep = a.STAMP, a.local
    with tempfile.TemporaryDirectory() as d:
        a.STAMP, a.local = os.path.join(d, "s"), lambda: {"commit": "x"}
        try:
            v = r"C:\x\atomscan\v%s\atomscan.exe"
            a._touch(a.STAMP, v % "3.4.1")
            check("Atomdrift: та же версия — ждём сутки, новая — обновляем сразу", not a.due(v % "3.4.1") and a.due(v % "3.4.2"))
        finally:
            a.STAMP, a.local = keep
    man = {"latest": "new", "stable": {"3.3.0": "old"}, "artifacts": {"new": {}, "old": {}}}
    check("Atomdrift 3: правила берутся свежие, а не от чужого номера", a.pick_rules(man, v % "3.4.2")[0] == "new")


def t_live_view():
    """Живое окно: время честное, портрет настоящий, код программы собирается без чужих ключей."""
    import live
    import appcode
    import struct
    now = 1000.0
    check("время: пока файл уходит, считаем по отправке", live.left({"live": {"stage": "send", "until": 1030, "after": 80}, "expect": 5, "t0": 0}, now) == 110)
    check("время: в очереди не выдумываем", live.left({"live": {"stage": "turn"}, "expect": 50, "t0": 990}, now) is None)
    check("время: неизвестно — так и говорим", live.left({"live": {}}, now) is None)
    check("время: дольше обычного — не ноль и не минус", live.left({"live": {}, "expect": 10, "t0": 989}, now) == 2.0)
    check("время: прогноз совсем не сбылся — не обещаем", live.left({"live": {}, "expect": 10, "t0": 0}, now) is None)
    box = {}
    live.use(box)
    live.stage("passport", name="a.exe")
    live.use(None)
    check("этап помнит имя файла", box.get("stage") == "passport" and box.get("name") == "a.exe" and box["been"] == ["passport"], box)
    d = tempfile.mkdtemp()
    try:
        f = os.path.join(d, "x.bin")
        open(f, "wb").write(bytes(200000) + b"hello world, text\n" * 12000 + os.urandom(200000))
        p = live.portrait(f)
        check("портрет: 1536 клеток", len(p) == live.COLS * live.ROWS * 2, len(p))
        kinds = p[::2]
        check("портрет: пустое, текст и сжатое различаются", kinds[0] == "0" and kinds[len(kinds) // 2] == "1" and kinds[-2] == "3", kinds[0] + kinds[len(kinds) // 2] + kinds[-2])
        body, files = b"", {}
        for n, b in {"main.js": b"go()", ".env": b"KEY=1", "pic.png": b"x" * 50}.items():
            files[n] = {"size": len(b), "offset": str(len(body))}
            body += b
        h = json.dumps({"files": files}).encode()
        pad = (4 - len(h) % 4) % 4
        a, z = os.path.join(d, "app.asar"), os.path.join(d, "c.zip")
        open(a, "wb").write(struct.pack("<4I", 4, len(h) + pad + 8, len(h) + pad + 4, len(h)) + h + bytes(pad) + body)
        kept = []
        appcode.pack(a, z, kept=kept)
        check("код программы: о пропущенных ключах говорим", kept == [".env"], kept)
        import zipfile
        names = [os.path.basename(x) for x in zipfile.ZipFile(z).namelist()]
        check("код программы: только код, без ключей и картинок", names == ["main.js"], names)
        first = open(z, "rb").read()
        appcode.pack(a, z)
        check("код программы: тот же код даёт тот же отпечаток", open(z, "rb").read() == first)
        exe = os.path.join(d, "app", "fake.exe")
        os.makedirs(os.path.join(d, "app", "resources"))
        shutil.copyfile(a, os.path.join(d, "app", "resources", "app.asar"))
        open(os.path.join(d, "app", "resources", "app.asar"), "ab").write(bytes(2000))
        open(exe, "wb").write(b"MZ" + bytes(5000))
        check("код программы: чужой код рядом не выдаст вирус за Electron", appcode.find(exe) is None)
        open(exe, "ab").write(b"Chrome/140 Electron/38 resources/app.asar")
        check("код программы: настоящий Electron узнаём", appcode.find(exe) is not None)
        for bad_head in (b'{"files":{"a.js":{"size":Infinity,"offset":"0"}}}', b'{"files":{"\\ud800.js":{"size":4,"offset":"0"}}}'):
            open(a, "wb").write(struct.pack("<4I", 4, len(bad_head) + 8, len(bad_head) + 4, len(bad_head)) + bad_head + b"go()")
            try:
                appcode.pack(a, z)
                bad = ""
            except ValueError:
                bad = ""
            except Exception as e:
                bad = repr(e)
            check("код программы: хитрое оглавление не роняет", not bad, bad)
        open(a, "wb").write(b"\x04\0\0\0" + b"\xff" * 40)
        try:
            appcode.pack(a, z)
            bad = "собрал"
        except (ValueError, OSError):
            bad = ""
        check("код программы: повреждённый файл не роняет проверку", not bad)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t_scanner_question():
    """«Спросить у ИИ» в окне сканера: агент получает итог именно этого сканера"""
    import scanhub
    mk = lambda i, tool, name, v, **k: {"id": i, "tool": tool, "tool_name": name, "status": "done", "verdict": v, "batch": "bq", "target": "", "lines": [], "mode_label": "", **k}
    scanhub.jobs.update({
        "qa1": mk("qa1", "metadefender", "MetaDefender Cloud", ["suspicious", "Подозрительно"], details=[{"name": "a.exe", "total": 2, "engines": [
            {"e": "Webroot SMD", "c": "malicious", "r": "Malware_53.5"}, {"e": "Avira", "c": "undetected", "r": ""}]}]),
        "qa2": mk("qa2", "clamav", "ClamAV", ["clean", "Угроз нет"])})
    try:
        r = scanhub._verdict_payload({"scope": "scanner", "jobs": ["qa1"]})
        check("вопрос о сканере: в сводке его итог", "Malware_53.5" in r["context"] and r["scope"] == "scanner")
        check("вопрос о сканере: сказано, чем он проверяет", "два десятка" in r["context"] or "двумя десятками" in r["context"], r["context"][:300])
        check("вопрос о сканере: соседи одной строкой", "ClamAV — Угроз нет" in r["context"])
        check("вопрос о сканере: в интернете ищем название находки", r["queries"] == ["Webroot SMD Malware_53.5"], str(r["queries"]))
        check("вопрос о сканере: чисто — искать нечего", scanhub._verdict_payload({"scope": "scanner", "jobs": ["qa2"]})["queries"] == [])
        try:
            scanhub._verdict_payload({"scope": "scanner", "jobs": ["net-takogo"]})
            bad = "не отказал"
        except RuntimeError:
            bad = ""
        check("вопрос о сканере: забытая проверка — понятный отказ", not bad, bad)
    finally:
        scanhub.jobs.pop("qa1", None)
        scanhub.jobs.pop("qa2", None)


def t_sandbox():
    """Песочница: вывод по отчёту наблюдателя и недоверие ко всему, что пришло изнутри."""
    import polygon_judge
    import sandbox
    quiet = {"procs": [["C:\\a.exe", "a.exe"]], "sec": 30, "docs": 24, "ended": "exit"}

    def say(**kw):
        case = polygon_judge.Case()
        r = {**quiet, **kw}
        sandbox.assess(case, r)
        return sandbox.conclude(case, r, lambda s: None)[1][0], set(case.acts)
    pw = lambda *names, who="1": [f"C:\\Users\\W\\{n}|C:\\a.exe|{who}" for n in names]
    check("Песочница: спокойная программа", say()[0] == "clean")
    check("Песочница: испорченные документы — опасно", say(hurt=[[f"C:\\d\\{i}.docx", "changed"] for i in range(9)])[0] == "threat")
    check("Песочница: пароли двух программ — опасно", say(reads=pw("Login Data", "seed.seco"))[0] == "threat")
    check("Песочница: два файла одного браузера — ещё не воровство всего подряд", say(reads=pw("Login Data", "Cookies"))[0] == "suspicious")
    check("Песочница: чужой процесс прочитал приманку — файл ни при чём", say(reads=pw("Login Data", "seed.seco", who="0"))[0] == "clean")
    check("Песочница: установщик со службой и автозагрузкой — нормально", say(service=[["AppSvc", "C:\\Program Files\\App\\s.exe", "new"]],
          run=[["HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run|App", "C:\\Program Files\\App\\a.exe", "new"]])[0] == "clean")
    check("Песочница: системные задания и службы не считаются", not say(task=[["\\Microsoft\\Windows\\X", "x.exe", "new"]], service=[["Bits", "C:\\WINDOWS\\system32\\svchost.exe -k", "changed"]])[1])
    wix = 'rundll32.exe "C:\\Windows\\Installer\\MSIB4CC.tmp",zzzzInvokeManagedCustomActionOutOfProc SfxCA_1 25 A!B'
    check("Песочница: действие установщика WiX — не тревога", say(procs=[["a", "a.msi"], ["r", wix]])[0] == "clean")
    check("Песочница: чужая библиотека через rundll32 — тревога", say(procs=[["a", "a.exe"], ["r", 'rundll32.exe "C:\\Users\\Public\\x.tmp",zzzzInvokeManagedCustomActionOutOfProc 1']])[0] != "clean")
    check("Песочница: не запустился — неизвестно, а не чисто", say(procs=[], error="нет программы")[0] == "unknown")
    for junk in ({"procs": 5, "reads": {"a": 1}, "hurt": "x", "sec": 1}, {"run": [[1]], "service": [None], "dns": [3], "drop": [["a"]], "sec": 0}):
        try:
            say(**junk)
            bad = ""
        except Exception as e:
            bad = repr(e)
        check("Песочница: испорченный отчёт не роняет проверку", not bad, bad)
    d = tempfile.mkdtemp()
    try:
        os.makedirs(os.path.join(d, "out"))
        p = os.path.join(d, "out", "state.json")
        open(p, "w").write('{"stage":"run"}')
        check("Песочница: обычный ответ читается", sandbox._json(d, "state.json") == {"stage": "run"})
        check("Песочница: слишком большой ответ не читается", sandbox._json(d, "state.json", 5) is None)
        open(p, "w").write("[" * 100000)
        check("Песочница: ядовитый ответ не роняет", sandbox._json(d, "state.json") is None)
        check("Песочница: снимок — только по своему имени папки", sandbox.shot("..\\..\\x") is None and sandbox.shot("") is None)
        x = sandbox.config("C:\\a & b", "C:\\<x>")
        check("Песочница: сеть и буфер выключены, файл только для чтения", "<Networking>Disable" in x and "<ClipboardRedirection>Disable" in x and "scanhub_in</SandboxFolder><ReadOnly>true" in x and "a &amp; b" in x and "&lt;x&gt;" in x)
        exe = os.path.join(d, "a.exe")
        open(exe, "w").write("x")
        check("Песочница: одиночный файл идёт без папки", sandbox.app_folder(exe) is None)
        check("Песочница: документы и архивы не запускаем", not sandbox.can(p) and sandbox.can(exe))
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t_sandbox_watch():
    """Наблюдатель Песочницы: сравнение «до и после» работает, а имена функций не перехвачены командами PowerShell (так уже было с Diff).
    Сам наблюдатель здесь не запускается: берём из него только функцию сравнения."""
    src = open(os.path.join(scanhub.ROOT, "sandbox_watch.ps1"), encoding="utf-8").read()
    names = re.findall(r"(?m)^function ([\w-]+)", src)
    line = next(x for x in src.splitlines() if x.startswith("function Compare-Snap("))
    ps = line + """
$a = New-Object Collections.ArrayList; $b = New-Object Collections.ArrayList; $c = New-Object Collections.ArrayList
Compare-Snap @{x='1';y='2'} @{x='1';y='3';z='4'} $a; Compare-Snap @{} @{q='7'} $b; Compare-Snap @{x='1'} @{x='1'} $c
$bad = @('%s'.Split(',') | Where-Object { Get-Alias $_ -ErrorAction SilentlyContinue })
ConvertTo-Json @{a=$a; b=$b; c=$c; bad=$bad} -Depth 6 -Compress""" % ",".join(names)
    r = json.loads(subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60).stdout)
    check("наблюдатель: имена функций свободны", r["bad"] == [], str(r["bad"]))
    check("наблюдатель: видит новое и изменённое", sorted(r["a"]) == [["y", "3", "changed"], ["z", "4", "new"]], str(r["a"]))
    check("наблюдатель: одно изменение не теряется, ничего — пусто", r["b"] == [["q", "7", "new"]] and r["c"] == [])
    check("наблюдатель: настоящую мышь не трогает", not re.search(r"(?i)mouse_event|SetCursorPos|SendInput", src))
    check("наблюдатель: есть защита от запуска на настоящем компьютере", "WDAGUtilityAccount" in src and "exit 9" in src)


def t_hybrid_runs():
    """Общая оценка Hybrid Analysis — худший запуск за все годы: один старый, не подтверждённый ничем, не делает файл опасным."""
    ids = [f"{i:024x}" for i in range(4)]
    def go(verdicts, pos, fail=False):
        body = {"verdict": "malicious", "sha256": "x", "threat_score": 81, "multiscan_result": 0, "reports": ids[:len(verdicts)],
                "scanners": [{"name": "Metadefender", "total": 26, "positives": pos}]}
        h = services.HybridAnalysis("k", lambda s: None, lambda: False, [])
        def call(path):
            if path.startswith("/overview/"):
                return 200, body
            i = ids.index(path.split("/")[2])
            return (500, None) if fail and i == 1 else (200, {"verdict": verdicts[i], "analysis_start_time": f"{2018 + i}-01-01T00:00:00+00:00", "environment_description": "Windows"})
        h.call = call
        return h.lookup(__file__), h.details[0]
    ok, bad = "no specific threat", "malicious"
    v, d = go([ok, bad, ok, ok], 0)
    check("Hybrid: старая одиночная тревога — повод насторожиться", v == "suspicious" and [r["year"] for r in d["runs"]] == ["2021", "2020", "2019", "2018"], str(d["runs"]))
    check("Hybrid: последний запуск увидел угрозу — опасно", go([ok, ok, ok, bad], 0)[0] == "threat")
    check("Hybrid: антивирусы подтвердили — опасно", go([ok, bad, ok, ok], 3)[0] == "threat")
    check("Hybrid: не все отчёты получены — оценку не смягчаем", go([ok, bad, ok, ok], 0, True)[0] == "threat")


def t_verdict_one_pass():
    """Вывод с тревогой: страницы открывает сам ScanHub, посторонние отбрасывает, ИИ отвечает за один заход."""
    import assistant as a
    h = "ab" * 32
    good, junk = {"title": "Only UP! в Steam", "url": "https://x.test/a", "snippet": ""}, {"title": "YouTube", "url": "https://y.test/", "snippet": "видео"}
    check("поиск: посторонние страницы отброшены", a._on_topic("OnlyUP.exe", [junk, good]) == [good])
    check("поиск: отпечаток должен совпасть целиком", a._on_topic(h, [junk, {"title": "", "url": "https://z.test/" + h, "snippet": ""}])[0]["url"].endswith(h))
    check("поиск: слишком короткое имя не отсеивает всё", a._on_topic("a.exe", [junk]) == [junk])
    keep = a.t_web_search, a.t_web_fetch, a._agent, a._opinion_wait
    seen = {}

    def slow(u, c):
        if "slow" in u:
            time.sleep(3)
        return {"url": u, "title": "т", "текст": "слово " * 100}
    try:
        a.t_web_search, a.t_web_fetch = (lambda q, c: {"результаты": [good, junk]}), slow
        a._agent = lambda j, c, s, u, images=None: seen.update(cfg=c, user=u, job=dict(j)) or "[[вывод:осторожно]]"
        a._opinion_wait = lambda j, o: ""
        t0 = time.time()
        pages = a._read_ahead({"steps": []}, [{"результаты": [{"url": "https://slow.test/"}]}, {"результаты": [good]}], {}, 1)
        check("медленную страницу не ждём", time.time() - t0 < 2.5 and [p["url"] for p in pages] == [good["url"]], pages)
        a._verdict({"id": "x", "steps": []}, {"scope": "check", "context": "сводка", "queries": ["OnlyUP.exe"], "calm": False}, {"ai_web": True}, False, True)
        check("вывод с тревогой: один заход", seen["cfg"].get("_no_web") and seen["job"]["calls_left"] == 0 and "Текст открытых страниц" in seen["user"])
        a._verdict({"id": "x", "steps": []}, {"scope": "check", "context": "сводка", "queries": ["OnlyUP.exe"], "calm": False}, {"ai_web": True, "ai_speed": "precise"}, False, True)
        check("режим «точно» может искать сам", not seen["cfg"].get("_no_web") and "calls_left" not in seen["job"])
    finally:
        a.t_web_search, a.t_web_fetch, a._agent, a._opinion_wait = keep


def t_no_link():
    """Нет связи — не «нет в базе»; рваную связь переживаем; большую папку делим на копии и ссылки."""
    import urllib.error
    import sandbox
    import services
    d = tempfile.mkdtemp()
    f = os.path.join(d, "a.exe")
    open(f, "wb").write(b"MZ")
    keep, calls = (services._request, services.nap), []

    def net(answers):
        it = iter(answers)

        def ask(url, *a):
            calls.append(url)
            x = next(it, answers[-1])
            if isinstance(x, Exception):
                raise x
            return x
        return ask
    cut = urllib.error.URLError(TimeoutError(10060, "нет отклика"))
    go = lambda s: services.run(s, "lookup", "k", f, lambda t: None, lambda: False, details=det)
    try:
        services.nap = lambda *a: None
        for s in ("hybrid", "filescan", "virustotal", "metadefender"):
            det, calls[:], services._request = [], [], net([cut])
            check(f"{s}: нет связи — так и пишем", go(s) == (3, ["error", services.OFFLINE]) and len(calls) == 4 and not det, (calls, det))
        det, services._request = [], net([cut, cut, (404, {}), (200, [])])
        check("hybrid: со второй-третьей попытки ответ принят", go("hybrid")[1] == ["unknown", "Нет в базе"] and len(det) == 1, det)
        det, services._request = [], net([(200, {"verdict": "no verdict", "sha256": "x"})])
        check("hybrid: файл знает, но вывода нет", go("hybrid")[1] == ["unknown", "Вывода нет"], det)
    finally:
        services._request, services.nap = keep
        shutil.rmtree(d, ignore_errors=True)
    M = 1 << 20
    files = [("big.exe", 900 * M), ("a.pak", 500 * M)] + [(f"t{i}.dat", 5 * M) for i in range(400)] + [(f"s{i}.ini", 1000) for i in range(50)]
    most, heavy, links, load = sandbox.share(files, 800 * M)
    check("большая игра: программы копией, данные ссылками", heavy == ["big.exe"] and "a.pak" in links and len(links) == 401 and most < 5 * M, (most, heavy, len(links)))
    check("большая игра: ничего не потеряно", len(links) + len(heavy) + 50 == len(files) and load < 901 * M)
    check("удалятор узнаём только по точному имени", sandbox.UNINSTALL.match("unins000.exe") and not sandbox.UNINSTALL.match("unins.exe") and not sandbox.UNINSTALL.match("game_unins000.exe"))


def t_new_scanners():
    """MalwareBazaar, Detect It Easy и поиск недостающих библиотек."""
    import dieinfo
    import needs
    import polygon
    import sandbox
    import services
    d = tempfile.mkdtemp()
    real, seen = services._request, {}
    try:
        f = os.path.join(d, "a.exe")
        open(f, "wb").write(b"MZ-test")
        import hashlib
        sha = hashlib.sha256(b"MZ-test").hexdigest()

        def go(code, body):
            det = []
            services._request = lambda url, h, data, m, tm: (seen.update(h=h, d=data, m=m), (code, body))[1]
            return services.run("bazaar", "lookup", "KEY", f, lambda s: None, lambda: False, details=det), det
        r, det = go(200, {"query_status": "ok", "data": [{"sha256_hash": sha, "signature": "Lumma", "tags": ["exe"], "first_seen": "2026-01-02 03:04"}]})
        check("bazaar: файл из базы — угроза с именем", r[1][0] == "threat" and det[0]["family"] == "Lumma", (r, det))
        check("bazaar: уходит только отпечаток, ключ в заголовке", seen["d"] == f"query=get_info&hash={sha}".encode() and seen["h"]["Auth-Key"] == "KEY" and seen["m"] == "POST", seen)
        r, det = go(200, {"query_status": "hash_not_found"})
        check("bazaar: нет в базе — не «чисто»", r[1][0] == "unknown" and det[0]["missing"], r)
        check("bazaar: чужая запись не принимается", go(200, {"query_status": "ok", "data": [{"sha256_hash": "0" * 64}]})[0][1][0] == "error")
        check("bazaar: неверный ключ — ошибка", go(403, {"query_status": "unknown_auth_key"})[0][1][0] == "error")
        check("bazaar: мусор вместо ответа не роняет", go(200, [1])[0][1][0] == "error" and go(200, {"query_status": "ok", "data": [7]})[0][1][0] == "error")
    finally:
        services._request = real
        shutil.rmtree(d, ignore_errors=True)
    v = lambda *a: json.dumps({"detects": [{"filetype": "PE32", "values": [{"type": t, "name": n, "version": x} for t, n, x in a]}]})
    r = dieinfo.read(v(("linker", "Microsoft Linker", "14"), ("Packer", "UPX", "4.2"), ("compiler", "Visual C++", "19")))
    check("die: упаковщик виден, компоновщик при компиляторе лишний", dieinfo.label(r) == "Файл сжат упаковщиком: UPX" and [x["name"] for x in r["made"]] == ["Visual C++"], r)
    check("die: установщик", dieinfo.label(dieinfo.read(v(("installer", "Inno Setup", "6")))) == "Упаковщика нет, это установщик: Inno Setup")
    check("die: мусор не роняет", all(dieinfo.read(x) is None for x in ("", "{", "[]", '{"detects": 5}', '{"a": 1}')) and dieinfo.label(dieinfo.read('{"detects": []}')) == "Не узнал, чем собран файл")
    names, bits = needs.imports(os.path.join(os.environ["SystemRoot"], "System32", "whoami.exe"))
    check("библиотеки: читаем список у программы Windows", bits == 64 and any(n.lower() == "kernel32.dll" or n.lower().startswith("api-ms-") for n in names), names)
    sysd = os.path.join(os.environ["SystemRoot"], "System32")
    wrong = {n: needs.missing(os.path.join(sysd, n)) for n in ("whoami.exe", "notepad.exe", "cmd.exe", "curl.exe", "mspaint.exe", "msiexec.exe") if os.path.isfile(os.path.join(sysd, n))}
    check("библиотеки: у программ Windows всё на месте", not any(wrong.values()), wrong)
    d = tempfile.mkdtemp()
    try:
        src = open(os.path.join(sysd, "whoami.exe"), "rb").read()
        bad = os.path.join(d, "b.exe")
        one = next(n for n in names if not needs.ELSEWHERE.match(n))
        fake = ("zq" + one[2:]).encode()
        open(bad, "wb").write(src.replace(one.encode(), fake))
        lost = needs.missing(bad)
        check("библиотеки: пропажу видно", lost == [fake.decode()], lost)
        det = []
        keep = sandbox.why_not
        sandbox.why_not = lambda: ""
        try:
            r = sandbox.job(bad, lambda s: None, lambda: False, det)
        finally:
            sandbox.why_not = keep
        check("Sandbox: без библиотеки не открывается и говорит, какой нет", r[0] == 5 and lost[0] in r[1][1] and det[0]["lost"] == lost, r)
        open(os.path.join(d, fake.decode()), "wb").write(b"x")
        check("библиотеки: нашлась рядом — претензий нет", needs.missing(bad) == [])
        open(bad, "wb").write(src[:300])
        check("библиотеки: обрезанный файл не роняет", needs.missing(bad) == [] and needs.missing(d) == [])
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t_starts():
    """Батник: находим и проверяем то, что он запускает."""
    import dieinfo
    import polygon
    import sandbox
    import starts
    d = tempfile.mkdtemp()

    def put(name, text=""):
        p = os.path.join(d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w", encoding="utf-8").write(text)
        return p

    def got(text):
        r = starts.read(put("a.bat", text))
        return sorted(os.path.relpath(f["path"], d) for f in r.get("files", [])), r
    try:
        for x in ("game.exe", "my app.exe", "bin\\x.exe", "in.ps1", "lib.dll", "src\\main.js", "s.py"):
            put(x)
        put("b.cmd", "@bin\\x.exe\n")
        put("package.json", json.dumps({"main": "src/main.js", "scripts": {"start": "electron ."}}))
        f, r = got('@echo off\ncd /d "%~dp0"\nnpm.cmd start\npause\n')
        check("батник: npm start ведёт к главному файлу", f == ["src\\main.js"] and r["tools"] == ["Node.js"] and r["folder"] == d, r)
        for text, want in (('start "" "my app.exe"', ["my app.exe"]), ("start /d bin /wait game", ["game.exe"]), ("cd bin & x.exe -q", ["bin\\x.exe"]), ("call b", ["b.cmd", "bin\\x.exe"]),
                           ("powershell -ExecutionPolicy Bypass -File in.ps1", ["in.ps1"]), ("rundll32 lib.dll,Go", ["lib.dll"]), ("if exist game.exe (game.exe) else exit", ["game.exe"]),
                           ('set "P=game.exe"\n"%P%"', ["game.exe"]), ("ga^me.exe", ["game.exe"]), ("python s.py", ["s.py"]), ("cmd /c game.exe", ["game.exe"])):
            f, r = got(text)
            check("батник: " + text.replace("\n", " ; "), f == want, r)
        for text in ("rem game.exe", ":: game.exe", "echo game.exe", "del game.exe", "\\\\server\\share\\x.exe", "whoami", "", "%NOPE%\\game.exe"):
            check("батник, лишнего не берём: " + (text or "пусто"), got(text)[0] == [], got(text)[1])
        check("батник: пропавший файл назван", got("nothere.exe")[1]["missing"] == ["nothere.exe"])
        put("loop.bat", "call a.bat")
        check("батник: вызов по кругу не вешает", got("call loop.bat\ncall a.bat")[0] == ["loop.bat"])
        open(os.path.join(d, "a.bat"), "wb").write(bytes(range(256)) * 40)
        check("батник: мусор не роняет", isinstance(starts.read(os.path.join(d, "a.bat")), dict) and starts.read(os.path.join(d, "game.exe")) == {} and starts.read(os.path.join(d, "no.bat")) == {})
        npm, exe = got("npm start")[1], got("game.exe")[1]
        me = ["C:\\Windows\\System32\\cmd.exe", 'cmd /c "a.bat"']
        check("батник: видно, что программа не запустилась", starts.alone(npm, [me, ["C:\\conhost.exe", "conhost"]]) and starts.alone(exe, [me]) and not starts.alone(exe, [me, ["C:\\app\\game.exe", "game.exe"]]))

        def judged(info, procs):
            det = sandbox.conclude(sandbox.judge.Case(), {"procs": procs, "sec": 9}, lambda s: None, info)
            return det[1], det[2].get("launch")
        v, l = judged(npm, [me])
        check("Sandbox: сработал только батник — не «Плохого не увидел»", v == ["unknown", "Запустился только сам батник"] and l["folder"] == d, (v, l))
        check("Sandbox: программа запустилась — обычный итог", judged(exe, [me, ["C:\\app\\game.exe", "game.exe"]])[0][0] == "clean" and judged({}, [me]) == (["clean", "Плохого не увидел"], None))
        keep, ready, seen = polygon.analyze, polygon.installed, []
        polygon.installed = lambda: True
        polygon.analyze = lambda p, *a: (seen.append(os.path.basename(p)), (0, ["clean", "Плохого не увидел"], {"acts": []}))[1]
        try:
            det, bat = [], put("a.bat", "npm start")
            v = polygon.job("path", bat, lambda s: None, lambda: False, det)[1]
            check("Mirage: npm start — проверен только сам батник", v[1] == "Проверен только сам батник" and det[0]["launch"]["tools"] == ["Node.js"], (v, det))
            seen.clear()
            v = polygon.job("path", put("a.bat", "game.exe"), lambda s: None, lambda: False, [])[1]
            check("Mirage: соседнюю программу запускает тоже", v[0] == "clean" and seen == ["a.bat", "game.exe"], (v, seen))
        finally:
            polygon.analyze, polygon.installed = keep, ready
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t_counts():
    """Папка: человек видит, сколько файлов всего и сколько взял каждый сканер."""
    import live
    import scanhub
    d = tempfile.mkdtemp()

    def put(name):
        p = os.path.join(d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write("x")
    try:
        for x in ("a.exe", "b.js", "c.txt", "node_modules\\m\\i.js", "node_modules\\m\\evil.exe", "node_modules\\m\\n.node", ".git\\hooks\\h.exe", ".git\\o"):
            put(x)
        files, ok, total = scanhub.smart_files(d)
        names = sorted(os.path.basename(f) for f in files)
        check("папка: в счёт идут все файлы, вместе с библиотеками", total == 8 and scanhub.folder_total(d) == 8, total)
        check("папка: программы из node_modules быстрая проверка берёт", names == ["a.exe", "b.js", "evil.exe", "n.node"], names)
        j = {"id": "0" * 10, "tool": "x", "tool_name": "x", "mode_label": "", "target": d, "cmd": [], "lines": [], "log": os.path.join(d, "l.log"), "started": "", "finished": "", "code": 0,
             "verdict": ["clean", "Чисто"], "batch": None, "status": "done", "live": {"count": 5, "done": 3}, "count": {"n": None, "all": 8}, "progress": "файл 3 из 5"}
        keep, scanhub.HISTORY_FILE = scanhub.HISTORY_FILE, os.path.join(d, "h.json")
        try:
            scanhub.finish_job(j)
            check("папка: число файлов остаётся после проверки", j["count"] == {"n": 5, "all": 8} and j["progress"] is None, j["count"])
            j.update(stop=True, count={"n": None, "all": 8})
            scanhub.finish_job(j)
            check("папка: остановили — считаем только проверенные", j["count"]["n"] == 3, j["count"])
        finally:
            scanhub.HISTORY_FILE = keep
        box, keep = {}, scanhub.defender_block
        st = {"tools": {"atomscan": {"installed": "v9", "path": d}}}
        olds, save = scanhub.state, scanhub.save_json
        scanhub.state, scanhub.save_json, scanhub.defender_block = lambda: st, lambda f, s: box.update(saved=s), lambda p: "Behavior:Test"
        try:
            os.remove(os.path.join(d, "a.exe"))
            scanhub._taken("atomscan")
            check("сканер убрал антивирус — это видно", st["tools"]["atomscan"].get("blocked") == "v9: Behavior:Test" and box, st)
        finally:
            scanhub.state, scanhub.save_json, scanhub.defender_block = olds, save, keep
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t_gaps():
    """Сканер не досмотрел файл — это не «чисто». И программа под чужим расширением не прячется от отбора."""
    import io
    import zipfile
    import gaps
    import scanhub
    import services
    f, locked, cut = gaps.split_clam({"a.zip": "Heuristics.Encrypted.Zip", "b.zip": "Heuristics.Limits.Exceeded.MaxRecursion", "c.exe": "Win.Trojan.X"})
    check("ClamAV: пароль и предел отделены от находок", list(f) == ["c.exe"] and locked == ["a.zip"] and cut == ["b.zip"], (f, locked, cut))
    g = gaps.note(["x\\a.zip"], [])
    check("архив под паролем: итог не «чисто»", gaps.verdict(g, True)[0] == "unknown" and g["locked"] == ["a.zip"], g)
    check("всё досмотрено: пометки нет", gaps.note([], [], 0) is None)
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("deep.txt", "marker")
    c = io.BytesIO()
    with zipfile.ZipFile(c, "w") as z:
        z.writestr("in.zip", b.getvalue())
    st = {}
    got = [n for n, _ in gaps.zip_members(io.BytesIO(c.getvalue()), st)]
    check("zip в zip: содержимое видно", got == ["in.zip", "deep.txt"] and not st.get("cut"), (got, st))
    raw = bytearray(b.getvalue())
    i = raw.index(b"PK\x01\x02")
    raw[i + 8] |= 1
    st = {}
    check("zip под паролем: помечен", list(gaps.zip_members(io.BytesIO(bytes(raw)), st)) == [] and st.get("locked"), st)
    d = tempfile.mkdtemp()
    try:
        open(os.path.join(d, "photo.jpg"), "wb").write(b"MZ" + b"\0" * 200)
        open(os.path.join(d, "note.txt"), "w").write("просто текст" * 20)
        files = scanhub.smart_files(d)[0]
        check("программа под видом картинки попадает в быструю проверку", [os.path.basename(x) for x in files] == ["photo.jpg"], files)
        check("и в онлайн-сервисы тоже", [os.path.basename(x) for x in services.files_for(d, 5)[0]] == ["photo.jpg"])
        p, n, keep = os.path.join(d, "s.json"), [0], os.replace

        def busy(a, b):
            n[0] += 1
            if n[0] < 3:
                raise PermissionError(5, "занят")
            return keep(a, b)
        os.replace = busy
        try:
            scanhub.save_json(p, {"a": 1})
        finally:
            os.replace = keep
        check("история сохраняется, даже если файл на миг занят", scanhub.load_json(p, None) == {"a": 1} and n[0] == 3, n)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t_vet():
    """Окна согласия в Песочнице и возврат сканера после антивируса."""
    import sandbox
    import scanhub
    import vet
    base = {"procs": [["C:\\a.exe", "a.exe"]], "windows": ["License"], "sec": 90}
    run = lambda **k: sandbox.conclude(sandbox.judge.Case(), {**base, **k}, lambda s: None)
    code, v, info = run(waiting="License", pressed=["License\tПринять", "License\tПринять"])
    check("Песочница: застряла на согласии — это не «чисто»", v[0] == "unknown" and info["facts"]["pressed"] == ["Принять"], v)
    check("Песочница: окно согласия пройдено — обычный итог", run(pressed=["License\tПринять"])[1][0] == "clean")
    check("Песочница: мусор вместо списка нажатий не ломает итог", run(pressed=[1, None, {}], waiting=[1])[1][0] == "clean")
    go = sandbox.PRESS["go"]
    check("Песочница: «Выйти» и «Отмена» сама не нажимает", not {"выйти", "отмена", "нет", "exit", "cancel", "no", "удалить", "uninstall"} & set(go))
    keep = vet.steps
    try:
        def ask(**r):
            vet.steps = lambda *a: [(k, (lambda x=x: x) if x != "boom" else (lambda: 1 / 0)) for k, x in r.items()]
            try:
                return vet.check({"id": "x"}, "", {}, None, True, lambda s: None)
            except vet.Refused as e:
                return str(e)
        check("возврат сканера: всё чисто — можно", ask(YARA="clean", Mirage="clean") == ["YARA", "Mirage"])
        check("возврат сканера: одна тревога — нельзя", "Sandbox" in ask(YARA="clean", Mirage="clean", Sandbox="suspicious"))
        check("возврат сканера: движок упал — это не «чисто»", "не вышло" in ask(YARA="clean", Mirage="boom"))
        check("возврат сканера: без проверки поведения — нельзя", "не вышло" in ask(YARA="clean", ClamAV="clean"))
    finally:
        vet.steps = keep
    st, went = {"tools": {"atomscan": {"installed": "v1", "blocked": "v1: X"}}}, []
    old = {k: getattr(scanhub, k) for k in ("state", "save_json", "install_async", "latest_release", "jobs", "busy")}
    try:
        scanhub.state, scanhub.save_json, scanhub.jobs, scanhub.busy = lambda: st, lambda *a: None, {}, {}
        scanhub.install_async = lambda tid, verb="", force=False: went.append((tid, force))
        scanhub.latest_release = lambda m, skip=(): {"version": "v1"}
        scanhub.bring_back()
        scanhub.bring_back()
        check("возврат сканера: один раз на версию и без обхода проверок", went == [("atomscan", False)], went)
        scanhub.latest_release = lambda m, skip=(): {"version": "v2"}
        scanhub.bring_back()
        check("возврат сканера: новая версия — новая попытка", len(went) == 2, went)
        st["tools"]["atomscan"].pop("blocked")
        scanhub.latest_release = lambda m, skip=(): {"version": "v3"}
        scanhub.bring_back()
        check("возврат сканера: никто не убирал — не трогаем", len(went) == 2, went)
    finally:
        for k, x in old.items():
            setattr(scanhub, k, x)


def t_volume():
    """Громкость Sandbox: пределы, сохранение и возврат прежней."""
    import sandbox
    import sound
    check("громкость меняем только у окон Песочницы", sandbox.PLAYERS and all(x.startswith("windowssandbox") for x in sandbox.PLAYERS))
    old, box = scanhub.CONFIG_FILE, tempfile.mkdtemp()
    try:
        scanhub.CONFIG_FILE = os.path.join(box, "config.json")
        for raw, want in ((None, 30), (0, 0), (250, 100), (-5, 0), ("мусор", 30)):
            scanhub.VOLUME[0] = None
            scanhub.save_json(scanhub.CONFIG_FILE, {} if raw is None else {"sandbox_volume": raw})
            check(f"громкость из настроек: {raw}", scanhub.sandbox_volume() == want, scanhub.sandbox_volume())
    finally:
        scanhub.CONFIG_FILE, scanhub.VOLUME[0] = old, None
        shutil.rmtree(box, ignore_errors=True)
    keep, now, stop = (sound.each, sound.get, sound.put), {"v": .8}, threading.Event()
    seen = []
    try:
        sound.each = lambda names, act: act("v", (0, 1))
        sound.get = lambda vol: now["v"]
        sound.put = lambda vol, x: (seen.append(round(x, 2)), now.update(v=x))
        t = sound.start(("x",), lambda: 20, stop)
        time.sleep(.5)
        stop.set()
        t.join(3)
        check("громкость поставили и вернули прежнюю", seen == [.2, .8], seen)
    finally:
        sound.each, sound.get, sound.put = keep


def t_sandbox_stuck():
    """Окно с ошибкой вместо программы — это не «плохого не увидел»."""
    import sandbox
    err = ["Ошибка", "The following component(s) are required to run this program: DirectX Runtime"]
    check("Песочница: одна ошибка на экране — не запустился", "DirectX" in sandbox.stuck({"dialogs": [err], "windows": ["Ошибка"]}))
    check("Песочница: есть и своё окно — программа работала", sandbox.stuck({"dialogs": [err], "windows": ["Ошибка", "Игра"]}) == "")
    check("Песочница: обычный вопрос — не ошибка", sandbox.stuck({"dialogs": [["Установка", "Выберите язык"]], "windows": ["Установка"]}) == "")
    check("Песочница: старый отчёт без окон", sandbox.stuck({"windows": ["Игра"]}) == "")
    out = []
    case = sandbox.judge.Case()
    code, v, info = sandbox.conclude(case, {"procs": [["C:\\a.exe", "a.exe"]], "dialogs": [err], "windows": ["Ошибка"], "sec": 9}, out.append)
    check("Песочница: честный итог", v == ["unknown", "Не запустился"] and info["facts"]["stuck"] and not any("Плохого не увидел" in x for x in out))
    d = tempfile.mkdtemp()
    try:
        game = os.path.join(d, "Игра", "Прыжок")
        for x in ("Engine", "Прыжок"):
            os.makedirs(os.path.join(game, x))
        open(os.path.join(game, "Прыжок.exe"), "wb").close()
        real, sandbox.re = sandbox.re, type("R", (), {"search": staticmethod(lambda *a: None)})       # временная папка сама похожа на «общую»
        try:
            check("Песочница: игру на Unreal берёт вместе с папкой", sandbox.app_folder(os.path.join(game, "Прыжок.exe")) == game)
        finally:
            sandbox.re = real
    finally:
        shutil.rmtree(d, ignore_errors=True)
    src = open(os.path.join(ROOT_DIR, "sandbox_watch.ps1"), encoding="utf-8").read()
    check("наблюдатель: отдаёт текст окон с ошибкой", "[SH]::Dialogs()" in src and "dialogs = $said" in src)


def t_recall():
    """Прошлая проверка файла открывается и после перезапуска ScanHub."""
    import summary
    d = tempfile.mkdtemp()
    old, logs = scanhub.HISTORY_FILE, scanhub.LOGS
    scanhub.HISTORY_FILE, scanhub.LOGS = os.path.join(d, "history.json"), d
    ids = ["aaaaaaaa01", "aaaaaaaa02", "aaaaaaaa03"]
    try:
        for i, batch in zip(ids, ("b1", "b1", None)):
            j = {"id": i, "tool": "hybrid", "tool_name": "Тест", "mode": "path", "mode_label": "Проверить", "target": "C:\\нет.exe", "cmd": ["x", "y"], "started": scanhub.now(),
                 "finished": scanhub.now(), "status": "done", "code": 0, "verdict": ["suspicious", "Подозрительно"], "batch": batch, "lines": ["первая", "вторая"],
                 "log": os.path.join(d, i + ".log"), "details": [{"name": "нет.exe", "score": 36}], "live": {}, "t0": 0, "size": 1, "expect": None}
            scanhub.finish_job(j)
        os.remove(os.path.join(d, ids[1] + ".json"))       # проверка из прежней версии: есть только история и журнал
        scanhub.recall([*ids, "..\\history", None])
        a, b = scanhub.jobs.get(ids[0]), scanhub.jobs.get(ids[1])
        check("прошлая проверка: подробности с диска", a and a["details"][0]["score"] == 36 and a["lines"] == ["первая", "вторая"])
        check("прошлая проверка: без подробностей — итог и журнал", b and b["verdict"][0] == "suspicious" and b["lines"] == ["первая", "вторая"] and b["details"] == [])
        check("прошлая проверка: чужое не поднимает", ids[2] not in scanhub.jobs and len([k for k in scanhub.jobs if k in ids]) == 2)
        check("прошлая проверка: сводка для ИИ собирается", "Подозрительно" in summary.check_summary(scanhub.jobs, ids[:2], None, "", None, "т")["text"])
    finally:
        scanhub.HISTORY_FILE, scanhub.LOGS = old, logs
        [scanhub.jobs.pop(i, None) for i in ids]
        shutil.rmtree(d, ignore_errors=True)


def t_own_opinion():
    """Своё мнение ИИ: что показываем, что вырезаем и что делаем, если мнения нет."""
    import aiview
    import assistant
    h = aiview.hide('api_key = "abcd1234efgh"\npassword: qwerty99\nконтроль A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7 конец\nобычный текст')
    check("мнение ИИ: ключи и пароли вырезаны", not re.search("abcd1234|qwerty99|A1b2C3d4", h) and "обычный текст" in h, h)
    d = tempfile.mkdtemp()
    try:
        p = os.path.join(d, "a.bat")
        open(p, "w").write("echo privet-iz-skripta\n")
        check("мнение ИИ: без разрешения содержимого нет", "privet-iz-skripta" not in aiview.facts(p) and "privet-iz-skripta" in aiview.facts(p, True))
        t = os.path.join(d, "дневник.docx")
        open(t, "w").write("x")
        check("мнение ИИ: документы не показываем", not aiview.fits(t) and aiview.fits(p))
        seen = []
        real, assistant.start = assistant.start, lambda k, b, c: seen.append(b["path"]) or {"id": "op"}
        conf, scanhub.config = scanhub.config, lambda: {"ai_provider": "gemini", "ai_files": "meta"}
        try:
            scanhub._opinion_start("тест-1", p)
            scanhub._opinion_start("тест-1", p)
            check("мнение ИИ: на одну проверку одно", seen == [p])
            scanhub.config = lambda: {"ai_provider": "gemini", "ai_files": "off"}
            check("мнение ИИ: файлы запрещены — не смотрит", scanhub._opinion_start("тест-2", p) is None and len(seen) == 1)
        finally:
            assistant.start, scanhub.config = real, conf
            scanhub.OPINIONS.pop("тест-1", None)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    check("мнение ИИ: нет мнения — вывод делается без него", assistant._opinion_wait({"steps": []}, None) == "")
    assistant.JOBS["op-t"] = {"status": "done", "answer": "", "opinion": {"v": "вредный", "text": "ворует"}}
    j = {"steps": []}
    check("мнение ИИ: доходит до окна", assistant._opinion_wait(j, "op-t") == "вредный. ворует" and j["opinion"]["v"] == "вредный")
    assistant.JOBS.pop("op-t")


if __name__ == "__main__":
    try:
        for name, fn in list(globals().items()):
            if name.startswith("t_") and callable(fn):
                print(name)
                fn()
    finally:
        cleanup()
    print(f"\nпроверок: {len(OK) + len(FAIL)}, не прошло: {len(FAIL)}")
    sys.exit(1 if FAIL else 0)
