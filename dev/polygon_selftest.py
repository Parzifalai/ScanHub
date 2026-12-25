"""Проверка «Полигона»: оценка поступков, недоверие к отчёту, клетка процесса, поддельный ПК. Вирусов здесь нет.

Запуск:  python -X utf8 dev\\polygon_selftest.py            — без эмулятора, секунды
         python -X utf8 dev\\polygon_selftest.py --sims ПАПКА — ещё и имитаторы (dev\\polygon\\sims.c), нужен скачанный эмулятор
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)
import polygon as P  # noqa: E402
import polygon_box as box  # noqa: E402
import polygon_judge as J  # noqa: E402
import polygon_pc as pc  # noqa: E402

OK, FAIL = [], []
SIMS = {"ransom": "threat", "stealer": "threat", "sleeper": "threat", "loader": "suspicious", "inject": "threat", "hollow": "threat", "patch": "suspicious",
        "unpack": "clean", "defender": "threat", "keylog": "suspicious", "badout": "threat", "shell": "threat", "plain": "clean", "setup": "clean"}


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
    check("слова «безопасен» в хорошем итоге нет", "Плохого не увидел" == J.conclude(c, ["full"], L.append, 1)[1][1])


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
        code = box.run([sys.executable, "-I", s, d, home], d, box.clean_env(d), 30)
        p = os.path.join(d, "res.txt")
        got = open(p).read().split() if os.path.exists(p) else None
        check("клетка: пишет только в свою папку, без чужих программ, памяти и личных данных", code == 0 and got == ["own"], f"{code} {got}")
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
        for what in {os.environ.get("USERNAME", ""), os.environ.get("COMPUTERNAME", "")} - {"", "User", "runneradmin"}:
            check("в реестре поддельного ПК нет имени владельца и настоящего ПК", what.encode("utf-16le").lower() not in raw.lower(), "нашлось")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def sims(folder):
    for name, want in SIMS.items():
        L = []
        v = P.analyze(os.path.join(folder, name + ".exe"), L.append)[1]
        check("имитатор " + name, v[0] == want, f"{v} " + " | ".join(L)[-600:])


if __name__ == "__main__":
    judge_tests()
    script_tests()
    report_tests()
    box_tests()
    pc_tests()
    if "--sims" in sys.argv:
        sims(sys.argv[sys.argv.index("--sims") + 1])
    print(f"Полигон: успешно {len(OK)}, ошибок {len(FAIL)}")
    sys.exit(bool(FAIL))
