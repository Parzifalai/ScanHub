"""Проверка сканера нашими же движками, прежде чем вернуть его после антивируса.
Защитник остаётся включённым, исключений не добавляем: если он уберёт программу ещё раз, она останется убранной."""
import glob
import os

import gaps
import polygon
import quiet
import sandbox
import yarascan

BAD = ("threat", "suspicious")


class Refused(Exception):
    pass


def main_exe(m, stage):
    hits = glob.glob(os.path.join(stage, "**", os.path.basename(m.get("exe") or "*.exe")), recursive=True)
    return min(hits, key=len) if hits else None


def by_defender(stage):
    p = os.path.expandvars(r"%ProgramFiles%\Windows Defender\MpCmdRun.exe")
    if not os.path.isfile(p):
        return "error"
    code = quiet.run([p, "-Scan", "-ScanType", "3", "-File", stage, "-DisableRemediation"], timeout=900, text=True).returncode
    return {0: "clean", 2: "threat"}.get(code, "error")


def by_clam(clam, stage):
    db = os.path.join(os.path.dirname(clam), "database")
    if not glob.glob(os.path.join(db, "daily.c?d")):
        return "error"
    r = quiet.run([clam, "--database=" + db, "--recursive", "--infected", "--no-summary", "--max-filesize=2000M", "--max-scansize=4000M",
                   "--alert-exceeds-max=yes", stage], timeout=1800, text=True)
    found = dict(l.strip()[:-6].rsplit(": ", 1)[::1] for l in (r.stdout or "").splitlines() if l.strip().endswith(" FOUND") and ": " in l)
    real, locked, cut = gaps.split_clam(found)
    return "threat" if real else "unknown" if locked or cut else "clean" if r.returncode == 0 else "error"


def steps(m, stage, cfg, clam, box):
    """(название, проверка → вердикт). Песочница последняя: она самая долгая."""
    exe, quiet_, no = main_exe(m, stage), lambda s: None, lambda: False
    out = [("Defender", lambda: by_defender(stage))]
    if yarascan.installed():
        out.append(("YARA", lambda: yarascan.scan_target(stage, quiet_, no, cfg)[1][0]))
    if clam and m["id"] != "clamav":
        out.append(("ClamAV", lambda: by_clam(clam, stage)))
    if exe:
        out.append(("Mirage", lambda: polygon.job("path", exe, quiet_, no, [])[1][0]))
        if box and not sandbox.why_not():
            out.append(("Sandbox", lambda: sandbox.job(exe, quiet_, no, [], args=m.get("vet_args", ""), data=m.get("vet_data"))[1][0]))
    return out


def check(m, stage, cfg, clam, box, progress):
    """Вернуть список движков, которые сказали «чисто». Любая тревога или слишком мало ответов — Refused."""
    clean, bad = [], []
    for name, run in steps(m, stage, cfg, clam, box):
        progress(f"проверяю в {name}")
        try:
            v = run()
        except Exception:                                  # движок упал: это не «чисто»
            v = "error"
        if v == "clean":
            clean.append(name)
        elif v in BAD:
            bad.append(name)
            break
    if bad:
        raise Refused(f"программа осталась убранной, тревогу поднял {bad[0]}")
    if not {"Mirage", "Sandbox"} & set(clean) or not {"YARA", "ClamAV"} & set(clean):
        raise Refused("программа осталась убранной: проверить её до конца не вышло" + (f", чисто только в {', '.join(clean)}" if clean else ""))
    return clean
