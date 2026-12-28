"""Что запускает батник. Сам он бывает из трёх безобидных строк, а настоящая программа лежит в соседнем файле.
Только читаем текст: ничего не запускаем и по сети никуда не ходим (пути вида \\\\сервер\\папка пропускаем)."""
import json
import os
import re

KINDS = (".bat", ".cmd")
CODE = (".exe", ".com", ".scr", ".bat", ".cmd", ".msi", ".dll", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".jar", ".py", ".pyw", ".mjs", ".cjs", ".lnk")
BARE = (".com", ".exe", ".bat", ".cmd")                    # что Windows подставит, если расширение не написано
MOST = 6
_NODE, _PY, _JAVA = ("Node.js", ("node.exe", "electron.exe")), ("Python", ("python.exe", "pythonw.exe", "py.exe")), ("Java", ("java.exe", "javaw.exe"))
TOOLS = {**dict.fromkeys(("npm", "npx", "yarn", "pnpm", "node", "electron", "bun", "deno"), _NODE), **dict.fromkeys(("python", "python3", "pythonw", "py", "pip", "uv"), _PY),
         **dict.fromkeys(("java", "javaw"), _JAVA), "dotnet": (".NET", ("dotnet.exe",)), "docker": ("Docker", ("docker.exe",)), "php": ("PHP", ("php.exe",)),
         "ruby": ("Ruby", ("ruby.exe",)), "go": ("Go", ("go.exe",)), "cargo": ("Rust", ("cargo.exe",))}
QUIET = {"echo", "echo.", "rem", "title", "color", "del", "erase", "rd", "rmdir", "md", "mkdir", "type", "copy", "xcopy", "robocopy", "move", "ren", "rename", "attrib",
         "pause", "exit", "goto", "setlocal", "endlocal", "timeout", "taskkill", "tasklist", "find", "findstr", "where", "chcp", "cls", "reg", "icacls", "takeown"}


def _text(path):
    with open(path, "rb") as f:
        b = f.read(1 << 20)
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return b.decode("utf-16", "replace")
    try:
        return b.decode("utf-8-sig")
    except UnicodeDecodeError:
        return b.decode("cp866", "replace")


def _parts(line):
    """Строка → отдельные команды: & | и скобки вне кавычек их разделяют."""
    out, now, q, i = [], "", False, 0
    while i < len(line):
        c = line[i]
        if c == '"':
            q = not q
        elif c == "^" and not q:
            i += 1
            now += line[i:i + 1]
            i += 1
            continue
        if not q and c in "&|()":
            out.append(now)
            now = ""
        else:
            now += c
        i += 1
    return [x.strip() for x in out + [now] if x.strip()]


def _words(cmd):
    return [w.replace('"', "") for w in re.findall(r'(?:[^\s"]|"[^"]*(?:"|$))+', cmd)]


def _file(word, cwd, bare=False):
    """Обычный файл по слову из батника, иначе None."""
    w = word.strip("'\",;").replace("/", "\\")
    if not w or w.startswith("\\\\") or cwd.startswith("\\\\") or re.search(r'[<>|?*%!\0]', w) or len(w) > 400 or w.count(":") > (1 if re.match(r"[A-Za-z]:\\", w) else 0):
        return None
    p = os.path.normpath(os.path.join(cwd, w))
    for x in ([p] if os.path.splitext(p)[1].lower() in CODE else []) + ([p + e for e in BARE] if bare else []):
        try:
            if os.path.isfile(x):
                return x
        except (OSError, ValueError):
            pass
    return None


def _json(folder):
    try:
        p = os.path.join(folder, "package.json")
        if os.path.getsize(p) < 1 << 20:
            with open(p, encoding="utf-8-sig") as f:
                r = json.load(f)
            return r if isinstance(r, dict) else {}
    except (OSError, ValueError, RecursionError):
        pass
    return {}


def read(path):
    """→ {"files": [{"path", "by"}], "tools": [названия], "missing": [имена], "folder": папка проекта или ""}; пусто, если это не батник или он ничего не запускает"""
    out = {"files": [], "tools": [], "missing": [], "folder": ""}
    if not path.lower().endswith(KINDS) or path.startswith("\\\\"):
        return {}
    root, seen = os.path.abspath(path), {os.path.normcase(os.path.abspath(path))}
    windows = os.path.normcase(os.environ.get("SystemRoot", "C:\\Windows")) + os.sep

    def add(p, by=""):
        k = os.path.normcase(p)
        if k in seen or k.startswith(windows) or len(out["files"]) >= MOST:
            return
        seen.add(k)
        out["files"].append({"path": p, "by": by})
        if p.lower().endswith(KINDS):
            script(p)

    def tool(name, cwd):
        if name not in out["tools"]:
            out["tools"].append(name)
        if name in ("Node.js", "Python", "Docker", "Rust", "Go", ".NET"):
            out["folder"] = out["folder"] or cwd

    def command(cmd, cwd, depth, env):
        cmd = re.sub(r"(?i)^(?:@|\s)+", "", cmd)
        cmd = re.sub(r'(?i)^(?:else\s+)?if\s+(?:/i\s+)?(?:not\s+)?(?:exist\s+(?:"[^"]*"|\S+)|errorlevel\s+\d+|defined\s+\S+|(?:"[^"]*"|[^\s=]+)\s*(?:==|equ|neq|gtr|lss|geq|leq)\s*(?:"[^"]*"|\S+))\s*', "", cmd)
        cmd = re.sub(r"(?i)^(?:else|do|call|@)\s+", "", cmd)
        m = re.match(r'(?i)^start\s+(?:"[^"]*"\s*)?', cmd)
        if m and len(cmd) > m.end():
            cmd = cmd[m.end():]
            while re.match(r'(?i)^/(?!/)\w+\s', cmd):
                d = re.match(r'(?i)^/d\s*("[^"]*"|\S+)\s*', cmd)
                cmd = cmd[d.end():] if d else re.sub(r"^/\w+\s+", "", cmd)
        w = _words(cmd)
        if not w or depth > 4 or w[0].startswith((":", "::")):
            return cwd
        first = w[0].replace("/", "\\")
        name = re.sub(r"\.(?:exe|cmd|bat|com)$", "", os.path.basename(first).lower())
        if name in ("cd", "chdir", "pushd") or name.startswith("cd\\") or name.startswith("cd."):
            to = " ".join(x for x in w[1:] if x.lower() != "/d")
            if to and "%" not in to and not to.startswith(("\\\\", "//")):
                to = os.path.normpath(os.path.join(cwd, to))
                cwd = to if os.path.isdir(to) else cwd
            return cwd
        if name == "set":
            m = re.match(r'(?i)^set\s+"?([^=/"\s][^="]*)=([^"]*)"?\s*$', cmd)
            if m:
                env[m[1].strip().lower()] = m[2]
            return cwd
        if name in QUIET or name == "for":
            return cwd
        if name == "cmd" and len(w) > 2 and w[1].lower() in ("/c", "/k"):
            return command(re.sub(r"(?i)^\S+\s+/[ck]\s+", "", cmd), cwd, depth + 1, env)
        own = _file(first, cwd, True)
        by = "" if own else (TOOLS.get(name) or ("",))[0]
        if own:
            add(own)
        elif by:
            tool(by, cwd)
        elif os.path.splitext(first)[1].lower() in CODE and "%" not in first and not first.startswith("\\\\") and not _installed(first):
            if os.path.basename(first) not in out["missing"] and len(out["missing"]) < MOST:
                out["missing"].append(os.path.basename(first)[:80])
        for x in w[1:40]:                                  # powershell -File x.ps1, rundll32 x.dll,Имя, node x.js…
            p = _file(re.sub(r"(?i)(\.dll),.*$", r"\1", re.sub(r"(?i)^[-/][\w-]+[:=]", "", x)), cwd)
            if p:
                add(p, by)
        if by == "Node.js":
            pack, rest = _json(cwd), [x for x in w[1:] if not x.startswith("-")]
            if name in ("npm", "yarn", "pnpm", "bun") and rest:
                job = rest[1] if rest[0] in ("run", "run-script") and len(rest) > 1 else rest[0]
                line = (pack.get("scripts") if isinstance(pack.get("scripts"), dict) else {}).get(job)
                for one in _parts(line) if isinstance(line, str) else []:
                    command(one, cwd, depth + 1, env)
            elif name in ("node", "electron", "npx") and "." in rest:
                main = pack.get("main")
                p = _file(main if isinstance(main, str) else "index.js", cwd)
                if p:
                    add(p, by)
        return cwd

    def script(p):
        home = os.path.dirname(p)
        cwd, env = home, {}
        try:
            text = _text(p)
        except OSError:
            return
        for line in re.sub(r"\^\r?\n", " ", text).splitlines()[:3000]:
            if re.match(r"(?i)^\s*@?(?:rem\b|::)", line) or len(line) > 8000:
                continue
            line = re.sub(r"(?i)%~(?:dp|f?dp)0\\?", lambda m: home + "\\", line)
            for _ in range(3):                             # %ИМЯ% — из самого батника или из Windows
                line = re.sub(r"%([^%\s:=]{1,60})%", lambda m: cwd if m[1].lower() == "cd" else env.get(m[1].lower(), os.environ.get(m[1], m[0])), line)[:9000]
            for cmd in _parts(line):
                cwd = command(cmd, cwd, 0, env)
    script(root)
    return out if out["files"] or out["tools"] or out["missing"] else {}


def _installed(name):
    """Есть ли такая программа в самой Windows или в папках PATH."""
    if os.path.isabs(name) or "\\" in name:
        return False
    return any(os.path.isfile(os.path.join(d, name)) for d in os.environ.get("PATH", "").split(os.pathsep) if d and not d.startswith("\\\\"))


def alone(info, procs):
    """Запустился ли в проверке хоть кто-то из тех, кого зовёт батник. procs — [(файл, команда)]. True — сработал только сам батник."""
    want = {os.path.basename(f["path"]).lower() for f in info["files"]} | {x.lower() for x in info["missing"]}
    want |= {e for t in TOOLS.values() if t[0] in info["tools"] for e in t[1]}
    text = "\n".join(f"{a}\n{b}" for a, b, *_ in procs[1:]).lower()        # первая строка — сам батник
    return bool(want) and not any(n in text for n in want)


def names(info):
    return ", ".join([os.path.basename(f["path"]) for f in info["files"]] + info["missing"] + info["tools"])


NOTE = "Главное здесь не сам батник, а то, что он запускает"
