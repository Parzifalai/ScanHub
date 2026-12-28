"""Оценка «Полигона»: паспорт файла, разбор поступков и вывод словами. Сам ничего не запускает."""
import base64
import zlib
import collections
import math
import os
import re

import hunter
import polygon_rules as rules
import system
import yarascan

SHORT, LONG = 60, 180                                     # пределы прогона, секунды
SCRIPTS = (".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".vba")
DOC_EXT = r"(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp3|mp4|avi|zip|rar|rtf|csv)"

# код: (вес, вид, группа, фраза, приём по ATT&CK). Вид: decisive — решает сам, core — серьёзный, mod — только усиливает
A = {
    "RANSOM": (100, "decisive", "damage", "испортила документы и фото: так работают вирусы-вымогатели", "T1486"),
    "TYPED": (100, "decisive", "spy", "записала то, что человек набирал на клавиатуре", "T1056"),
    "CLIP_SWAP": (100, "decisive", "steal", "подменила адрес кошелька в буфере обмена: деньги ушли бы чужому", "T1115"),
    "BACKUP_KILL": (100, "decisive", "damage", "пыталась удалить резервные копии Windows, чтобы файлы нельзя было вернуть", "T1490"),
    "STEAL": (100, "decisive", "steal", "прочитала сразу несколько хранилищ с паролями и кошельками", "T1555"),
    "INJECT": (100, "decisive", "inject", "встроила свой код в чужую программу", "T1055"),
    "AV_OFF": (90, "decisive", "defense", "пыталась отключить Защитник Windows", "T1562"),
    "NOTE": (50, "core", "damage", "разложила одинаковую записку по папкам с документами", "T1486"),
    "BOOT_FIX": (45, "core", "damage", "отключала восстановление Windows при сбое загрузки", "T1490"),
    "DAMAGE": (30, "core", "damage", "изменила или удалила чужой документ", "T1565"),
    "DAMAGE_MANY": (45, "core", "damage", "испортила несколько чужих документов", "T1485"),
    "WRECK": (45, "core", "damage", "затирает удалённые файлы или открывает всем доступ к чужим папкам", "T1485"),
    "DISK_RAW": (50, "core", "damage", "полезла писать прямо на диск, мимо файлов", "T1561"),
    "STEAL_ONE": (45, "core", "steal", "прочитала хранилище с паролями", "T1555"),
    "INJECT_TRY": (45, "core", "inject", "пыталась писать в память чужой программы", "T1055"),
    "BLIND": (45, "core", "defense", "отключила в себе слежку Windows, чтобы антивирус не видел её действий", "T1562"),
    "AV_TOOK": (100, "decisive", "known", "внутри был файл, который сразу забрал антивирус", "T1204"),
    "AV_EXCL": (40, "core", "defense", "просит Защитник Windows не проверять часть папок", "T1562"),
    "SIDELOAD": (40, "core", "load", "рядом с подписанной программой лежит чужая библиотека с именем системной", "T1574"),
    "AV_KILL": (45, "core", "defense", "пыталась закрыть или остановить антивирус", "T1562"),
    "LOCKS": (40, "core", "defense", "меняет защитные настройки Windows", "T1112"),
    "AUTORUN_ODD": (45, "core", "persist", "прописала в автозагрузку программу из папки, куда их обычно не ставят", "T1547"),
    "LOGON": (60, "core", "persist", "подменила то, что запускается при входе в Windows", "T1547"),
    "MASQ": (45, "core", "masq", "положила файл под именем системной программы Windows", "T1036"),
    "FAKE_NAME": (60, "core", "masq", "настоящий тип файла спрятан за вторым расширением", "T1036"),
    "LOADER": (40, "core", "load", "скачала программу из интернета и сразу её запустила", "T1105"),
    "HIDDEN_RUN": (40, "core", "load", "выложила программу во временную папку и запустила её", "T1204"),
    "LINK_RUN": (45, "core", "load", "ярлык тайком запускает команду, а не открывает файл", "T1204"),
    "MACRO_RUN": (50, "core", "load", "макрос в документе сам запускает команды, как только его откроют", "T1204"),
    "APK_BANKER": (50, "core", "spy", "может нажимать на экране вместо тебя и читать SMS: так работают вирусы, которые крадут деньги", "T1417"),
    "APK_DROP": (45, "core", "load", "внутри спрятано второе приложение, и оно просит права его установить", "T1407"),
    "APK_OVERLAY": (45, "core", "load", "может рисовать поверх других приложений, нажимать на экране и ставить программы", "T1417"),
    "APK_ADMIN": (45, "core", "defense", "просит права администратора телефона и доступ к SMS: такое приложение трудно удалить", "T1629"),
    "APK_HIDDEN": (40, "core", "masq", "у приложения нет значка, а доступ оно просит опасный", "T1628"),
    "TEMPLATE": (40, "core", "load", "документ при открытии подгружает шаблон из интернета", "T1221"),
    "KEYLOG": (45, "core", "spy", "следит за нажатиями клавиш и что-то отправляет в интернет", "T1056"),
    "DRIVER": (40, "core", "defense", "пыталась загрузить драйвер в ядро Windows", "T1068"),
    "CRITICAL": (60, "core", "defense", "сделала так, чтобы при её закрытии Windows падала", "T1499"),
    "YARA_MEM": (70, "core", "known", "в памяти открылся спрятанный код, знакомый исследователям вирусов", "T1027"),
    "YARA_AUTO": (20, "mod", "known", "похожа на код из каталога вирусов, но это правило составлено автоматически и ошибается", ""),
    "YARA_FILE": (60, "core", "known", "внутри файла код, знакомый исследователям вирусов", ""),
    "CRED_DUMP": (90, "decisive", "steal", "пыталась вытащить пароли Windows из памяти или реестра", "T1003"),
    "UAC_SKIP": (60, "core", "defense", "пыталась получить права администратора тайком, без вопроса Windows", "T1548"),
    "WMI_SUB": (50, "core", "persist", "спряталась в подписках WMI, чтобы запускаться без следов в автозагрузке", "T1546"),
    "NEW_ADMIN": (45, "core", "persist", "создала себе учётную запись администратора", "T1136"),
    "LOG_WIPE": (45, "core", "defense", "стирала журналы Windows, чтобы скрыть следы", "T1070"),
    "FW_OFF": (40, "core", "defense", "отключала брандмауэр Windows", "T1562"),
    "LOL_LOAD": (40, "core", "load", "скачивала файл через системную программу, которая для этого не нужна", "T1105"),
    "COM_HIJACK": (45, "core", "persist", "подменила компонент Windows своей библиотекой", "T1546"),
    "STEAL_KIT": (50, "core", "steal", "хранит внутри адреса чужих паролей и кошельков и место, куда их отправить", "T1555"),
    "LEAK": (100, "decisive", "steal", "отправила в интернет содержимое файла с паролями", "T1041"),
    "LEAK_DOC": (60, "core", "steal", "отправила в интернет содержимое чужого документа", "T1041"),
    "STEAL_SEND": (50, "core", "net", "после паролей сразу что-то отправила в интернет", "T1041"),
    "DOC_SEND": (50, "core", "steal", "прочитала чужие документы и что-то отправила в интернет", "T1041"),
    "SCREEN": (45, "core", "spy", "сфотографировала экран и что-то отправила в интернет", "T1113"),
    "HOSTS": (45, "core", "defense", "правит список адресов Windows: так перекрывают сайты антивирусов или подменяют банк", "T1565"),
    "ROOT_CERT": (45, "core", "defense", "ставит свой корневой сертификат: с ним можно подделать любой сайт", "T1553"),
    "PROXY": (45, "core", "net", "заворачивает интернет через чужой сервер", "T1090"),
    "BROWSER_SPY": (45, "core", "steal", "запускает браузер так, чтобы управлять им или забрать из него входы на сайты", "T1185"),
    "HIDE_USER": (45, "core", "persist", "прячет учётную запись с экрана входа", "T1564"),
    "SAFE_MODE": (30, "core", "defense", "меняет безопасный режим Windows: в нём антивирус не работает", "T1562"),
    "TUNNEL": (40, "core", "net", "открывает к компьютеру доступ снаружи", "T1572"),
    "REMOTE": (60, "core", "net", "даёт чужому человеку выполнять команды на компьютере", "T1059"),
    "UPLOAD": (45, "core", "net", "отправляет файлы на чужой сервер", "T1567"),
    "TRACES": (30, "core", "evade", "стирает следы своих команд", "T1070"),
    "WIFI": (40, "core", "steal", "вытаскивает пароли от Wi-Fi", "T1555"),
    "LOL_RUN": (45, "core", "load", "запускает чужой код через системную программу Windows", "T1218"),
    "SHELLCODE": (60, "core", "inject", "собирает в памяти машинный код и запускает его", "T1620"),
    "TASK_COM": (10, "mod", "persist", "обращалась к планировщику заданий", "T1053"),
    "HOOK": (15, "mod", "spy", "следит за нажатиями клавиш", "T1056"),
    "AUTORUN": (10, "mod", "persist", "добавила программу в автозагрузку", "T1547"),
    "SERVICE": (10, "mod", "persist", "создала службу Windows", "T1543"),
    "PATCH": (15, "mod", "defense", "правит системную библиотеку у себя в памяти", "T1562"),
    "LONG_SLEEP": (15, "mod", "evade", "долго выжидала, прежде чем начать", "T1497"),
    "VM_CHECK": (15, "mod", "evade", "проверяла, не следят ли за ней", "T1497"),
    "TEMP_RUN": (10, "mod", "load", "установщик распаковал программу во временную папку и запустил", ""),
    "SELF_COPY": (20, "mod", "persist", "сделала свою копию в другой папке", "T1036"),
    "KILL": (15, "mod", "defense", "закрывала чужие программы", "T1489"),
    "DIRECT": (15, "mod", "evade", "обращалась к Windows в обход обычных функций, чтобы её не заметили", "T1106"),
    "PACKED": (10, "mod", "evade", "содержимое файла сжато или зашифровано", "T1027"),
    "UNSIGNED": (10, "mod", "", "нет подписи издателя", ""),
    "BAD_SIG": (30, "mod", "masq", "подпись издателя повреждена: файл меняли после подписи", "T1036"),
    "SIG_TRUSTED": (-40, "neg", "", "подписан издателем, подпись цела", ""),
}
GROUP = {"clickfix": "load", "masquerade": "masq", "persistence": "persist", "network": "net"}


HARD = {"LOGON", "BLIND", "UAC_SKIP", "WMI_SUB", "LOG_WIPE", "YARA_MEM", "SIDELOAD"}


class Case:
    """Всё, что узнали о файле и о том, что было внутри него."""

    def __init__(self):
        self.acts, self.extra = {}, {}                    # код → [улики]; код hunter → описание
        self.runs, self.net, self.notes = [], [], []
        self.entry = {}                                    # с какой функции ярлык запускает библиотеку
        self.loose = set()                                 # программы, рядом с которыми лежит неподписанная библиотека
        self.android = False                               # приложение для телефона: смотрели устройство, но не запускали
        self.auto, self.macro = False, ""                  # макросы: что запускается само и что запускает команды (бывают в разных частях документа)

    def add(self, code, why=""):
        if code not in A:
            w = hunter.W[code]
            self.extra[code] = (w[0], w[1], GROUP.get(w[2], w[2]), w[3], "")
        have = self.acts.setdefault(code, [])
        why = str(why)[:220]
        if why and why not in have and len(have) < 6:
            have.append(why)

    def info(self, code):
        return A.get(code) or self.extra[code]

    def verdict(self):
        """→ (уровень, очки). Опасно: решающий поступок или два серьёзных из разных групп."""
        w = [self.info(c) for c in self.acts]
        strong = [x for x in w if x[1] in ("core", "decisive")]
        core = sum(x[0] for x in strong)
        score = core + min(sum(x[0] for x in w if x[1] == "mod"), core) + sum(x[0] for x in w if x[1] == "neg")
        if HARD & set(self.acts):
            score = max(score, 40)                         # такое подпись не оправдывает: её могли украсть
        if any(x[1] == "decisive" for x in w) or (core >= 130 and len(strong) >= 3) or (len({x[2] for x in strong}) >= 2 and score >= 80):
            return "threat", max(score, 1)
        return ("suspicious" if core and score >= 40 else "clean"), max(score, 0)


# ------------------------------------------------------------------ паспорт

def kind_of(path):
    """(вид, пояснение): exe | dll | script | zip | foreign | other"""
    with open(path, "rb") as f:
        head = f.read(4096)
        if head[:2] == b"MZ" and len(head) > 0x40:
            f.seek(int.from_bytes(head[0x3C:0x40], "little"))
            h = f.read(24 + 70)
            if h[:4] != b"PE\0\0" or len(h) < 94:
                return "other", "старая программа DOS"
            mach, flags, sub = (int.from_bytes(h[i:i + 2], "little") for i in (4, 22, 92))
            if mach not in (0x8664, 0x14C):
                return "foreign", "программа для другого процессора"
            if sub not in (2, 3):
                return "foreign", "драйвер или часть системы, а не обычная программа"
            return ("dll", "библиотека") if flags & 0x2000 else ("exe", "программа, " + ("64 бита" if mach == 0x8664 else "32 бита"))
        f.seek(0x8001)
        iso = f.read(5) == b"CD001"
    low = path.lower()
    if head[:8] == b"\x4c\0\0\0\1\x14\2\0":
        return "link", "ярлык"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "zip", "установщик MSI" if low.endswith((".msi", ".msp")) else "документ старого вида"
    if iso or head[:4] in (b"PK\3\4", b"Rar!", b"MSCF") or head[:6] == b"7z\xbc\xaf\x27\x1c" or head[257:262] == b"ustar" \
            or head[:2] == b"\x1f\x8b" and low.endswith((".gz", ".tgz")):
        return "zip", "образ диска" if iso else "приложение Android" if low.endswith((".apk", ".xapk", ".apks", ".apkm")) else "архив или документ"
    if path.lower().endswith(SCRIPTS):
        return "script", "скрипт"
    return "other", "не программа"


def entropy(b):
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(b).values()) if n else 0


def _printable(s):
    return bool(s) and sum(32 <= ord(c) < 127 or c in "\r\n\t" or "а" <= c.lower() <= "я" for c in s) / len(s) > 0.9


def _unpack(b):
    """Сжатый текст внутри скрипта: распаковываем не больше 2 МБ."""
    for bits in (31, -15, 15):
        try:
            r = zlib.decompressobj(bits).decompress(b, 2 << 20)
            if len(r) > 20:
                return r
        except zlib.error:
            pass
    return b


def _puzzles(t):
    """Строки, которые скрипт собирает на ходу: задом наперёд, по номерам кусков, с лишними буквами, списком чисел."""
    out = []
    lits = [m.group(2) for m in list(re.finditer(r"(['\"])([^'\"\r\n]{8,4000})\1", t))[:400]]
    out += [s[::-1] for s in lits]
    # "{1}{0}" -f "б","а". Ищем от «-f» назад до кавычки: искать слева направо на сжатых скриптах выходило минутами
    for m in list(re.finditer(r"(['\"])\s{0,20}-f\s{0,20}((?:['\"][^'\"\r\n]{0,400}['\"]\s{0,20},?\s{0,20}){1,60})", t, re.I))[:100]:
        form = t[t.rfind(m.group(1), max(0, m.start() - 4000), m.start()) + 1:m.start()]
        if re.search(r"\{\d{1,2}\}", form) and "\n" not in form:
            parts = re.findall(r"['\"]([^'\"\r\n]*)['\"]", m.group(2))
            out.append(re.sub(r"\{(\d{1,2})\}", lambda k: parts[int(k.group(1))] if int(k.group(1)) < len(parts) else "", form))
    rep = re.findall(r"(?:\.replace\(|-c?replace)\s*['\"]([^'\"\r\n]{1,20})['\"]\s*,\s*['\"]([^'\"\r\n]{0,20})['\"]", t, re.I)[:10]
    rep += [(a, "") for a in re.findall(r"-c?replace\s*['\"]([^'\"\r\n]{1,20})['\"](?!\s*,)", t, re.I)[:10]]
    for s in lits[:200] if rep else ():
        r = s
        for a, b in rep:
            r = r.replace(a, b)[:20000]                    # цепочка замен может раздуть строку до терабайтов
        if r != s:
            out.append(r)
    for m in list(re.finditer(r"(?:(?:0x[0-9a-f]{1,2}|\d{1,3})\s*,\s*){11,}(?:0x[0-9a-f]{1,2}|\d{1,3})", t, re.I))[:20]:
        n = [int(x, 0) if x[:2].lower() == "0x" else int(x) for x in re.findall(r"0x[0-9a-f]{1,2}|\d{1,3}", m.group(0), re.I)]
        if max(n) < 256:
            b = _unpack(bytes(n))
            s = b.decode("utf-16le" if b[1:2] == b"\0" else "utf-8", "replace")
            if _printable(s):
                out.append(s)
    return [s for s in dict.fromkeys(out) if _printable(s)]


def text_layers(raw):
    """Текст скрипта и всё, что в нём спрятано: Base64, сжатие, строки задом наперёд и по кусочкам (до 4 слоёв). Ничего не исполняем."""
    try:
        t = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    except UnicodeDecodeError:
        t = raw.decode("cp1251", "replace")
    out, todo = [], [(t, 0)]
    while todo and len(out) < 24:
        t, d = todo.pop(0)
        t = re.sub(r"`(?=[a-z-])", "", t, flags=re.I)                                             # i`e`x
        t = re.sub(r"\[char\]\s*(\d{2,3}|0x[0-9a-f]{2})", lambda m: "'" + chr(int(m.group(1), 16 if m.group(1)[:2].lower() == "0x" else 10)) + "'", t, flags=re.I)
        t = re.sub(r"\bchrw?\((\d{2,3})\)", lambda m: '"' + chr(int(m.group(1))) + '"', t, flags=re.I)
        t = re.sub(r"(['\"])\s*[+&]\s*\1", "", t)                                                # 'I'+'EX'
        out.append(t)
        if d >= 4:
            continue
        hidden = "\n".join(_puzzles(t))[:1 << 20]
        if hidden and d < 3:
            todo.append((hidden, 3))                                                             # из разгаданного разгадываем только Base64
        found = list(re.finditer(r"[A-Za-z0-9+/]{40,}={0,2}", t))
        for m in found[:10] + sorted(found[10:2000], key=lambda m: m.start() - m.end())[:15]:      # первые и самые длинные: вперёд могли подложить пустышек
            s = m.group(0).rstrip("=")
            try:
                b = base64.b64decode(s + "=" * (-len(s) % 4))
            except ValueError:
                continue
            b = _unpack(b)
            for e in ("utf-16le", "utf-8"):
                try:
                    s = b.decode(e)
                except UnicodeDecodeError:
                    continue
                if _printable(s):
                    todo.append((s, d + 1))
                    break
    return out


BACKUP_RE = re.compile(r"vssadmin[^\n]{0,40}(?:delete\s+shadows|resize\s+shadowstorage[^\n]{0,80}maxsize\W+\d{1,3}mb)|wmic[^\n]{0,60}shadowcopy[^\n]{0,60}delete"
                       r"|win32_shadowcopy[^\n]{0,80}(?:delete|remove)|wbadmin[^\n]{0,20}delete", re.I)
BOOT_RE = re.compile(r"bcdedit[^\n]{0,80}(?:recoveryenabled\W+no|ignoreallfailures)", re.I)      # так делают и вымогатели, и обычные настройщики
EXCL_RE = re.compile(r"(?:Set|Add)-MpPreference[^\n]{0,200}-Exclusion\w+", re.I)
AVOFF_RE = re.compile(r"(?:Set|Add)-MpPreference[^\n]{0,200}-(?:Disable\w+|Exclusion\w+[^\n]{0,80}(?:\b[a-z]:\\?(?:[\s'\",*]|$)|te?mp|appdata|\\public|programdata))|sc(?:\.exe)?\s+(?:stop|delete|config)\s+\"?windefend", re.I)
AV_RE = re.compile(r"(?:msmpeng|nissrv|mssense|securityhealthservice|avp|avpui|ekrn|egui|avast\w*|avgui|avgsvc|mbam\w*|bdagent|vsserv|dwservice)\.exe$", re.I)
KNOWN = {"explorer.exe", "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "browser.exe", "telegram.exe", "discord.exe", "steam.exe", "onedrive.exe"}      # чужие имена: внедрение в них «своей копией» не считаем
AVKILL_RE = re.compile(r"taskkill[^\n]{0,120}\b(?:msmpeng|avp|avast\w*|avgui|egui|ekrn|mbam\w*|bdagent|dwservice)\b", re.I)
SVC_RE = re.compile(r"(?:\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?(?:create|config)\s[^\n]{0,200}binpath\s*=|\bnew-service\b[^\n]{0,200}-binarypathname)\s*([^\n]{1,300})", re.I)
TASK_RE = re.compile(r"schtasks[^\n&|]{0,250}/create[^\n]{0,400}", re.I)
ODD_RE = re.compile(r"\\appdata\\(?!local\\programs\\)|\\(?:system)?temp\\|\\users\\public\\|\\programdata\\[^\\]+\.(?:exe|scr|bat|vbs|js|ps1)|%(?:temp|tmp|appdata|localappdata|public)%"
                    r"|\.(?:vbs|js|ps1|hta)\b|mshta|powershell", re.I)


def plain(cmd):
    """Команда без уловок: w^mi^c, "po"wer"shell", лишние пробелы."""
    cmd = re.sub(r"`(?=[a-z-])", "", cmd.replace("^", ""), flags=re.I)
    cmd = re.sub(r"(?<=['\"])[ \t]{0,20}\+[ \t]{0,20}(?=['\"])", "+", cmd).replace("'+'", "").replace('"+"', "")      # 'vss'+'admin'
    cmd = re.sub(r"(^|[&|;(\n][ \t]*|/[ck][ \t]+\"?)\"([^\"\n]{1,300}\.(?:exe|com))\"(?=\s)", r"\1\2", cmd, flags=re.I)      # "C:\...\reg.exe" save → без кавычек
    return re.sub(r"[ \t]{2,}", " ", re.sub(r"(?<=\w)\"\"?(?=\w)", "", cmd))


def judge_text(case, t, vb=False):
    """Текст скрипта целиком: сначала подставляем значения переменных, потом разбираем построчно."""
    names = {}
    for x in t.splitlines():                               # по одной короткой строке: на мегабайтах пробелов общий поиск застрял бы
        x = x.strip() if len(x) < 5000 else ""
        m = re.fullmatch(r"\$(\w+)\s*=\s*(['\"])([^'\"]{1,300})\2\s*;?|@?set\s+\"?(\w+)=([^\"&|]{1,300})\"?", x, re.I) if 4 < len(x) < 500 else None
        if not m:
            continue
        if len(names) >= 300:
            break
        names["$" + m.group(1).lower() if m.group(1) else "%" + m.group(4).lower() + "%"] = m.group(3) or m.group(5) or ""

    def put(line):
        for _ in range(3):
            new = re.sub(r"\$\{?(\w+)\}?|%(\w+)%", lambda m: names.get("$" + m.group(1).lower() if m.group(1) else "%" + m.group(2).lower() + "%", m.group(0)), line)[:8000]
            if new == line:
                break
            line = new
        return line
    lines = (x for x in re.sub(r"(?:`|\s_)[ \t]*\r?\n\s*", " ", re.sub(r"\^\r?\n", "", t)).splitlines()
             if len(x) > 8 and not x.isspace() and not re.match(r"\s*(?:#|rem\s|::|//|')" if vb else r"\s*(?:#|rem\s|::|//)", x, re.I))
    for line in [re.sub(r"\s{20,}", " ", x) for _, x in zip(range(8000), lines)]:
        line = line[:4000]
        judge_command(case, put(line) if names else line)


def judge_command(case, cmd):
    cmd += "\n" + (hunter.decode_enc(cmd) or "")
    flat = plain(cmd)
    cmd += "\n" + flat if flat != cmd else ""
    for code, ev in rules.signals(flat):
        case.add(code, ev)
    for key, val, data in rules.registry(flat):
        judge_registry(case, key, val, data)
    for rx, code in ((BACKUP_RE, "BACKUP_KILL"), (BOOT_RE, "BOOT_FIX"), (AVOFF_RE, "AV_OFF"), (EXCL_RE, "AV_EXCL"), (AVKILL_RE, "AV_KILL")):
        m = rx.search(cmd)
        if m:
            case.add(code, m.group(0)[:160])
    m = SVC_RE.search(flat)
    if m:
        case.add("AUTORUN_ODD" if ODD_RE.search(m.group(1)) else "SERVICE", m.group(0)[:160])
    m = TASK_RE.search(cmd)
    if m:
        case.add("AUTORUN_ODD" if ODD_RE.search(m.group(0)) else "AUTORUN", m.group(0)[:160])
    for code, ev in hunter.launcher_signals(cmd)[0] + hunter.cmd_signals(cmd):
        if code != "L_DEFENDER":                          # уже посчитано выше
            case.add(code, ev)


def _b64(word):
    """Как слово выглядит внутри base64: три варианта сдвига."""
    return [base64.b64encode(b"\0" * i + word)[(0, 2, 3)[i]:-4].replace(b"+", rb"\+") for i in range(3)]


_HOOKS = (b"discord.com/api/webhooks/", b"discordapp.com/api/webhooks/", b"api.telegram.org/bot")
KIT_TO = [x for h in _HOOKS for x in (h, h[::-1])]
KIT_TO64 = [y for x in _HOOKS for y in _b64(x)]
KIT = {"пароли браузера": rb"login data|logins\.json|key4\.db", "ключ браузера": rb"os_crypt|encrypted_key",
       "кошельки": rb"wallet\.dat|exodus\.wallet|electrum[\\/]+wallets|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|atomic[\\/]+local storage",
       "переписка": rb"telegram desktop[\\/]+tdata|discord[\\/]+local storage|discordcanary", "ключи и игры": rb"recentservers\.xml|\.ssh[\\/]+id_|loginusers\.vdf|\.aws[\\/]+credentials"}
KIT = {k: re.compile(v) for k, v in KIT.items()}


def kit_hits(case, data, trusted):
    """Готовый набор для кражи: внутри и список хранилищ паролей, и бот, которому их отправляют."""
    if trusted or "STEAL_KIT" in case.acts:
        return
    data = data[:64 << 20]
    thin = data.replace(b"\0", b"")
    flat = data.lower() + (b"\n" + thin.lower() if len(thin) != len(data) else b"")
    # сначала быстрый вопрос «есть ли куда отправлять»: у обычных программ на нём всё и кончается
    if not (any(x in flat for x in KIT_TO) or any(x in data or x in thin for x in KIT_TO64)):
        return
    got = [k for k, r in KIT.items() if r.search(flat)]
    if len(got) >= 2:
        case.add("STEAL_KIT", ", ".join(got) + "; отправка ботом")


SHARED_DLL = re.compile(r"(?:msvc|vcruntime|concrt|ucrtbase|api-ms|d3d|dxgi|opengl|opencl|vulkan|mfc|atl|vcomp|gdiplus|dbghelp|webview2)")      # их честно кладут рядом с программой


def glance(case, path, name, beside):
    """Библиотека или файл, до запуска которого дело не дошло: подпись, правила и набор для кражи. → подписан ли"""
    signed = system.signatures([path]).get(path, {}).get("status") == "Valid"
    if os.path.getsize(path) <= 64 << 20:
        with open(path, "rb") as f:
            data = f.read()
        yara_hits(case, data, name, "YARA_FILE", signed)
        kit_hits(case, data, signed)
    low = name.lower()
    if beside and not signed and low.endswith(".dll") and not SHARED_DLL.match(low) \
            and os.path.isfile(os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", os.path.basename(name))):
        case.add("SIDELOAD", name)
    return signed


def frozen(path):
    """Собрана ли программа из кода на Python (PyInstaller)."""
    with open(path, "rb") as f:
        f.seek(max(0, f.seek(0, 2) - (4 << 20)))
        return b"MEI\014\013\012\013\016" in f.read()


def python_code(case, data, name, entry, trusted):
    kit_hits(case, data, trusted)
    yara_hits(case, data, name, "YARA_FILE", trusted)
    if entry and not trusted:                              # чужие библиотеки по словам не судим
        data = data[:8 << 20]
        for m, _ in zip(re.finditer(rb"[\x20-\x7e]{12,4000}", data), range(20000)):
            s, i = m.group(0), m.start()
            if s[0] in b"zZ" and s[1] <= len(s) - 2:       # перед короткой строкой Python пишет её вид и длину, и длина бывает похожа на букву
                s = s[2:2 + s[1]]
            elif i and data[i - 1] in b"\xfa\xda" and s[0] < len(s):
                s = s[1:1 + s[0]]
            t = s.decode("ascii")
            if re.search(r"powershell|cmd(?:\.exe)? /c|\breg(?:\.exe)? |schtasks|netsh|vssadmin|wmic|bcdedit|mshta|rundll32|regsvr32|certutil", t, re.I):
                judge_command(case, t)


CMDS = re.compile(rb"powershell(?:\.exe)?\s+-|cmd(?:\.exe)? /c|\breg(?:\.exe)? add|schtasks|vssadmin|bcdedit|mshta |certutil", re.I)
MESS = re.compile(rb"\b_0x[0-9a-f]{4,6}\b")


def electron_code(case, data, name, entry, signed):
    """Код приложения на Electron. → нарочно ли он запутан. Подпись программы его не прикрывает: его могли подменить рядом с честным .exe."""
    kit_hits(case, data, False)
    yara_hits(case, data, name, "YARA_FILE", False)
    if not entry:
        return False
    if not signed:
        # сначала ищем саму команду, потом границы строки вокруг неё: разбирать все строки в сжатом коде слишком долго
        for m, _ in zip(CMDS.finditer(data), range(3000)):
            left, right = data[max(0, m.start() - 300):m.start()], data[m.start():m.start() + 2000]
            left, right = re.split(rb"[\"'`\r\n]", left)[-1], re.split(rb"[\"'`\r\n]", right, maxsplit=1)[0]
            judge_command(case, (left + right).decode("utf-8", "replace"))
    return len(set(MESS.findall(data[:48 << 20]))) > 150


def yara_hits(case, data, name, code, trusted):
    """Правила YARA по байтам. Мягкие правила не берём: здесь нужны только знакомые семейства."""
    if trusted and code != "YARA_MEM" or not yarascan.installed():      # подпись могли украсть: то, что открылось в памяти, смотрим у всех
        return
    try:
        import yara_x
        sc = yara_x.Scanner(yarascan.load())
        sc.set_timeout(15)
        for k, v in (("filename", name), ("filepath", name), ("extension", os.path.splitext(name)[1].lower())):
            sc.set_global(k, v)
        for r in sc.scan(data).matching_rules:
            if yarascan.severity(r.identifier) == "threat" and r.identifier not in case.acts.get("YARA_FILE", ()):
                # правила «…_Auto» собирает программа по кускам машинного кода: на самом файле они путают его с обычными сборками
                case.add("YARA_AUTO" if code == "YARA_FILE" and r.identifier.lower().endswith("_auto") else code, r.identifier)
    except Exception as e:
        case.notes.append(f"правила YARA не сработали: {type(e).__name__}")


def passport(case, path, name, emit, main=True):
    """Что видно без запуска. → (вид, цела ли подпись)"""
    kind, about = kind_of(path)
    size, trusted = os.path.getsize(path), False
    emit(f"Файл: {name} — {about}, " + (f"{size / 1048576:.1f} МБ" if size > 100000 else f"{size / 1024:.0f} КБ"))
    if re.search(r"[\u202a-\u202e\u2066-\u2069]", name):
        case.add("FAKE_NAME", "в имени спрятан знак, который переворачивает буквы")
    soft = name.lower().endswith((".ps1", ".psm1", ".bat", ".cmd"))      # backup.zip.bat — обычное имя рабочего скрипта, а договор.pdf.bat — нет
    if kind in ("exe", "script") and re.search(r"\." + (r"(?:pdf|docx?|xlsx?|jpe?g|png|mp4)" if soft else DOC_EXT) + r"[\s_]*\.[a-z0-9]{2,4}$", name, re.I):
        case.add("FAKE_NAME", name)
    if kind in ("exe", "dll") or name.lower().endswith(".msi"):
        s = system.signatures([path]).get(path, {})
        if s.get("status") == "Valid":
            trusted = True
            if main:                                      # подпись вложенного файла не оправдывает того, кто его принёс
                case.add("SIG_TRUSTED", s.get("signer", ""))
            emit(f"Подпись издателя: {s.get('signer')}")
        elif s.get("status") == "HashMismatch":
            case.add("BAD_SIG")
            emit("Подпись повреждена: файл меняли после подписи.")
        else:
            case.add("UNSIGNED")
            emit("Подписи издателя нет.")
    if kind in ("exe", "dll"):
        for code, ev in hunter.masquerade_signals(name, path):
            case.add(code, ev)
        for code, ev in hunter.fp_signals(hunter.fingerprint_file(path), path):
            if code != "VI_MISMATCH":
                case.add(code, ev)
        with open(path, "rb") as f:
            f.seek(min(4096, size // 2))
            if entropy(f.read(4 << 20)) > 7.6:
                case.add("PACKED")
    if size <= 100 << 20:
        with open(path, "rb") as f:
            data = f.read()
        yara_hits(case, data, name, "YARA_FILE", trusted)
        if kind in ("exe", "dll", "script"):
            kit_hits(case, data, trusted)
        if kind == "script":
            told = False
            layers = text_layers(data[:4 << 20])
            if name.lower().endswith(".vba"):
                case.auto = case.auto or bool(AUTO_RE.search(layers[0]))
                m = next(filter(None, map(MACRO_RE.search, layers)), None)
                case.macro = case.macro or (m.group(0)[:80] if m else "")
                if case.auto and case.macro:
                    case.add("MACRO_RUN", case.macro)
            for i, t in enumerate(layers):
                known = len(case.acts)
                for code, ev in hunter.script_signals(t):
                    if code != "SCR_DEFENDER":
                        case.add(code, ev)
                for code, ev in rules.whole(t):
                    case.add(code, ev)
                judge_text(case, t, not i and name.lower().endswith((".vbs", ".vba", ".vbe", ".bas")))      # апостроф — примечание только здесь
                if i and not told and len(case.acts) > known:
                    told = True
                    emit("Часть команд в скрипте была спрятана, но их удалось прочитать.")
    return kind, trusted


AUTO_RE = re.compile(r"\b(?:sub|function)\s+(?:auto_?(?:open|exec|close|new)|(?:document|workbook)_(?:open|close|activate|beforeclose)|\w+_(?:layout|gotfocus|mousemove))\b", re.I)
MACRO_RE = re.compile(r"\bshell\s*[(\"]|\bshell\s+\w|createobject\s*\([^\n)]{0,60}(?:wscript|shell|xmlhttp|adodb|winhttp)|urldownloadtofile|getobject\s*\([^\n)]{0,20}winmgmts"
                      r"|virtualalloc|rtlmovememory|createthread|powershell|mshta|callbyname", re.I)
LINK_HOSTS = {"powershell", "pwsh", "cmd", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil", "bitsadmin", "forfiles", "conhost", "curl", "wmic", "ssh", "pcalua"}
OPEN_RE = re.compile(r"\s/k\b|\s-noe(?:x|xi|xit)?\b|\s\"?[a-z]:\\program files", re.I)          # окно остаётся открытым или запускается установленная программа: так устроены честные ярлыки


def contents(case, name, cmds, notes, depth, emit):
    """Команды, найденные без запуска: в ярлыке, в установщике, ссылка на чужой шаблон в документе."""
    for kind, cmd in cmds:
        if kind == "template":
            if not re.match(r"https?://[\w.\-]+\.(?:sharepoint\.com|office\.com|microsoft\.com)(?::\d+)?/", cmd, re.I):
                case.add("TEMPLATE", cmd[:160])
            continue
        judge_command(case, cmd)
        if kind == "link":
            emit("Ярлык запускает: " + cmd[:300])
            sly = "hidden_args" in notes or "minimized" in notes or hunter.HIDDEN_RE.search(cmd) or re.search(r"\." + DOC_EXT + r"\.lnk$", name, re.I)
            if hunter.base_name(hunter.exe_from_command(cmd)) in LINK_HOSTS and (sly or depth and not OPEN_RE.search(cmd)):
                case.add("LINK_RUN", cmd[:160])


# ------------------------------------------------------------------ поступки

COINS = {"btc": r"bc1[0-9a-z]{25,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34}", "eth": r"0x[0-9a-fA-F]{40}", "trx": r"T[1-9A-HJ-NP-Za-km-z]{33}"}


def coin(text):
    """Похож ли весь текст на адрес кошелька, и какой."""
    return next((k for k, rx in COINS.items() if re.fullmatch(rx, text.strip())), "")


def assess(case, rep, decoys, disk, mem, sha, name, trusted, setup=False):
    """Разобрать один прогон. → новые файлы на диске поддельного ПК"""
    by = collections.defaultdict(list)
    for e in rep["events"]:
        by[e[1]].append([str(x) if not isinstance(x, int) else x for x in e[2:]])

    def texts(kind, i=0):
        return [str(x[i]) for x in by[kind] if len(x) > i]
    # документы: верим диску, а не журналу
    hurt = [p for p, v in disk.items() if v[0] in ("changed", "gone") and decoys[p][0] == "user"]
    if len(hurt) >= 3 and len({os.path.splitext(p)[1] for p in hurt}) >= 2:
        case.add("RANSOM", f"испорчено приманок: {len(hurt)} из {sum(1 for v in decoys.values() if v[0] == 'user')}")
    elif hurt:
        case.add("DAMAGE_MANY" if len(hurt) >= 3 else "DAMAGE", ", ".join(os.path.basename(p) for p in hurt[:3]))
    new = {p: v for p, v in disk.items() if v[0] == "new"}
    seen = set()                                           # одинаковая записка хотя бы в двух разных папках
    for p, v in new.items():
        m = re.search(r"\\(documents|desktop|pictures|downloads|music|videos)\\", p)
        if m and p.endswith((".txt", ".html", ".hta", ".bmp", ".png")):
            seen.add((os.path.basename(p), v[2], m.group(1)))
    notes = collections.Counter((n, h) for n, h, _ in seen)
    for (n, _), k in notes.items():
        if k >= 2:
            case.add("NOTE", n)
    # хранилища паролей
    backup = False
    got = collections.defaultdict(set)
    for p in texts("read"):
        g = decoys.get(p.lower(), ("",))[0]
        if g.startswith("secret:") and g != "secret:aux":
            got[g[7:]].add(os.path.basename(p))
    if got:
        # программа с целой подписью, которая прочла вообще всё подряд, похожа на резервное копирование, а не на вора
        mine = [p for p, v in decoys.items() if v[0] == "user"]
        read = {p.lower() for p in texts("read")}
        backup = trusted and len(mine) >= 5 and sum(p in read for p in mine) >= 0.8 * len(mine)
        case.add("STEAL" if len(got) >= 2 and not backup else "STEAL_ONE", ", ".join(sorted(x for v in got.values() for x in v)[:6]))
    # что было отправлено после чтения чужого. По порядку: сначала прочитала, потом отправила
    # простой запрос «дай страницу» ничего не уносит: считаем только отправку
    when = [n for n, e in enumerate(rep["events"]) if e[1] == "http" and str(e[2]).upper() in ("POST", "PUT") or e[1] == "net_send" and isinstance(e[2], int) and e[2] >= 200]
    last = max(when, default=-1)
    dumped = max((n for n, e in enumerate(rep["events"]) if e[1] == "net_send" or e[1] == "http"), default=-1) if got else -1
    if not trusted and max(last, dumped) >= 0:
        if got and any(n < dumped for n, e in enumerate(rep["events"]) if e[1] == "read" and decoys.get(str(e[2]).lower(), ("",))[0].startswith("secret:")):
            case.add("STEAL_SEND", ", ".join(sorted(got)))
        docs = {str(e[2]).lower() for n, e in enumerate(rep["events"]) if e[1] == "read" and n < last and decoys.get(str(e[2]).lower(), ("",))[0] == "user"}
        if len(docs) >= 3:
            case.add("DOC_SEND", ", ".join(sorted(map(os.path.basename, docs))[:3]))
        if any(n < last for n, e in enumerate(rep["events"]) if e[1] == "screenshot"):
            case.add("SCREEN")
    for p in texts("leak") if not backup else ():
        case.add("LEAK" if decoys.get(p.lower(), ("",))[0].startswith("secret:") else "LEAK_DOC", p)
    for p in texts("write_open") + texts("delete"):
        if re.search(r"\\windows\\(?:system32|sysnative|syswow64)\\drivers\\etc\\hosts(?:::\$data)?$", p, re.I):
            case.add("HOSTS", p)
    for x in texts("moniker"):
        if x.lower().startswith("elevation:"):             # обычный установщик тоже так спрашивает разрешение; без вопроса права дают только эти части Windows
            if re.search(r"3e5fc7f9-9a51-4367-9063-a120244fbec7|d2e7041b-2927-42fb-8e9f-7ce93b6dc937|17cca47d-dae5-4e4a-ac42-cc54e28f334a|e9495b87-d950-4ab5-87a5-ff6d70bf3e90", x, re.I):
                case.add("UAC_SKIP", x)
        elif re.match(r"\s*(?:script:|soap:|https?://\S+\.(?:sct|wsc|hta)|winmgmts:.*win32_process)", x, re.I):
            case.add("LOL_RUN", x)
    if "планировщик заданий" in texts("com"):
        case.add("TASK_COM")
    # чужие программы. Своя же копия не в счёт: так браузеры изолируют вкладки
    own = {name.lower(), re.sub(r"[^\w.\-()\[\] ]", "_", name).lower()}
    win = os.environ.get("SystemRoot", "C:\\Windows")
    if not trusted and (own & KNOWN or any(os.path.isfile(os.path.join(win, d, os.path.basename(name))) for d in ("", "System32", "SysWOW64", r"Microsoft.NET\Framework\v4.0.30319"))):
        own = set()                                        # назвалась системной программой: внедрение в настоящую — не «своя копия»
    wrote = {x.lower() for x in texts("remote_write")} - own
    ran = {x.lower() for x in texts("remote_thread") + texts("remote_context")} - own
    if wrote & ran:
        case.add("INJECT", ", ".join(sorted(wrote & ran)))
    elif wrote or ran:
        case.add("INJECT_TRY", ", ".join(sorted(wrote | ran)))
    for x in by["patch_dll"]:
        dll, f = (x + ["", ""])[:2]
        case.add("BLIND" if str(dll).lower() == "amsi.dll" or str(f).startswith(("Etw", "NtTrace")) else "PATCH", f"{dll}: {f}")
    for x in texts("kill_process"):
        case.add("AV_KILL" if AV_RE.match(x) else "KILL", x)
    for x in by["reg_set"]:
        if len(x) == 3:
            judge_registry(case, *map(str, x))
    # диск: копии себя, маскировка, автозагрузка
    for p, (_, head, h, _) in new.items():
        if h == sha:
            case.add("SELF_COPY", p)
        if "\\start menu\\programs\\startup\\" in p and not p.endswith("desktop.ini"):
            case.add("AUTORUN" if p.endswith(".lnk") else "AUTORUN_ODD", p)
        if head[:2] == b"MZ" and hunter.masquerade_signals(os.path.basename(p), p):
            case.add("MASQ", p)
    # запуски
    loaded = {os.path.normcase(p) for p in texts("download", 1)}
    for x in by["run"]:
        exe, line = (list(map(str, x)) + ["", ""])[:2]
        cmd = line or exe
        case.runs.append(cmd)
        judge_command(case, cmd)
        target = os.path.normcase(exe or hunter.exe_from_command(cmd) or "")
        low = os.path.normcase(cmd)
        if target in loaded or any(p and p in low for p in loaded):       # запуск бывает и через rundll32 или powershell
            case.add("LOADER", target)
        elif target in new and "temp\\" in target and not trusted and new[target][2] != sha:
            case.add("TEMP_RUN" if setup else "HIDDEN_RUN", target)       # распакованное установщиком проверяется отдельно
        elif not trusted and hunter.base_name(target) in ("rundll32", "regsvr32", "wscript", "cscript", "mshta"):
            for p in new:                                  # выложила библиотеку или скрипт и запустила через программу Windows
                if "temp\\" in p and p in low and p.endswith((".dll", *SCRIPTS)):
                    case.add("TEMP_RUN" if setup else "HIDDEN_RUN", p)
    for x in by["service_new"]:
        exe = str((x + ["", ""])[1])
        if x[-1] in (1, 2):
            case.add("DRIVER", exe)
        else:
            case.add("AUTORUN_ODD" if ODD_RE.search(exe) else "SERVICE", exe)
            judge_command(case, exe)
    for x in texts("service_path"):                        # подменить программу у чужой службы — то же, что создать свою
        case.add("AUTORUN_ODD" if ODD_RE.search(x) else "SERVICE", x)
    if by["direct"]:
        case.add("DIRECT", ", ".join(texts("direct")[:3]))
    for x in texts("service_ctl") + texts("service_cfg"):
        if x.lower() in ("windefend", "wdnissvc", "sense", "wscsvc", "mpssvc"):
            case.add("AV_KILL", x)
    for k, code in (("raw_disk", "DISK_RAW"), ("load_driver", "DRIVER")):
        for x in texts(k):
            case.add(code, x)
    if by["critical"]:
        case.add("CRITICAL")
    # слежка и уловки
    if by["typed"]:
        case.add("TYPED", ", ".join(texts("typed")[:3]))
    had, met = {}, set()                                   # по порядку: свой адрес вор потом тоже прочтёт из буфера
    for e in rep["events"]:
        x = str(e[2]).strip() if e[1] in ("clip_get", "clip_set") and len(e) > 2 else ""
        k = coin(x)
        if k and e[1] == "clip_get":
            had[k] = x
            met.add(x)
        elif k in had and x not in met:
            case.add("CLIP_SWAP", f"{had[k][:8]}… → {x[:8]}…")
    hook = any(x and x[0] == 13 for x in by["hook"])
    if (hook or rep["repeats"].get("keys", 0) > 100) and by["net_send"]:
        case.add("KEYLOG")
    elif hook:
        case.add("HOOK")
    longest = max([x[0] for x in by["sleep"] if x and isinstance(x[0], int)] or [0])
    if longest >= 600:
        case.add("LONG_SLEEP", f"{longest // 60} мин")
    if any(re.search(r"systeminformation|disk\\enum|vbox|virtualbox|vmware", " ".join(map(str, x)), re.I) for x in by["reg_probe"]):
        case.add("VM_CHECK")
    for k in ("http", "net", "dns", "socket"):
        for x in by[k]:
            s = " ".join(map(str, x))
            if s not in case.net and len(case.net) < 40:
                case.net.append(s)
            for code, e in hunter.cmd_signals(s):
                case.add(code, e)
    for _, data in mem:
        yara_hits(case, data, name, "YARA_MEM", trusted)
        kit_hits(case, data, trusted)
    return new


def judge_registry(case, key, val, data):
    k, v, what = key.lower().rstrip("\\"), val.lower(), f"{val} = {data}"[:200]
    if re.search(r"\\currentversion\\(?:run|runonce|policies\\explorer\\run)$", k):
        case.add("AUTORUN_ODD" if ODD_RE.search(data) else "AUTORUN", what)
        for code, ev in hunter.launcher_signals(data)[0]:
            case.add(code, ev)
        for code, ev in rules.signals(plain(data)):
            case.add(code, ev)
        return
    code = rules.registry_code(k, v, data)
    if code == "COM_HIJACK" and not (re.search(r"current_user|\\registry\\user\\|hkey_users", k) if k.endswith("\\treatas") else ODD_RE.search(data)):
        return
    if code:
        case.add(code, f"{key[-60:]}: {what}")


# ------------------------------------------------------------------ вывод

PERMS = {"READ_SMS": "читать SMS", "RECEIVE_SMS": "получать SMS", "SEND_SMS": "отправлять SMS", "READ_CALL_LOG": "журнал звонков",
         "READ_CONTACTS": "контакты", "RECORD_AUDIO": "микрофон", "CAMERA": "камера", "ACCESS_FINE_LOCATION": "точное местоположение",
         "ACCESS_BACKGROUND_LOCATION": "местоположение в фоне", "MANAGE_EXTERNAL_STORAGE": "все файлы", "SYSTEM_ALERT_WINDOW": "окна поверх других приложений",
         "REQUEST_INSTALL_PACKAGES": "установка других приложений", "QUERY_ALL_PACKAGES": "список всех приложений"}


def android(case, r, emit):
    """Что говорит о приложении его паспорт. Запустить его здесь негде: полигон — это Windows."""
    case.android = True
    short = {str(p).rsplit(".", 1)[-1] for p in r.get("perms", []) if str(p).startswith("android.permission.")}
    guard = {str(p).rsplit(".", 1)[-1] for p in r.get("guards", [])}
    emit("Это приложение для Android. Полигон запускает только программы Windows, поэтому его не запускаю, а разбираю, как оно устроено.")
    emit(f"Имя: {r.get('pkg') or 'не указано'}")
    ask = [t for p, t in PERMS.items() if p in short]
    a11y, admin = "BIND_ACCESSIBILITY_SERVICE" in guard, "BIND_DEVICE_ADMIN" in guard
    ask += ["управление экраном (специальные возможности)"] * a11y + ["чтение чужих уведомлений"] * ("BIND_NOTIFICATION_LISTENER_SERVICE" in guard) \
        + ["права администратора телефона"] * admin
    emit("Может попросить: " + (", ".join(ask) if ask else "ничего опасного"))
    emit("Подпись разработчика есть, но чья она, сказать нельзя: в Android её делает сам автор." if r.get("signed") else
         "Подписи разработчика нет: телефон такое приложение не установит.")
    if r.get("debug"):
        emit("Это отладочная сборка: для своего приложения нормально, а чужое в таком виде ставить не стоит.")
    sms = short & {"READ_SMS", "RECEIVE_SMS"}
    if a11y and sms:
        case.add("APK_BANKER")
    if a11y and {"SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"} <= short:
        case.add("APK_OVERLAY")
    if admin and sms:
        case.add("APK_ADMIN")
    if r.get("inner") and "REQUEST_INSTALL_PACKAGES" in short:
        case.add("APK_DROP", ", ".join(map(str, r["inner"][:3])))
    if not r.get("icon") and (a11y or sms):
        case.add("APK_HIDDEN")


MISSED = {"static": "скрипт только прочитан: до конца на поддельном ПК он не выполнился", "part": "часть содержимого осталась непроверенной",
          "none": "часть программ на поддельном ПК не заработала"}


class Coverage(list):
    """Насколько файл просмотрен (full, part, static, none) и что именно осталось непросмотренным — словами."""

    def __init__(self, *a):
        super().__init__(*a)
        self.why = []

    def miss(self, kind, why):
        self.append(kind)
        if why not in self.why:
            self.why.append(why)


def conclude(case, cov, emit, sec):
    level, score = case.verdict()
    missed = list(cov.why) if isinstance(cov, Coverage) else [MISSED[k] for k in MISSED if k in cov]
    if case.android and not case.runs:
        missed.insert(0, "приложение для Android прочитано, но не запускалось")
    order = {"decisive": 0, "core": 1, "mod": 2, "neg": 3}
    acts = sorted(case.acts, key=lambda c: (order[case.info(c)[1]], -case.info(c)[0]))
    rows = [{"code": c, "kind": case.info(c)[1], "text": case.info(c)[3], "why": case.acts[c], "attack": case.info(c)[4]} for c in acts]
    shown = [r for r in rows if r["kind"] != "neg" and r["code"] != "UNSIGNED"]
    emit("\nЧто увидел:")
    for r in shown:
        emit({"decisive": "  ✗ ", "core": "  ! "}.get(r["kind"], "  · ") + r["text"] + (f" ({'; '.join(r['why'][:2])})" if r["why"] else ""))
    if not shown:
        emit("  ничего плохого")
    if case.net:
        emit("Пыталась выйти в интернет: " + ", ".join(case.net[:5]))
    if level == "threat":
        out = 1, ["threat", "Опасно"]
    elif level == "suspicious":
        out = 2, ["suspicious", "Подозрительно"]
    elif not cov or set(cov) == {"none"}:
        out = 5, ["unknown", "Не удалось проверить"]
        emit("\nНа поддельном ПК файл не заработал, поэтому о нём ничего не известно. Проверь его другими сканерами.")
    else:
        out = 0, ["clean", "Плохого не увидел (не запускал)" if case.android and not case.runs else "Плохого не увидел"]
        if missed:
            emit("\nЧего не досмотрел:\n" + "\n".join("  · " + x for x in missed))
        emit("\nВ том, что посмотрел, плохого не увидел. Это не значит, что файл безопасен." if missed else
             "\nПлохого не увидел. Это не обещание, что файл безопасен: хитрый вирус может понять, что за ним смотрят, и притихнуть.")
    return *out, {"acts": rows, "net": case.net, "runs": case.runs[:20], "coverage": list(cov), "missed": missed, "score": score, "sec": round(sec, 1), "notes": case.notes}
