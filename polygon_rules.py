"""Правила «Полигона» для команд и реестра. Только узнаёт приёмы по тексту, сам ничего не выполняет.

Приёмы сверены с открытым каталогом Atomic Red Team (MIT). Правило попадает сюда, если обычным программам такое незачем:
просто «посмотреть имя компьютера» или «список программ» здесь нет, этим занимаются все.
"""
import re


def _r(s):
    return re.compile(s, re.I)


G = r"[^\n]{0,160}"
RULES = [
    ("STEAL_ONE", _r(rf"(?:copy(?:-item)?|get-content|compress-archive|readallbytes|robocopy|esentutl|tar)\W{G}(?:\\user data\\[^\n\"']{{0,60}}\b(?:login data|web data|cookies)\b|\\local state\b|\\logins\.json|\\key[34]\.db|\\wallet\.dat|\\tdata\b|\.kdbx\b)")),
    ("CRED_DUMP", _r(rf"rdrleakdiag(?:\.exe)?\W{G}/fullmemdmp|createdump(?:\.exe)?\W{G}\blsass")),
    ("BACKUP_KILL", _r(rf"diskshadow\b{G}delete\s+shadows|^\s*delete\s+shadows\s+(?:all|volume|oldest)")),
    ("CRED_DUMP", _r(rf"comsvcs(?:\.dll)?\W{G}(?:minidump|#\+?24)")),
    ("CRED_DUMP", _r(rf"procdump\w*(?:\.exe)?\b{G}\blsass|\blsass\.(?:exe|dmp)\b{G}(?:minidump|\.dmp)")),
    ("CRED_DUMP", _r(r"\breg(?:\.exe)?\s+(?:save|export)\s+\"?(?:hklm|hkey_local_machine)\\(?:sam|security)\b")),
    ("CRED_DUMP", _r(rf"ntdsutil\b{G}\bifm\b|\bntds\.dit\b{G}(?:copy|shadow)|(?:copy|esentutl)\b{G}\\(?:ntds\.dit|config\\sam)\b")),
    ("CRED_DUMP", _r(r"sekurlsa::|lsadump::|invoke-mimikatz|kerberos::ptt")),
    ("BLIND", _r(r"amsiinitfailed|amsiutils\b|amsiscanbuffer")),
    ("AV_OFF", _r(rf"mpcmdrun(?:\.exe)?\W{G}-removedefinitions")),
    ("AV_OFF", _r(rf"(?:uninstall|remove)-windowsfeature{G}windows-defender|/disable-feature{G}windows-defender")),
    ("AV_OFF", _r(r"\breg(?:\.exe)?\s+delete\s+\"?(?:hklm|hkey_local_machine)\\software\\(?:policies\\)?microsoft\\(?:windows defender|amsi\\providers)")),
    ("AV_KILL", _r(rf"(?:\bsc(?:\.exe)?\s+(?:stop|delete|config)|\bnet1?(?:\.exe)?\s+stop|stop-service|set-service){G}\b(?:windefend|wdnissvc|sense|wscsvc|sysmon(?:64)?|sophos\w*|mcshield|savservice|ekrn|avp|csfalconservice)\b")),
    ("AV_KILL", _r(r"fltmc(?:\.exe)?\s+unload\s+(?:sysmondrv|wdfilter)|sysmon(?:64)?(?:\.exe)?\s+-u\b")),
    ("LOG_WIPE", _r(r"wevtutil(?:\.exe)?\s+(?:cl|clear-log)\s|\bclear-eventlog\b|remove-eventlog\b|auditpol(?:\.exe)?\s+/(?:clear|remove)")),
    ("LOG_WIPE", _r(rf"wevtutil(?:\.exe)?\s+(?:sl|set-log)\s{G}/e:false|(?:\bsc(?:\.exe)?\s+(?:stop|config)|\bnet1?(?:\.exe)?\s+stop|stop-service){G}\beventlog\b|fsutil(?:\.exe)?\s+usn\s+deletejournal")),
    ("FW_OFF", _r(rf"netsh(?:\.exe)?\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(?:mode=)?disable)|set-netfirewallprofile{G}-enabled\s+(?:\$?false|0)")),
    ("NEW_ADMIN", _r(rf"net1?(?:\.exe)?\s+localgroup\s+\"?(?:administrators|администраторы|remote desktop users)\"?\s{G}/add|add-localgroupmember{G}administrators")),
    ("WMI_SUB", _r(rf"(?:commandlineeventconsumer|activescripteventconsumer|__eventfilter|__filtertoconsumerbinding){G}(?:create|new|set-wmiinstance|new-ciminstance|put)|(?:new-ciminstance|set-wmiinstance){G}(?:eventconsumer|__eventfilter|__filtertoconsumer)|wmic\b{G}(?:eventconsumer|__eventfilter){G}create")),
    ("UAC_SKIP", _r(r"\\(?:ms-settings|mscfile|exefile|appx82a6gwre4fdg3bt635tn5ctqjf8msdd2)\\shell\\(?:open|runas)\\command|\\\\?windows \\system32|cmstp(?:\.exe)?\W[^\n]{0,60}/au\b")),
    ("UAC_SKIP", _r(rf"\\folder\\shell\\open\\command{G}delegateexecute")),
    ("LOL_LOAD", _r(rf"mpcmdrun(?:\.exe)?\W{G}-downloadfile|certutil(?:\.exe)?\W{G}(?:-|/)(?:verifyctl|urlcache|url)\b{G}https?:|\b(?:imewdbld|desktopimgdownldr|certoc|cmdl32|configsecuritypolicy|presentationhost)(?:\.exe)?\W{G}https?:|\bfinger(?:\.exe)?\s+\S+@\S+")),
    ("LOL_LOAD", _r(rf"\b(?:hh|installutil|msbuild|ieexec|xwizard|squirrel|odbcconf)(?:\.exe)?\"?\s{G}https?://|msiexec(?:\.exe)?\W{G}/(?:q\w*|i|package){G}https?://(?!(?:[\w\-]+\.)*(?:microsoft|visualstudio)\.com(?:[:/\s\"']|$))")),
    ("INJECT_TRY", _r(rf"mavinject(?:32|64)?(?:\.exe)?\W{G}/injectrunning")),
    ("LOGON", _r(rf"(?:copy|move|mklink|takeown){G}\\(?:sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe")),
    ("WRECK", _r(rf"icacls(?:\.exe)?\W{G}/grant\W{{1,3}}everyone:f{G}/t\b{G}/c\b|\bcipher(?:\.exe)?\s+/w:")),
    ("ROOT_CERT", _r(rf"certutil(?:\.exe)?\W{G}[-/]addstore\W{G}\b(?:root|authroot)\b|certmgr(?:\.exe)?\W{G}[-/]add\b{G}\broot\b|import-certificate{G}[\\/](?:auth)?root\b")),
    ("HIDE_USER", _r(r"winlogon\\specialaccounts\\userlist[^\n]{0,120}(?:/d\s+\"?|-value\s+[\"']?)(?:0x)?0+(?![\dx])")),
    ("SAFE_MODE", _r(rf"bcdedit(?:\.exe)?\W{G}\bsafeboot\s+(?:minimal|network)|\breg(?:\.exe)?\s+(?:add|delete|copy)\s+\"?(?:hklm|hkey_local_machine)\\system\\\w+\\control\\safeboot")),
    ("BOOT_FIX", _r(r"reagentc(?:\.exe)?\"?\s+/disable\b")),
    ("TUNNEL", _r(rf"\bngrok(?:\.exe)?\"?\s+(?:tcp|http|start|config\s+add-authtoken)\b|cloudflared(?:\.exe)?\"?\s+tunnel\b|\b(?:plink|ssh)(?:\.exe)?\"?\s(?:{G}\s)?(?-i:-R)\s*\S*\d+:|portproxy\s+add\s+v4tov4{G}listenport")),
    ("REMOTE", _r(r"\b(?:ncat|nc|nc64|netcat)(?:\.exe)?\"?\s(?:[^\n]{0,80}\s)?(?:-e|-c|--exec|--sh-exec)\s+\S*(?:cmd|powershell|bash|\bsh)\b")),
    ("TUNNEL", _r(rf"anydesk(?:\.exe)?\W{G}--(?:set-password|silent)|\brustdesk(?:\.exe)?\W{G}--password|\bmsiexec(?={G}\s/q){G}(?:screenconnect|connectwise|atera|simplehelp|meshagent|netsupport)")),
    ("BROWSER_SPY", _r(rf"(?:chrome|msedge|brave|opera)(?:\.exe)?\W{G}(?:--remote-debugging-port{G}\\user data\b|\\user data\b{G}--remote-debugging-port|--load-extension=\W{{0,3}}(?:[a-z]:\\users\\\S{{0,80}}\\(?:appdata|temp)|%\w+%|\$env:))")),
    ("UPLOAD", _r(rf"\bcurl(?:\.exe)?\b(?={G}\s(?:(?-i:-F|-T)|--form\s|--upload-file\s|(?:--data(?:-binary|-raw)?|-d)\s+\W{{0,2}}@)){G}(?:api\.telegram\.org|discord(?:app)?\.com/api/webhooks|transfer\.sh|file\.io|gofile\.io|catbox\.moe|0x0\.st|anonfiles|bashupload|temp\.sh|https?://(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d+\.\d+\.\d+\.\d+)")),
    ("UPLOAD", _r(rf"(?:api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks/){G}(?:\s(?-i:-F)|--form\s|-infile\b|-form\b|senddocument)|send-mailmessage{G}-attachments?\b{G}(?:smtp\.gmail|smtp\.mail|smtp\.yandex)|\brclone(?:\.exe)?\W{G}(?:copy|sync|move){G}(?:mega|pcloud):")),
    ("TRACES", _r(rf"(?:del|erase|remove-item|rm|clear-content)\W{G}consolehost_history\.txt|set-psreadlineoption{G}savenothing|\breg(?:\.exe)?\s+delete\W{G}\\explorer\\runmru")),
    ("WIFI", _r(rf"netsh(?:\.exe)?\s+wlan\s+(?:show\s+profiles?{G}key\s*=\s*clear|export\s+profile{G}key\s*=\s*clear)")),
    ("LOL_RUN", _r(rf"\brundll32(?:\.exe)?\W{G}(?:javascript:|vbscript:|\.(?:png|jpe?g|gif|txt|dat|tmp|log)\"?[,\s]+[#\w])|\b(?:regasm|regsvcs|installutil|msbuild|odbcconf|cmstp|pcalua)(?:\.exe)?\"?\s{G}(?:%temp%|%appdata%|%public%|\\appdata\\(?:local\\temp|roaming)\\|\\users\\public\\)")),
    ("LOL_RUN", _r(rf"\bcontrol(?:\.exe)?\"?\s+\"?(?:%temp%|%appdata%|%public%|[a-z]:\\users\\\S{{1,60}}\\appdata|[a-z]:\\users\\public)\S{{0,120}}\.(?:cpl|dll|inf|dat|png|txt)\b")),
    ("LOL_RUN", _r(rf"syncappvpublishingserver(?:\.(?:exe|vbs))?\W{G};|\bwmic(?:\.exe)?\W{G}/format:\W{{0,2}}https?:|msxsl(?:\.exe)?\W{G}https?:|\bcertutil(?:\.exe)?\W{G}[-/]decode(?:hex)?\b{G}\.(?:exe|dll|scr|bat|ps1|vbs)\b|\bmshta(?:\.exe)?\W{G}(?:javascript|vbscript):{G}(?:powershell|wscript\.shell)|\bmshta(?:\.exe)?\"?\s+\"?https?://|\bexpand(?:\.exe)?\s(?:{G}\s)?\\\\\w[\w.\-]+\\\S+\.\w")),
    ("CRED_DUMP", _r(rf"\b(?:get-process|gps)\s+(?:-name\s+)?\W{{0,2}}lsass\b|\blazagne(?:\.exe)?\b|vaultcmd(?:\.exe)?\W{G}/listcreds")),
    ("AV_KILL", _r(rf"\b(?:stop-process|taskkill(?:\.exe)?)\b{G}\b(?:msmpeng|mssense|avp(?:ui)?|avast(?:ui|svc)|ekrn|egui|mbamservice|bdagent|dwservice)\b|\bget-process\b{G}\b(?:msmpeng|mssense|avp(?:ui)?|avast(?:ui|svc)|ekrn|egui|mbamservice|bdagent|dwservice)\b{G}(?:\bkill\b|stop-process)")),
    ("SELF_COPY", _r(rf"(?:copy(?:-item)?|move(?:-item)?|createshortcut|out-file|set-content|>)\W{G}\\start menu\\programs\\startup\\")),
]


# то, что видно только по скрипту целиком: нужно сразу несколько частей → (код, что показать, [все эти части])
WHOLE = [(c, n, [_r(x) for x in xs]) for c, n, xs in (
    ("REMOTE", "обратное соединение", (r"net\.sockets\.tcpclient", r"getstream\(", r"\biex\b|invoke-expression|(?<![\w$.\-])cmd(?:\.exe)?[\"']?\s*(?:/c|/k|\)|,)|filename\s*=\s*[\"'](?:cmd|powershell)|scriptblock\]?::create")),
    ("SHELLCODE", "машинный код в скрипте", (r"virtualalloc|ntallocatevirtualmemory", r"createthread|createremotethread|queueuserapc|callwindowproc|getdelegateforfunctionpointer|enumsystemlocales", r"marshal\]?::copy|rtlmovememory|writeprocessmemory|dllimport|declare\s")),
    ("SHELLCODE", "программа собрана в памяти", (r"(?:assembly\]?::|\bassembly\.|currentdomain\.)load\s*\(", r"frombase64string|downloaddata|gzipstream|deflatestream", r"\.invoke\(|entrypoint|createinstance")),
    ("KEYLOG", "опрос клавиш в скрипте", (r"getasynckeystate|setwindowshookex", r"send-mailmessage|smtpclient|webhooks/|api\.telegram|uploadstring|uploadfile|invoke-(?:webrequest|restmethod)")),
    ("KEYLOG", "опрос клавиш в скрипте", (r"getasynckeystate", r"tounicode|mapvirtualkey|getkeyboardstate", r"out-file|add-content|appendalltext|streamwriter")),
    ("SCREEN", "снимок экрана в скрипте", (r"copyfromscreen", r"send-mailmessage|smtpclient|webhooks/|api\.telegram|uploadfile|uploaddata|uploadstring|net\.sockets|invoke-(?:webrequest|restmethod)[^\n]{0,200}(?:-infile|-body|-form)\b")),
)]


def whole(text):
    text = re.sub(r"(?m)^[ \t]*(?:#|//|'|rem\b)[^\n]*$", "", text[:12 << 20], flags=re.I)      # примечания убираем до обрезки: ими любят отодвигать главное
    out, text = [], text if len(text) <= 5 << 20 else text[:4 << 20] + "\n" + text[-(1 << 20):]
    for code, name, parts in WHOLE:
        if all(rx.search(text) for rx in parts):
            out.append((code, name))
    return out


def signals(cmd):
    out = []
    for code, rx in RULES:
        m = rx.search(cmd)
        if m:
            out.append((code, m.group(0)[:160]))
    return out


REG_ADD = _r(r"\breg(?:\.exe)?\"?\s+add\s+(?:\"([^\"\n]{4,400})\"|(\S{4,400}))((?:\"(?:\\\"|[^\"\n]){0,600}\"|[^\n&|\"]){0,800})")
PS_SET = _r(r"\b(?:new-itemproperty|set-itemproperty|sp)\b((?:\"[^\"\n]{0,600}\"|'[^'\n]{0,600}'|[^\n|;\"']){4,800})")
WSH_SET = _r(r"\.regwrite\s*\(?\s*\"([^\"\n]{4,400})\"\s*,\s*\"?([^\"\n,)]{0,400})")
SHORT = {"hklm": "HKEY_LOCAL_MACHINE", "hkcu": "HKEY_CURRENT_USER", "hkcr": "HKEY_CLASSES_ROOT", "hku": "HKEY_USERS"}


def _opt(text, name):
    m = re.search(rf"(?:^|\s)[/-]{name}[\s:]+(?:\"((?:\\\"|[^\"\n]){{0,600}})\"|'([^'\n]{{0,600}})'|([^\s\"']\S{{0,400}}))", text, re.I)
    return next((g for g in m.groups() if g is not None), "") if m else ""


def _key(k):
    k = re.sub(r"^(?:microsoft\.powershell\.core\\)?registry::", "", k.strip().strip("\"'"), flags=re.I).replace("/", "\\")
    k = re.sub(r"\\{2,}", r"\\", k)
    m = re.match(r"(hklm|hkcu|hkcr|hku)(?::\\*|\\+)", k, re.I)
    return SHORT[m.group(1).lower()] + "\\" + k[m.end():] if m else k


def registry(cmd):
    """Записи в реестр, которые делает команда: reg add, PowerShell, RegWrite → [(ключ, имя, значение)]"""
    out = []
    for m in list(REG_ADD.finditer(cmd))[:20]:
        rest = m.group(3)
        out.append((_key(m.group(1) or m.group(2)), _opt(rest, "v"), _opt(rest, "d")))
    for m in list(PS_SET.finditer(cmd))[:20]:
        path, name, value, free = "", None, None, []
        words = [next((g for g in w if g), "") for w in re.findall(r"\"([^\"\n]*)\"|'([^'\n]*)'|([^\s\"']+)", m.group(1))][:40]
        i = 0
        while i < len(words):                              # параметры бывают и по именам, и просто по порядку: путь, имя, значение
            o, nxt = words[i].lower(), words[i + 1] if i + 1 < len(words) else ""
            if o in ("-path", "-literalpath", "-lp"):
                path, i = nxt, i + 1
            elif re.fullmatch(r"-n(?:a|am|ame)?", o):
                name, i = nxt, i + 1
            elif re.fullmatch(r"-v(?:al|alu|alue)?", o):
                value, i = nxt, i + 1
            elif re.fullmatch(r"-(?:propertytype|type|erroraction|ea|warningaction|filter|include|exclude|credential)", o):
                i += 1
            elif not re.match(r"-[a-z]", o):
                free.append(words[i])
            i += 1
        path = path or (free.pop(0) if free else "")
        name = name if name is not None else (free.pop(0) if free else "")
        value = value if value is not None else (free.pop(0) if free else "")
        if re.match(r"hk(?:lm|cu|cr|u|ey_)|registry::|microsoft\.powershell", path, re.I):
            out.append((_key(path), name, value))
    for m in list(WSH_SET.finditer(cmd))[:20]:
        key, _, name = _key(m.group(1)).rpartition("\\")
        out.append((key, name, m.group(2).replace("\\\\", "\\")))
    return out


ON = _r(r"^(?:0x)?0*1\b|^0x0*1$|^2$")
OFF = _r(r"^(?:0x)?0+$")
# (ключ, имя значения, какое значение опасно, код)
AV_NAMES = r"(?:^|[\\/\s\"._-])(?:windows defender|msmpeng|mssense|wdfilter|avp(?:ui)?|avast\w*|avgui|eset|ekrn|kaspersky(?: lab)?|malwarebytes|mbam\w*|drweb|bitdefender|bdagent)(?=$|[\\/\s\"._-])"
REG = [(_r(k), _r(v), d, c) for k, v, d, c in (
    (r"\\winlogon$", r"^(?:shell|userinit|taskman|gpextensions)$", None, "LOGON"),
    (r"\\winlogon\\notify\\", r"dllname", None, "LOGON"),
    (r"image file execution options\\", r"^debugger$", None, "LOGON"),
    (r"silentprocessexit\\", r"^monitorprocess$", None, "LOGON"),
    (r"\\currentversion\\windows$", r"^(?:appinit_dlls|load|run)$", r"\S", "LOGON"),
    (r"\\session manager\\appcertdlls$", r".", r"\S", "LOGON"),
    (r"\\session manager$", r"^bootexecute$", r"^(?!autocheck autochk (?:/q )?\*\s*$)\S", "LOGON"),
    (r"^(?:hkey_current_user|hkey_users\\.*|.*\\users?\\.*)\\?environment$", r"^userinitmprlogonscript$", r"\S", "LOGON"),
    (r"\\microsoft\\command processor$", r"^autorun$", r"\S", "LOGON"),
    (r"\\control\\lsa(?:\\osconfig)?$", r"^(?:security|authentication|notification) packages$", None, "LOGON"),
    (r"\\control\\print\\(?:monitors|environments)\\", r"^driver$", r"^(?!(?:localspl|tcpmon|usbmon|appmon|wsdmon|fxsmon)\w*\.dll$)\S", "LOGON"),
    (r"\\active setup\\installed components\\", r"^stubpath$", r"\\(?:appdata|temp|public|programdata)\\|powershell|mshta|wscript|cscript", "LOGON"),
    (r"\\control panel\\desktop$", r"^scrnsave\.exe$", r"\\(?:appdata|temp|public|programdata|users)\\", "LOGON"),
    (r"\\microsoft\\netsh$", r"", r"^(?!(?:(?:[a-z]:\\windows|%systemroot%|%windir%)\\system32\\)?[\w.\-]+$).*\.dll$", "LOGON"),
    (r"\\w32time\\timeproviders\\", r"^dllname$", r"^(?!.*\\(?:w32time|vmictimeprovider)\.dll$)\S", "LOGON"),
    (r"\\services\\ntds$", r"^(?:lsadbextpt|directoryserviceextpt)$", r"\S", "LOGON"),
    (r"\\(?:system|enterprise)certificates\\(?:root|authroot)\\certificates\\", r"^blob$", None, "ROOT_CERT"),
    (r"\\internet settings$", r"^autoconfigurl$", r"^\s*(?!(?:https?://)?(?:127(?:\.\d{1,3}){3}|localhost|\[::1\])(?:[:/]|$))\S", "PROXY"),
    (r"\\internet settings$", r"^proxyserver$", r"(?:^|;)\s*(?!(?:\w+=)?(?:\w+://)?(?:127(?:\.\d{1,3}){3}|localhost|\[?::1\]?)(?:[:/;]|\s*$))[^\s;]", "PROXY"),
    (r"\\winlogon\\specialaccounts\\userlist$", r"\S", OFF.pattern, "HIDE_USER"),
    (r"\\(?:chrome|edge|brave)\\extensioninstallforcelist$", r"", r"\S", "BROWSER_SPY"),
    (r"\\scriptblocklogging$|\\modulelogging$", r"^enable", OFF.pattern, "LOCKS"),
    (r"\\policies\\microsoft\\windows\\system$", r"^enablesmartscreen$", OFF.pattern, "LOCKS"),
    (r"\\currentversion\\explorer$", r"^smartscreenenabled$", r"^off$", "LOCKS"),
    (r"\\safer\\codeidentifiers\\0\\paths\\", r"^itemdata$", AV_NAMES, "AV_KILL"),
    (r"\\explorer\\disallowrun$", r"\S", AV_NAMES, "AV_KILL"),
    (r"\\control\\safeboot\\(?:minimal|network)\\", r"", None, "SAFE_MODE"),
    (r"\\session manager$", r"^pendingfilerenameoperations$", AV_NAMES, "AV_KILL"),
    (r"\\systemrestore$", r"^disable(?:sr|config)$", ON.pattern, "BOOT_FIX"),
    (r"windows defender", r"^disable", r"^(?!(?:0x)?0+$)", "AV_OFF"),
    (r"windows defender.*\\exclusions", r"", None, "AV_OFF"),
    (r"windows defender\\features$", r"^tamperprotection$", r"^(?:0x)?0*[04]$", "AV_OFF"),
    (r"\\services\\(?:windefend|wdfilter|wdnissvc|wdboot|sense|securityhealthservice)$", r"^start$", r"^(?:0x)?0*4$", "AV_OFF"),
    (r"\\policies\\system$", r"^(?:enablelua|consentpromptbehavioradmin|promptonsecuredesktop)$", OFF.pattern, "LOCKS"),
    (r"\\policies\\(?:system|explorer)$", r"^(?:disabletaskmgr|disableregistrytools|disablecmd|nocontrolpanel)$", ON.pattern, "LOCKS"),
    (r"\\control\\lsa$", r"^runasppl(?:boot)?$", OFF.pattern, "LOCKS"),
    (r"\\control\\lsa$", r"^disablerestrictedadmin$", OFF.pattern, "LOCKS"),
    (r"\\securityproviders\\wdigest$", r"^uselogoncredential$", ON.pattern, "CRED_DUMP"),
    (r"\\firewallpolicy\\\w+$|\\windowsfirewall\\\w+profile$", r"^enablefirewall$", OFF.pattern, "FW_OFF"),
    (r"\\services\\eventlog$", r"^start$", r"^(?:0x)?0*4$", "LOG_WIPE"),
    (r"\\(?:ms-settings|mscfile|exefile|appx82a6gwre4fdg3bt635tn5ctqjf8msdd2)\\shell\\(?:open|runas)\\command$", r"", None, "UAC_SKIP"),
    (r"\\office\\[\d.]+\\\w+\\security$", r"^(?:vbawarnings|accessvbom)$", r"^(?:0x)?0*1$", "LOCKS"),
    (r"\\clsid\\\{[0-9a-f\-]+\}\\(?:inprocserver32|localserver32)$|\\clsid\\\{[0-9a-f\-]+\}\\treatas$", r"^(?:\(?default\)?|)$", r"\S", "COM_HIJACK"),
)]


def registry_code(k, v, data):
    data = str(data).strip()
    for rk, rv, rd, code in REG:
        if rk.search(k) and rv.search(v) and (rd is None or re.search(rd, data, re.I)):
            return code
    return ""
