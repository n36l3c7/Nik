"""Static analysis of a Windows script: HTA, VBScript, JScript, WSF, scriptlets, PowerShell, batch.

A script is its own source: what it will do is written in it, under layers of string arithmetic. This module reads
it the way an analyst does, and gives what an analyst writes down:

- **what the file is** (``kind``): an HTML Application, a script file, an encoded script (``.vbe``, ``.jse``), a
  Windows Script File, a scriptlet, PowerShell, a batch file; an HTA appended to another file is found too;
- **what an HTA says of itself**: the attributes of ``<hta:application>`` that hide its window;
- **its scripts**, one per ``<script>`` block (or the file), as written and **decoded**: the Script Encoder's
  encoding undone, the constant string expressions worked out (``script_fold``), the text it hands to
  ``Execute``/``eval``/``IEX`` and the PowerShell behind ``-EncodedCommand`` read as scripts in their turn;
- **the layers** of that decoding, one by one, so that the way to the last value can be checked by hand;
- **behaviours**: what the decoded text does that matters (starts a program, downloads, writes a file, stays after
  a restart…), each with its line, its severity and its ATT&CK technique;
- **the commands it starts** (``powershell``, ``cmd``, ``mshta``, ``certutil``…) with their switches read;
- **embedded payloads**: Base64 or hexadecimal blobs that decode to a program, an archive or a document;
- the **indicators** that only show once decoded.

**Nothing is run and nothing is fetched.** The whole of it is text processing over the bytes of the file: no
script host, no interpreter, no network. What a script would only know at run time is reported as not resolved.
Everything is bounded: the text read (``TEXT_MAX``), the scripts, layers, behaviours, commands and payloads kept.
"""

from __future__ import annotations

import bisect
import hashlib
import re
import zlib
from dataclasses import dataclass, field
from typing import Any

from . import script_fold
from .malware import detect_type, extract_iocs

VERSION = 1
TEXT_MAX = 2 * 1024 * 1024  # characters of a file that are read as script
SOURCE_STORED = 200_000  # characters of one script kept in the analysis (as written, and decoded)
SCRIPTS_MAX = 40
LAYERS_MAX = 200
BEHAVIOURS_MAX = 300
COMMANDS_MAX = 100
PAYLOADS_MAX = 20
PAYLOAD_MAX = 32 * 1024 * 1024  # bytes of one payload, decoded
DEPTH_MAX = 4  # a script inside a script inside…
EXCERPT = 240

KINDS = {
    "hta": "HTML Application (HTA)",
    "vbs": "VBScript file",
    "vbe": "Encoded VBScript file (VBE)",
    "js": "JScript file",
    "jse": "Encoded JScript file (JSE)",
    "wsf": "Windows Script File (WSF)",
    "sct": "Windows Script Component (scriptlet)",
    "ps1": "PowerShell script",
    "bat": "Batch file",
}
LANGUAGES = {
    "vbscript": "VBScript",
    "jscript": "JScript",
    "powershell": "PowerShell",
    "batch": "Batch",
}
ATTACK = {
    "T1218.005": "Mshta",
    "T1059.001": "PowerShell",
    "T1059.003": "Windows Command Shell",
    "T1059.005": "Visual Basic",
    "T1059.007": "JavaScript",
    "T1027": "Obfuscated Files or Information",
    "T1027.010": "Command Obfuscation",
    "T1105": "Ingress Tool Transfer",
    "T1547.001": "Registry Run Keys / Startup Folder",
    "T1053.005": "Scheduled Task",
    "T1047": "Windows Management Instrumentation",
    "T1564.003": "Hidden Window",
    "T1112": "Modify Registry",
    "T1562.001": "Disable or Modify Tools",
    "T1218": "System Binary Proxy Execution",
    "T1218.010": "Regsvr32",
    "T1218.011": "Rundll32",
    "T1218.007": "Msiexec",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1197": "BITS Jobs",
    "T1490": "Inhibit System Recovery",
    "T1070.004": "File Deletion",
    "T1497.003": "Time Based Evasion",
    "T1620": "Reflective Code Loading",
    "T1136.001": "Local Account",
    "T1059": "Command and Scripting Interpreter",
    "T1204.002": "Malicious File",
    "T1082": "System Information Discovery",
}

# --------------------------------------------------------------------------- #
# The Script Encoder (.vbe, .jse, <script language="VBScript.Encode">)        #
# --------------------------------------------------------------------------- #
# What each encoded character stands for, three ways (codes 9 to 127), and which of the three is used at each
# position, in turns of 64. The tables are the format's: Microsoft's Script Encoder writes with them.
_ENCODED = bytes.fromhex(
    "576e7b4a4c410b0b0b0c0c0c4a4c410e0e0e0f0f0f1010101111111212121313131414141515151616161717171818181919191a1a1a"
    "1b1b1b1c1c1c1d1d1d1e1e1e1f1f1f2e2d324775307a522156602942715b6a5e382f4933265c3d496258417d3a3429353236655b2039"
    "767c5c727a56437f73386b6639634e703345452b6b6868627151594f667809765e62317d44644a23546d7543714a4c417e3a604a4c41"
    "5e7e53404c407745424a2c27612a485d74722227754b37316f44374e794d3b59524c2f22506f5467266a2a72477d6a6474392d547b20"
    "2b3f7f2d382e2c774c30675d6e537e6b476c66346f357879255d742130436423264d5a76525b25636c243f482b7b5528787023296941"
    "282e34734c0959212a3324447f4e3f6d507755093b5356557c73693a35615f6163654b50465867583b5131574969224f6c6d465a4d68"
    "48257c2728365c46703d4a6e24327a79412f373d5f605f4b514f5a20422c366557"
)
_TURNS = "0120121221210212021200122102122100212120200120210212001220012021"
_ENCODER = re.compile(r"#@~\^[A-Za-z0-9+/]{6}==(.*?)[A-Za-z0-9+/]{6}==\^#~@", re.DOTALL)
_ESCAPES = (("@&", "\n"), ("@#", "\r"), ("@*", ">"), ("@!", "<"), ("@$", "@"))


def decode_encoded(text: str) -> str | None:
    """The script an encoded block (``#@~^…^#~@``) holds, or None when the text has none."""
    found = _ENCODER.search(text)
    if found is None:
        return None
    body = found.group(1)
    for escape, char in _ESCAPES:
        body = body.replace(escape, char)
    out = []
    index = -1
    for char in body:
        code = ord(char)
        if code < 128:
            index += 1
        if (code == 9 or 31 < code < 128) and code not in (60, 62, 64):
            char = chr(_ENCODED[(code - 9) * 3 + int(_TURNS[index % 64])])
        out.append(char)
    return "".join(out)


# --------------------------------------------------------------------------- #
# What the file is                                                            #
# --------------------------------------------------------------------------- #
_HTA_TAG = re.compile(r"<\s*hta:application\b([^>]*)>", re.IGNORECASE | re.DOTALL)
# An end tag ends the script whatever follows its name: ``</script >``, ``</script foo="bar">``.
_SCRIPT_TAG = re.compile(r"<script\b([^>]*)>(.*?)</script\b[^>]*>", re.IGNORECASE | re.DOTALL)
_ATTRIBUTE = re.compile(r"""([A-Za-z_:][-\w:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""")
_EXTENSIONS = {
    ".hta": "hta",
    ".vbs": "vbs",
    ".vbe": "vbe",
    ".js": "js",
    ".jse": "jse",
    ".wsf": "wsf",
    ".wsh": "wsf",
    ".sct": "sct",
    ".wsc": "sct",
    ".ps1": "ps1",
    ".psm1": "ps1",
    ".bat": "bat",
    ".cmd": "bat",
}
_VBS_SIGNS = re.compile(
    r"\b(?:CreateObject|WScript\.|End\s+(?:Sub|Function|If)|Dim\s+\w|Set\s+\w+\s*=|ExecuteGlobal|On\s+Error\s+Resume)",
    re.IGNORECASE,
)
_JS_SIGNS = re.compile(r"\b(?:new\s+ActiveXObject|WScript\.|GetObject\s*\(|WSH\.)")
_PS_SIGNS = re.compile(
    r"(?:\bInvoke-Expression\b|\bIEX\b|\bNew-Object\b|\$env:|\bparam\s*\(|\[Convert\]::|\bGet-\w+|\bSet-\w+|"
    r"\bStart-Process\b|-EncodedCommand\b|\$PSVersionTable|\bWrite-(?:Host|Output)\b)",
    re.IGNORECASE,
)
_BAT_SIGNS = re.compile(r"(?im)^\s*(?:@?echo\s+off\b|setlocal\b|goto\s+:?\w+|rem\s|::\s|if\s+(?:not\s+)?exist\b)")


def text_of(data: bytes) -> str:
    """The bytes as text, without losing a character: UTF-16 or UTF-8 when they say so, else one byte a character."""
    head = data[: TEXT_MAX * 2]
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return head.decode("utf-16", "replace")[:TEXT_MAX]
    if head[:3] == b"\xef\xbb\xbf":
        return head[3:].decode("utf-8", "replace")[:TEXT_MAX]
    sample = head[:4096]
    if len(sample) >= 8 and sample[1::2].count(0) > len(sample) * 0.4:
        return head.decode("utf-16-le", "replace")[:TEXT_MAX]
    return head.decode("latin-1")[:TEXT_MAX]


def _looks_like_text(data: bytes) -> bool:
    sample = data[:4096]
    if not sample:
        return False
    if sample[:2] in (b"\xff\xfe", b"\xfe\xff") or sample[1::2].count(0) > len(sample) * 0.4:
        return True
    shown = sum(1 for byte in sample if 32 <= byte < 127 or byte in (9, 10, 13) or byte >= 128)
    return shown >= len(sample) * 0.9


def kind_of(data: bytes, text: str, name: str = "") -> str | None:
    """Which Windows script the file is, or None. Its content says first; its name only settles what the content
    leaves open (a ``.js`` is JScript for the script host, a ``.vbs`` with no keyword of its own is still one)."""
    lowered = name.lower()
    by_name = next((kind for ending, kind in _EXTENSIONS.items() if lowered.endswith(ending)), None)
    if _HTA_TAG.search(text):
        return "hta"
    if not _looks_like_text(data):
        return None
    head = text[:20000]
    stripped = head.lstrip("\ufeff \t\r\n")
    if stripped.startswith("#@~^"):
        return by_name if by_name in ("vbe", "jse") else "vbe"
    if re.search(r"<\s*(?:job|package)\b", head, re.IGNORECASE) and _SCRIPT_TAG.search(text):
        return "wsf"
    if re.search(r"<\s*(?:scriptlet|component|registration)\b", head, re.IGNORECASE) and _SCRIPT_TAG.search(text):
        return "sct"
    if by_name == "hta" and (_SCRIPT_TAG.search(text) or re.search(r"<\s*html\b", head, re.IGNORECASE)):
        return "hta"
    if by_name in ("vbs", "vbe", "js", "jse", "wsf", "sct", "ps1", "bat"):
        return by_name
    if stripped[:1] == "<" or stripped.startswith("#!"):
        return None  # a page, an XML document, a script for another system
    vbs, js = len(_VBS_SIGNS.findall(head)), len(_JS_SIGNS.findall(head))
    ps, bat = len(_PS_SIGNS.findall(head)), len(_BAT_SIGNS.findall(head))
    if bat >= 2 and bat >= ps:
        return "bat"
    if ps >= 3 and ps > vbs:
        return "ps1"
    if vbs >= 2 and vbs >= js:
        return "vbs"
    if js >= 1 and re.search(r"\b(?:var|function)\b", head):
        return "js"
    return None


# --------------------------------------------------------------------------- #
# Scripts                                                                     #
# --------------------------------------------------------------------------- #
@dataclass
class Script:
    n: int
    language: str
    line: int  # the line of the file its first line is on
    source: str
    encoded: bool = False
    origin: str = ""  # how it was found, for one that is inside another: "Execute", "-EncodedCommand"…
    parent: int | None = None
    depth: int = 0
    decoded: str = ""
    folds: list[script_fold.Fold] = field(default_factory=list)
    constants: dict[str, str] = field(default_factory=dict)
    strings: list[tuple[int, str]] | None = None  # the texts of the decoded script, each with its line

    def at(self, number: int) -> int:
        """The line of the file that line ``number`` of this script is on. A script found inside another (the
        text it runs as code, a decoded command) is on no line of its own: it is on the line that carries it."""
        return self.line + number - 1 if self.parent is None else self.line


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


class _Lines:
    """The line of an offset of a text, asked many times: the line starts are found once."""

    def __init__(self, text: str) -> None:
        self.starts = [0] + [found.end() for found in re.finditer("\n", text)]

    def of(self, offset: int) -> int:
        return bisect.bisect_right(self.starts, offset)

    def column(self, offset: int) -> int:
        return offset - self.starts[self.of(offset) - 1]


def _language_of(attributes: str, default: str) -> tuple[str, bool]:
    held = {match[1].lower(): (match[2] or match[3] or match[4] or "") for match in _ATTRIBUTE.finditer(attributes)}
    said = (held.get("language") or held.get("type") or "").lower()
    encoded = "encode" in said
    if "vb" in said:
        return "vbscript", encoded
    if "jscript" in said or "javascript" in said or "ecmascript" in said:
        return "jscript", encoded
    if "powershell" in said:
        return "powershell", encoded
    return default, encoded


def _blocks(kind: str, text: str) -> list[Script]:
    """The scripts of a file as written: one per ``<script>`` of a page, or the file itself."""
    if kind in ("hta", "wsf", "sct"):
        out: list[Script] = []
        default = "jscript"
        for found in _SCRIPT_TAG.finditer(text):
            if len(out) >= SCRIPTS_MAX:
                break
            language, encoded = _language_of(found.group(1), default)
            if re.search(r"\bsrc\s*=", found.group(1), re.IGNORECASE) and not found.group(2).strip():
                continue
            if not out:
                default = language  # the first script sets the language of the ones that name none
            body = found.group(2)
            if body.lstrip().startswith("#@~^"):
                encoded = True
            out.append(Script(len(out) + 1, language, _line_of(text, found.start(2)), body, encoded))
        return out
    language = {"vbs": "vbscript", "vbe": "vbscript", "js": "jscript", "jse": "jscript", "ps1": "powershell"}.get(
        kind, "batch"
    )
    return [Script(1, language, 1, text, kind in ("vbe", "jse") or text.lstrip("\ufeff \t\r\n").startswith("#@~^"))]


# --------------------------------------------------------------------------- #
# Batch files: carets, quotes and variables                                   #
# --------------------------------------------------------------------------- #
_SET = re.compile(r"""^\s*@?set\s+(?:/a\s+)?"?([A-Za-z_][\w]*)=([^"\r\n]*)"?\s*$""", re.IGNORECASE)
_BAT_VARIABLE = re.compile(r"%([A-Za-z_]\w*)(?::~(-?\d+)(?:,(-?\d+))?|:([^=%]+)=([^%]*))?%")


def fold_batch(source: str) -> tuple[str, list[script_fold.Fold]]:
    """A batch file with its carets removed and the variables it sets itself put in place (also in part:
    ``%x:~0,3%``, ``%x:a=b%``). The lines stay where they are."""
    values: dict[str, str] = {}
    out, folds = [], []
    for number, line in enumerate(source.split("\n"), 1):
        used: set[str] = set()

        def expand(found: re.Match[str], used: set[str] = used) -> str:
            value = values.get(found[1].lower())
            if value is None:
                return found[0]
            used.add("%variable%")
            if found[2] is not None:
                start = int(found[2])
                if start < 0:
                    start = max(0, len(value) + start)
                if found[3] is None:
                    return value[start:]
                length = int(found[3])
                return value[start : start + length] if length >= 0 else value[start:length]
            if found[4] is not None:
                return re.sub(re.escape(found[4]), lambda _f: found[5], value, flags=re.IGNORECASE)
            return value

        shown = _BAT_VARIABLE.sub(expand, line)
        if "^" in shown:
            cleaned = re.sub(r"\^(.)", r"\1", shown)
            if cleaned != shown:
                used.add("^")
                shown = cleaned
        assigned = _SET.match(shown.rstrip("\r"))
        if assigned and len(values) < 2000:
            values[assigned[1].lower()] = assigned[2].strip()[:8191]
        if used and shown != line:
            folds.append(script_fold.Fold(number, line.strip()[:2000], shown.strip(), tuple(sorted(used))))
        out.append(shown)
    return "\n".join(out), folds


# --------------------------------------------------------------------------- #
# Commands                                                                    #
# --------------------------------------------------------------------------- #
_PROGRAMS = (
    "powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|schtasks|reg|msiexec|wmic|curl|"
    "wget|net1?|sc|forfiles|vssadmin|wbadmin|bcdedit|netsh|taskkill|attrib|icacls|expand|esentutl|msbuild|"
    "installutil|cmstp|odbcconf|control|explorer|bash|ssh|ftp|tftp|nslookup|whoami|systeminfo|ipconfig|tasklist"
)
_COMMAND = re.compile(
    r"""^[\s"'@]*(?:(?:[A-Za-z]:\\|%\w+%\\|\\\\)[^"'\r\n]{0,200}?\\)?(?P<program>%comspec%|"""
    + _PROGRAMS
    + r""")(?:\.exe)?["']?(?=[\s/]|$)(?P<rest>.*)$""",
    re.IGNORECASE | re.DOTALL,
)
_PS_SWITCHES = (
    (
        r"-w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:le?)?)?)?)?)?)?)?)?)?\s+(?:h(?:i(?:d(?:d(?:en?)?)?)?)?|1)\b",
        "hidden window",
    ),
    (r"-nop(?:r(?:o(?:f(?:i(?:le?)?)?)?)?)?\b", "no profile"),
    (r"-noni(?:n(?:t(?:e(?:r(?:a(?:c(?:t(?:i(?:ve?)?)?)?)?)?)?)?)?)?\b", "non-interactive"),
    (
        r"-e(?:x(?:e(?:c(?:u(?:t(?:i(?:o(?:n(?:p(?:o(?:l(?:i(?:cy?)?)?)?)?)?)?)?)?)?)?)?)?|p)\s+(?:bypass|unrestricted)\b",
        "execution policy bypassed",
    ),
    (r"-sta\b", "single-threaded"),
)
_PS_ENCODED = re.compile(
    r"-e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:nd?)?)?)?)?)?)?)?)?)?)?)?)?\s+[\"']?([A-Za-z0-9+/=]{16,})",
    re.IGNORECASE,
)
_PROGRAM_ATTACK = {
    "powershell": ["T1059.001"],
    "pwsh": ["T1059.001"],
    "cmd": ["T1059.003"],
    "mshta": ["T1218.005"],
    "wscript": ["T1059.005"],
    "cscript": ["T1059.005"],
    "rundll32": ["T1218.011"],
    "regsvr32": ["T1218.010"],
    "certutil": ["T1140"],
    "bitsadmin": ["T1197"],
    "schtasks": ["T1053.005"],
    "msiexec": ["T1218.007"],
    "wmic": ["T1047"],
    "vssadmin": ["T1490"],
    "wbadmin": ["T1490"],
    "bcdedit": ["T1490"],
}


def read_command(text: str) -> dict[str, Any] | None:
    """What a text starts, when it is a command line: the program, its switches that matter and, for PowerShell,
    the command behind ``-EncodedCommand``."""
    if len(text) > 200_000:
        text = text[:200_000]
    found = _COMMAND.match(text)
    if found is None:
        return None
    program = found["program"].lower()
    program = {"pwsh": "powershell", "net1": "net", "%comspec%": "cmd"}.get(program, program)
    command: dict[str, Any] = {"program": program, "text": text.strip()[:4000], "flags": [], "decoded": None}
    rest = found["rest"]
    if program == "powershell":
        for pattern, said in _PS_SWITCHES:
            if re.search(pattern, rest, re.IGNORECASE):
                command["flags"].append(said)
        encoded = _PS_ENCODED.search(rest)
        if encoded:
            data = script_fold.decode_base64(encoded[1])
            decoded = script_fold.text_of(data, "utf-16-le") if data else None
            if decoded:
                command["flags"].append("encoded command")
                command["decoded"] = decoded[:SOURCE_STORED]
    elif program == "cmd":
        inner = re.search(r"/[ck]\s+(.*)$", rest, re.IGNORECASE | re.DOTALL)
        if inner:
            command["decoded"] = inner[1].strip().strip('"')[:4000] or None
            command["flags"].append("runs a command line")
    elif program == "certutil":
        for switch, said in (("-urlcache", "downloads"), ("-decode", "decodes a file"), ("-encode", "encodes a file")):
            if switch in rest.lower():
                command["flags"].append(said)
    elif program == "mshta" and re.search(r"(?:vbscript|javascript|https?):", rest, re.IGNORECASE):
        command["flags"].append("runs a script from its command line")
    elif program == "regsvr32" and re.search(r"/i:|scrobj", rest, re.IGNORECASE):
        command["flags"].append("loads a scriptlet")
    elif program == "schtasks" and "/create" in rest.lower():
        command["flags"].append("creates a task")
    elif program == "reg" and re.match(r"\s*add\b", rest, re.IGNORECASE):
        command["flags"].append("writes the registry")
    return command


# --------------------------------------------------------------------------- #
# Behaviours                                                                  #
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str  # high | medium | info
    attack: tuple[str, ...]
    pattern: re.Pattern[str]
    languages: tuple[str, ...] = ()


def _rule(rule_id: str, title: str, severity: str, attack: tuple[str, ...], pattern: str, *languages: str) -> Rule:
    return Rule(rule_id, title, severity, attack, re.compile(pattern, re.IGNORECASE), languages)


RULES: tuple[Rule, ...] = (
    _rule(
        "starts-program",
        "Starts a program",
        "high",
        ("T1059",),
        r"(?:\.\s*(?:Run|Exec|ShellExecute)\b\s*[(\"'\w]|\bStart-Process\b|\bInvoke-Item\b|Win32_Process[^\r\n]{0,80}\bCreate\b"
        r"|\bShell\s*\(|\bInvoke-WmiMethod\b|\bInvoke-CimMethod\b)",
    ),
    _rule(
        "downloads",
        "Downloads from the network",
        "high",
        ("T1105",),
        r"(?:MSXML2\.(?:Server)?XMLHTTP|Microsoft\.XMLHTTP|WinHttp\.WinHttpRequest|Net\.WebClient|\.Download(?:String|File|Data)\b"
        r"|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\b(?:iwr|irm)\s|\bStart-BitsTransfer\b|bitsadmin[^\r\n]{0,40}/transfer"
        r"|certutil[^\r\n]{0,60}-urlcache|URLDownloadToFile|\bcurl(?:\.exe)?\s+[^\r\n]*https?:|\bwget\s+[^\r\n]*https?:)",
    ),
    _rule(
        "writes-file",
        "Writes a file to disk",
        "medium",
        ("T1105",),
        r"(?:ADODB\.Stream|\.SaveToFile\b|\.CreateTextFile\b|\bOut-File\b|\bSet-Content\b|\bAdd-Content\b"
        r"|\[(?:System\.)?IO\.File\]::Write\w+|\.WriteAllBytes\b|\.WriteAllText\b)",
    ),
    _rule(
        "run-key",
        "Stays after a restart (Run key)",
        "high",
        ("T1547.001",),
        r"\\CurrentVersion\\Run(?:Once)?\b",
    ),
    _rule(
        "startup-folder",
        "Stays after a restart (Startup folder)",
        "high",
        ("T1547.001",),
        r"(?:\\Start Menu\\Programs\\Startup\b|SpecialFolders\s*\(\s*[\"']Startup[\"']"
        r"|\[Environment\]::GetFolderPath\(\s*[\"']Startup)",
    ),
    _rule(
        "scheduled-task",
        "Creates a scheduled task",
        "high",
        ("T1053.005",),
        r"(?:schtasks(?:\.exe)?[^\r\n]{0,40}/create|Schedule\.Service|\bRegister-ScheduledTask\b|\bNew-ScheduledTask\w*\b)",
    ),
    _rule(
        "runs-text",
        "Runs text as code",
        "medium",
        ("T1027",),
        r"(?:(?<![.\w])Execute(?:Global)?\b(?!\s*=)|(?<![.\w])eval\s*\(|\bnew\s+Function\s*\(|\bexecScript\s*\("
        r"|\bInvoke-Expression\b|(?<![\w-])IEX\b)",
    ),
    _rule(
        "wmi",
        "Asks the system through WMI",
        "medium",
        ("T1047",),
        r"(?:winmgmts:|\bWin32_\w+|\bGet-WmiObject\b|\bgwmi\b|\bGet-CimInstance\b|\bwmic(?:\.exe)?\s)",
    ),
    _rule(
        "hidden-window",
        "Hides its window",
        "medium",
        ("T1564.003",),
        r"(?:-w(?:indowstyle)?\s+(?:hidden|h|1)\b|WindowStyle\s*=\s*(?:0|[\"']?Hidden)|\.Run\b[^\r\n]{0,400},\s*0\s*(?:,|\)|$)"
        r"|window\.resizeTo\s*\(?\s*[01]\s*,\s*[01]\b|window\.moveTo\s*\(?\s*-\d{3,})",
    ),
    _rule(
        "registry-write",
        "Writes the registry",
        "medium",
        ("T1112",),
        r"(?:\.RegWrite\b|\breg(?:\.exe)?\s+add\b|\bNew-ItemProperty\b|\bSet-ItemProperty\b|\bNew-Item\s+[^\r\n]{0,20}HK(?:LM|CU):)",
    ),
    _rule(
        "defender",
        "Turns security tools off",
        "high",
        ("T1562.001",),
        r"(?:\bSet-MpPreference\b|\bAdd-MpPreference\b|DisableRealtimeMonitoring|DisableAntiSpyware"
        r"|\bsc(?:\.exe)?\s+(?:stop|config|delete)\s+WinDefend|netsh\s+(?:adv)?firewall[^\r\n]{0,60}\b(?:off|disable)\b"
        r"|AmsiUtils|amsiInitFailed|AmsiScanBuffer)",
    ),
    _rule(
        "ps-switches",
        "Starts PowerShell past its safeguards",
        "medium",
        ("T1059.001",),
        r"powershell[^\r\n]{0,200}(?:-e(?:xecutionpolicy|p)\s+bypass|-enc(?:odedcommand)?\s|-e\s+[A-Za-z0-9+/=]{20,})",
    ),
    _rule(
        "mshta",
        "Starts mshta",
        "medium",
        ("T1218.005",),
        r"\bmshta(?:\.exe)?\s+[\"']?(?:vbscript:|javascript:|https?:|\\\\|[A-Za-z]:\\|%)",
    ),
    _rule(
        "regsvr32",
        "Loads a scriptlet with regsvr32",
        "high",
        ("T1218.010",),
        r"(?:regsvr32[^\r\n]{0,80}(?:/i:|scrobj)|GetObject\s*\(\s*[\"']script:)",
    ),
    _rule("rundll32", "Starts rundll32", "medium", ("T1218.011",), r"\brundll32(?:\.exe)?\s+\S"),
    _rule(
        "certutil",
        "Decodes or fetches a file with certutil",
        "medium",
        ("T1140",),
        r"\bcertutil(?:\.exe)?\s+[^\r\n]{0,40}-(?:decode|decodehex|urlcache)\b",
    ),
    _rule(
        "recovery",
        "Deletes backups and recovery points",
        "high",
        ("T1490",),
        r"(?:vssadmin[^\r\n]{0,40}delete\s+shadows|wbadmin[^\r\n]{0,40}delete|bcdedit[^\r\n]{0,80}recoveryenabled\s+no"
        r"|Win32_ShadowCopy[^\r\n]{0,60}Delete)",
    ),
    _rule(
        "deletes-itself",
        "Deletes itself",
        "medium",
        ("T1070.004",),
        r"(?:DeleteFile\s*\(?\s*WScript\.ScriptFullName|Remove-Item[^\r\n]{0,60}\$(?:MyInvocation|PSCommandPath)|\bdel\s+[^\r\n]{0,20}%~f0)",
    ),
    _rule(
        "waits",
        "Waits a long time before going on",
        "info",
        ("T1497.003",),
        r"(?:WScript\.Sleep\s*\(?\s*\d{5,}|Start-Sleep\s+(?:-s(?:econds)?\s+)?\d{2,}|ping\s+-n\s+\d{2,}\s+(?:127\.|localhost)"
        r"|\btimeout\s+(?:/t\s+)?\d{2,})",
    ),
    _rule(
        "loads-code",
        "Loads code into memory",
        "high",
        ("T1620",),
        r"(?:\[(?:System\.)?Reflection\.Assembly\]::Load|\bAssembly\.Load\s*\(|\bVirtualAlloc\b|\bCreateThread\b"
        r"|\bDllImport\b|\bAdd-Type\b[^\r\n]{0,80}-MemberDefinition)",
    ),
    _rule(
        "adds-account",
        "Adds an account or a group member",
        "high",
        ("T1136.001",),
        r"\bnet1?(?:\.exe)?\s+(?:user|localgroup)\s+[^\r\n]{0,120}/add\b",
    ),
    _rule(
        "decodes",
        "Decodes data it carries",
        "info",
        ("T1140",),
        r"(?:FromBase64String|bin\.base64|\batob\s*\(|Base64Decode|\bunescape\s*\(|DecompressFromBase64|GZipStream|DeflateStream)",
    ),
    _rule(
        "environment",
        "Reads the environment of the machine",
        "info",
        ("T1082",),
        r"(?:ExpandEnvironmentStrings|\$env:\w+|\.Environment\s*\(|WScript\.Network|%(?:APPDATA|TEMP|USERPROFILE|COMPUTERNAME)%)",
    ),
    _rule(
        "closes-window",
        "Closes its own window",
        "info",
        (),
        r"(?:\bwindow\.close\s*\(|\bself\.close\s*\(|(?<![.\w])close\s*\(\s*\))",
        "jscript",
        "vbscript",
    ),
    _rule(
        "shell-object",
        "Gets an object that runs programs",
        "info",
        ("T1059",),
        r"(?:WScript\.Shell|Shell\.Application|Scripting\.FileSystemObject)",
    ),
)
_SEVERITY = {"high": 0, "medium": 1, "info": 2}


# --------------------------------------------------------------------------- #
# Payloads                                                                    #
# --------------------------------------------------------------------------- #
_BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
_HEX_BLOB = re.compile(r"(?:[0-9A-Fa-f]{2}){120,}")
_PAYLOAD_TYPES = frozenset(
    {"pe32", "pe64", "pe", "mz", "elf", "macho", "pdf", "zip", "rar", "7z", "gzip", "ole", "rtf", "cab"}
)
_PAYLOAD_ENDINGS = {
    "pe32": "exe",
    "pe64": "exe",
    "pe": "exe",
    "mz": "exe",
    "elf": "elf",
    "macho": "bin",
    "pdf": "pdf",
    "zip": "zip",
    "rar": "rar",
    "7z": "7z",
    "gzip": "gz",
    "ole": "doc",
    "rtf": "rtf",
    "cab": "cab",
}


def _unzipped(data: bytes) -> bytes | None:
    """What gzip or deflate data holds, read no further than a payload may be."""
    for wbits in (31, -15, 15):
        try:
            reader = zlib.decompressobj(wbits)
            out = reader.decompress(data, PAYLOAD_MAX + 1)
        except zlib.error:
            continue
        if out and len(out) <= PAYLOAD_MAX:
            return out
    return None


def _payload_of(blob: str, encoding: str) -> tuple[bytes, str] | None:
    """The bytes a blob decodes to, and how (``Base64``, ``reversed Base64``, ``hexadecimal``, with ``gzip``)."""
    tries: list[tuple[str, str]] = [(blob, encoding)]
    if encoding == "Base64":
        tries.append((blob[::-1], "reversed Base64"))
    for text, how in tries:
        if encoding == "hexadecimal":
            try:
                data: bytes | None = bytes.fromhex(text)
            except ValueError:
                data = None
        else:
            data = script_fold.decode_base64(text)
        if not data or len(data) > PAYLOAD_MAX:
            continue
        kind = detect_type(data)["id"]
        if kind == "gzip" or (kind not in _PAYLOAD_TYPES and encoding == "Base64"):
            opened = _unzipped(data)
            if opened is not None and (detect_type(opened)["id"] in _PAYLOAD_TYPES or script_fold.text_of(opened)):
                return opened, f"{how}, compressed"
        if kind in _PAYLOAD_TYPES:
            return data, how
        if how == encoding and script_fold.text_of(data):
            return data, how
    return None


# --------------------------------------------------------------------------- #
# The analysis                                                                #
# --------------------------------------------------------------------------- #
@dataclass
class Found:
    kind: str
    appended: int | None
    scripts: list[Script] = field(default_factory=list)
    layers: list[dict[str, Any]] = field(default_factory=list)
    behaviours: list[dict[str, Any]] = field(default_factory=list)
    commands: list[dict[str, Any]] = field(default_factory=list)
    payloads: list[tuple[dict[str, Any], bytes]] = field(default_factory=list)
    attributes: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    seen_code: set[str] = field(default_factory=set)
    seen_payloads: set[str] = field(default_factory=set)

    def note(self, text: str) -> None:
        if text not in self.notes and len(self.notes) < 20:
            self.notes.append(text)


def _guess_language(text: str, default: str) -> str:
    head = text[:8000]
    ps, vbs = len(_PS_SIGNS.findall(head)), len(_VBS_SIGNS.findall(head))
    js = len(_JS_SIGNS.findall(head)) + len(re.findall(r"\b(?:var|function)\b", head))
    best = max((ps, "powershell"), (vbs, "vbscript"), (js, "jscript"))
    return best[1] if best[0] else default


def _child(found: Found, parent: Script, text: str, language: str, origin: str, line: int) -> Script | None:
    """A script found inside another (the text it runs as code, a decoded command): added once, and read in turn."""
    key = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    if key in found.seen_code or not text.strip():
        return None
    if parent.depth + 1 > DEPTH_MAX or len(found.scripts) >= SCRIPTS_MAX:
        found.note("More scripts inside scripts than are read: the deepest were left as text")
        return None
    found.seen_code.add(key)
    child = Script(len(found.scripts) + 1, language, line, text[:TEXT_MAX], False, origin, parent.n, parent.depth + 1)
    found.scripts.append(child)
    return child


def _decode(found: Found, script: Script) -> None:
    """Work out what one script says, and find the scripts, commands and payloads inside it."""
    source = script.source
    if script.encoded:
        opened = decode_encoded(source)
        if opened is None:
            found.note(f"Script {script.n} says it is encoded and holds no encoded block: it is shown as written")
        else:
            if len(found.layers) < LAYERS_MAX:
                found.layers.append(
                    {
                        "script": script.n,
                        "line": script.line,
                        "techniques": ["Script Encoder"],
                        "before": source.strip()[:EXCERPT],
                        "after": opened[:2000],
                    }
                )
            source = opened
    if script.language == "batch":
        script.decoded, script.folds = fold_batch(source)
    else:
        try:
            folded = script_fold.fold(source, script.language)
        except RecursionError:
            folded = script_fold.Folded(text=source)
            found.note(f"Script {script.n} nests its expressions too deep to be worked out")
        script.decoded, script.folds, script.constants = folded.text, folded.folds, folded.constants
        placed = _Lines(folded.text)
        for offset, code in folded.code:
            line = script.at(placed.of(offset))
            origin = {"vbscript": "Execute", "jscript": "eval", "powershell": "Invoke-Expression"}[script.language]
            _child(found, script, code, _guess_language(code, script.language), origin, line)
    for held in script.folds:
        if len(found.layers) >= LAYERS_MAX:
            found.note(f"Only the first {LAYERS_MAX} decoding steps are listed")
            break
        if len(held.value) < 4 and held.techniques == ("joined",):
            continue
        found.layers.append(
            {
                "script": script.n,
                "line": script.at(held.line),
                "techniques": list(held.techniques),
                "before": held.before[:EXCERPT],
                "after": held.value[:2000],
            }
        )
    _commands(found, script)
    _payloads(found, script)


def _strings(script: Script) -> list[tuple[int, str]]:
    """The texts a decoded script holds, with their line in the script: its literals, and for a batch file its
    lines. Worked out once for a script."""
    if script.strings is not None:
        return script.strings
    if script.language == "batch":
        out = [(number, line) for number, line in enumerate(script.decoded.split("\n"), 1) if line.strip()]
    else:
        out = []
        lines = _Lines(script.decoded)
        for token in script_fold.tokens(script.decoded, script.language):
            if token.kind == "str" and isinstance(token.value, str) and len(token.value) >= 3:
                out.append((lines.of(token.start), token.value))
        if script.language == "powershell":  # a PowerShell script is command lines too
            out.extend((number, line) for number, line in enumerate(script.decoded.split("\n"), 1) if line.strip())
    script.strings = out
    return out


def _commands(found: Found, script: Script) -> None:
    for number, text in _strings(script):
        command = read_command(text)
        if command is None:
            continue
        if script.language == "powershell" and command["program"] == "powershell" and not command["flags"]:
            continue
        line = script.at(number)
        key = (command["program"], command["text"])
        if any((held["program"], held["text"]) == key for held in found.commands):
            continue
        if len(found.commands) >= COMMANDS_MAX:
            found.note(f"Only the first {COMMANDS_MAX} commands are listed")
            return
        command.update(script=script.n, line=line, attack=_PROGRAM_ATTACK.get(command["program"], []))
        # A value built over several lines is seen at each step: only the whole command is kept.
        found.commands[:] = [
            held
            for held in found.commands
            if not (len(held["text"]) < len(command["text"]) and command["text"].startswith(held["text"]))
        ]
        if any(held["text"].startswith(command["text"]) for held in found.commands):
            continue
        found.commands.append(command)
        decoded = command["decoded"]
        if not decoded:
            continue
        if command["program"] == "powershell":
            if len(found.layers) < LAYERS_MAX:
                found.layers.append(
                    {
                        "script": script.n,
                        "line": line,
                        "techniques": ["-EncodedCommand"],
                        "before": command["text"][:EXCERPT],
                        "after": decoded[:2000],
                    }
                )
            _child(found, script, decoded, "powershell", "-EncodedCommand", line)
        elif command["program"] == "cmd":
            inner = read_command(decoded)
            if inner is not None and inner["program"] == "powershell":
                _child(found, script, decoded, "batch", "cmd /c", line)
            elif inner is not None:
                _child(found, script, decoded, "batch", "cmd /c", line)
    if script.language == "powershell":  # powershell -Command "…" handed to itself
        for match in re.finditer(r"(?i)-c(?:ommand)?\s+[\"']([^\"'\r\n]{8,})[\"']", script.decoded):
            _child(
                found,
                script,
                match[1],
                "powershell",
                "-Command",
                script.at(_line_of(script.decoded, match.start())),
            )


def _payloads(found: Found, script: Script) -> None:
    for number, text in _strings(script):
        if len(text) < 200:
            continue
        for pattern, encoding in ((_BASE64_BLOB, "Base64"), (_HEX_BLOB, "hexadecimal")):
            for match in pattern.finditer(text):
                if len(found.payloads) >= PAYLOADS_MAX:
                    found.note(f"Only the first {PAYLOADS_MAX} embedded payloads are taken out")
                    return
                opened = _payload_of(match.group(), encoding)
                if opened is None:
                    continue
                data, how = opened
                digest = hashlib.sha256(data).hexdigest()
                if digest in found.seen_payloads:
                    continue
                line = script.at(number)
                kind = detect_type(data)
                if kind["id"] not in _PAYLOAD_TYPES:
                    # Text behind Base64: a script when it reads as one, else nothing worth a file.
                    shown = script_fold.text_of(data)
                    if shown and (_VBS_SIGNS.search(shown) or _PS_SIGNS.search(shown) or _JS_SIGNS.search(shown)):
                        if len(found.layers) < LAYERS_MAX:
                            found.layers.append(
                                {
                                    "script": script.n,
                                    "line": line,
                                    "techniques": [how],
                                    "before": match.group()[:EXCERPT],
                                    "after": shown[:2000],
                                }
                            )
                        _child(found, script, shown, _guess_language(shown, script.language), how, line)
                    continue
                found.seen_payloads.add(digest)
                ending = _PAYLOAD_ENDINGS.get(kind["id"], "bin")
                meta = {
                    "script": script.n,
                    "line": line,
                    "encoding": how,
                    "size": len(data),
                    "sha256": digest,
                    "type": kind,
                    "name": f"payload-{len(found.payloads) + 1}-line-{line}.{ending}",
                }
                found.payloads.append((meta, data))


def _behaviours(found: Found) -> None:
    seen: set[tuple[str, int, int]] = set()
    for script in found.scripts:
        if script.encoded:
            found.behaviours.append(
                {
                    "id": "encoded-script",
                    "title": "Uses an encoded script",
                    "severity": "medium",
                    "attack": ["T1027"],
                    "script": script.n,
                    "line": script.line,
                    "scriptLine": 1,
                    "excerpt": script.source.strip()[:EXCERPT],
                }
            )
        for number, line in enumerate(script.decoded.split("\n"), 1):
            if len(line) > 20_000:
                line = line[:20_000]
            if not line.strip():
                continue
            for rule in RULES:
                if rule.languages and script.language not in rule.languages:
                    continue
                hit = rule.pattern.search(line)
                if hit is None:
                    continue
                key = (rule.id, script.n, number)
                if key in seen:
                    continue
                seen.add(key)
                if len(found.behaviours) >= BEHAVIOURS_MAX:
                    found.note(f"Only the first {BEHAVIOURS_MAX} behaviours are listed")
                    return
                start = max(0, hit.start() - 60)
                found.behaviours.append(
                    {
                        "id": rule.id,
                        "title": rule.title,
                        "severity": rule.severity,
                        "attack": list(rule.attack),
                        "script": script.n,
                        "line": script.at(number),
                        "scriptLine": number,
                        "excerpt": line[start : start + EXCERPT].strip(),
                    }
                )


_HIDING = {
    "windowstate": (("minimize",), "the window opens minimised"),
    "showintaskbar": (("no", "false", "0"), "no button in the taskbar"),
    "border": (("none",), "a window without a frame"),
    "caption": (("no", "false", "0"), "a window without a title"),
    "sysmenu": (("no", "false", "0"), "a window without its menu"),
    "visible": (("no", "false", "0"), "the window is not shown"),
}


def _attributes(found: Found, text: str) -> None:
    tag = _HTA_TAG.search(text)
    if tag is None:
        return
    line = _line_of(text, tag.start())
    found.attributes.append(
        {
            "name": "<hta:application>",
            "value": "",
            "line": line,
            "hides": False,
            "note": "the tag that has mshta run the file with the rights of the user, outside the browser",
        }
    )
    for match in _ATTRIBUTE.finditer(tag.group(1)):
        name = match[1].lower()
        value = (match[2] or match[3] or match[4] or "").strip()
        values, note = _HIDING.get(name, ((), ""))
        hides = value.lower() in values
        if len(found.attributes) < 40:
            found.attributes.append(
                {"name": name, "value": value[:200], "line": line, "hides": hides, "note": note if hides else ""}
            )
    if any(item["hides"] for item in found.attributes):
        found.behaviours.append(
            {
                "id": "hta-hidden",
                "title": "Hides its window (HTA attributes)",
                "severity": "medium",
                "attack": ["T1564.003"],
                "script": None,
                "line": line,
                "scriptLine": None,
                "excerpt": ", ".join(f"{a['name']}={a['value']}" for a in found.attributes if a["hides"])[:EXCERPT],
            }
        )


_HTA_BYTES = re.compile(rb"<\s*hta:application\b", re.IGNORECASE)
_PAGE_START = re.compile(rb"<\s*(?:html|head|script|title)\b", re.IGNORECASE)


def _read(data: bytes, name: str = "") -> Found | None:
    appended: int | None = None
    if _looks_like_text(data):
        text = text_of(data)
    else:
        # A file that is not text can still end in an HTA: mshta reads past what comes before (an image, a
        # shortcut, a document). The page is looked for in the whole file and read from where it starts.
        tag = _HTA_BYTES.search(data)
        if tag is None:
            return None
        window = data[max(0, tag.start() - 65536) : tag.start()]
        opening = _PAGE_START.search(window)
        appended = tag.start() - len(window) + opening.start() if opening else tag.start()
        text = data[appended : appended + TEXT_MAX].decode("latin-1")
        data = data[appended:]
    kind = kind_of(data if appended is None else text.encode("latin-1"), text, name)
    if kind is None:
        return None
    found = Found(kind=kind, appended=appended)
    if appended is not None:
        found.note(
            f"The HTA starts {appended:,} bytes into the file, after data of another kind: lines count from there"
        )
    if len(data) > TEXT_MAX:
        found.note(f"Only the first {TEXT_MAX // (1024 * 1024)} MB of the file were read as script")
    found.scripts = _blocks(kind, text)
    if kind == "hta":
        _attributes(found, text)
    index = 0
    while index < len(found.scripts):  # the list grows as scripts are found inside scripts
        _decode(found, found.scripts[index])
        index += 1
    _behaviours(found)
    found.behaviours.sort(key=lambda item: (_SEVERITY.get(item["severity"], 3), item["line"]))
    return found


_KIND_ATTACK = {
    "hta": ["T1218.005"],
    "vbs": ["T1059.005"],
    "vbe": ["T1059.005", "T1027"],
    "js": ["T1059.007"],
    "jse": ["T1059.007", "T1027"],
    "wsf": ["T1059.005"],
    "sct": ["T1218.010"],
    "ps1": ["T1059.001"],
    "bat": ["T1059.003"],
}
_LANGUAGE_ATTACK = {
    "vbscript": "T1059.005",
    "jscript": "T1059.007",
    "powershell": "T1059.001",
    "batch": "T1059.003",
}
_PLAIN = frozenset({"joined", "variables", "%variable%"})


def _marks(script: Script) -> list[list[int]]:
    """Where the decoded text of a script differs from what was written: ``[line, from, to]`` of each literal that
    was worked out, for the screen to show it as decoded."""
    values = {held.value for held in script.folds if len(held.value) >= 2}
    if not values or script.language == "batch":
        return [[held.line, 0, 0] for held in script.folds][:2000]
    out: list[list[int]] = []
    lines = _Lines(script.decoded)
    for token in script_fold.tokens(script.decoded[:SOURCE_STORED], script.language):
        if token.kind != "str" or token.value not in values:
            continue
        begin = lines.column(token.start)
        out.append([lines.of(token.start), begin, begin + token.end - token.start])
        if len(out) >= 2000:
            break
    return out


def _summary(found: Found, data: bytes) -> dict[str, Any]:
    obfuscated = any(set(layer["techniques"]) - _PLAIN for layer in found.layers)
    attack: list[str] = list(_KIND_ATTACK.get(found.kind, []))
    attack.extend(_LANGUAGE_ATTACK[script.language] for script in found.scripts if script.language in _LANGUAGE_ATTACK)
    if obfuscated:
        attack.append("T1027")
    for item in found.behaviours:
        attack.extend(item["attack"])
    for command in found.commands:
        attack.extend(command["attack"])
    ordered = list(dict.fromkeys(attack))
    iocs = _decoded_iocs(found)
    scripts = []
    for script in found.scripts:
        same = script.decoded == script.source
        scripts.append(
            {
                "n": script.n,
                "language": script.language,
                "languageLabel": LANGUAGES[script.language],
                "encoded": script.encoded,
                "line": script.line,
                "lines": script.source.count("\n") + 1,
                "origin": script.origin,
                "parent": script.parent,
                "source": script.source[:SOURCE_STORED],
                "decoded": None if same else script.decoded[:SOURCE_STORED],
                "truncated": len(script.source) > SOURCE_STORED or len(script.decoded) > SOURCE_STORED,
                "marks": [] if same else _marks(script),
                "behaviours": sum(1 for item in found.behaviours if item["script"] == script.n),
            }
        )
    counts = {level: sum(1 for item in found.behaviours if item["severity"] == level) for level in _SEVERITY}
    return {
        "version": VERSION,
        "kind": found.kind,
        "label": KINDS[found.kind] + (" appended to another file" if found.appended else ""),
        "appended": found.appended,
        "obfuscated": obfuscated,
        "severity": "high" if counts["high"] else "medium" if counts["medium"] else None,
        "counts": counts,
        "attributes": found.attributes,
        "scripts": scripts,
        "layers": found.layers,
        "behaviours": found.behaviours,
        "commands": found.commands,
        "payloads": [meta for meta, _data in found.payloads],
        "attack": [{"id": technique, "name": ATTACK.get(technique, "")} for technique in ordered],
        "iocs": iocs,
        "notes": found.notes,
        "size": len(data),
    }


def _decoded_iocs(found: Found) -> list[dict[str, Any]]:
    """The indicators in what was decoded: of the values worked out, of the scripts inside, of the commands."""
    strings: list[dict[str, Any]] = []
    for layer in found.layers:
        strings.append({"offset": layer["line"], "value": layer["after"]})
    for script in found.scripts:
        if script.parent is not None or script.encoded:
            for number, line in enumerate(script.decoded.split("\n")[:5000], 1):
                if line.strip():
                    strings.append({"offset": script.at(number), "value": line[:4000]})
    for command in found.commands:
        strings.append({"offset": command["line"], "value": command["decoded"] or command["text"]})
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for held in strings:
        if len(out) >= 500:
            break
        for item in extract_iocs([{"offset": 0, "value": held["value"]}], limit=50):
            key = (item["kind"], item["value"].lower())
            if item["kind"] == "api" or key in seen:
                continue
            seen.add(key)
            out.append({"kind": item["kind"], "value": item["value"], "line": held["offset"]})
    return out


def analyse(data: bytes, name: str = "") -> dict[str, Any] | None:
    """What a Windows script is and does, read from its text; None for a file that is not one."""
    found = _read(data, name)
    return _summary(found, data) if found is not None else None


def payloads(data: bytes, name: str = "") -> list[tuple[dict[str, Any], bytes]]:
    """The payloads a script carries, with their bytes: ``[(what ``analyse`` says of it, the bytes)]``."""
    found = _read(data, name)
    return found.payloads if found is not None else []


__all__ = ["ATTACK", "KINDS", "VERSION", "analyse", "decode_encoded", "kind_of", "payloads", "read_command"]
