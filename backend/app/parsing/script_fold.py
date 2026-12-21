"""Reading what a Windows script says, without running it: constant folding of its string expressions.

An obfuscated script hides its strings in arithmetic: ``Chr(104) & Chr(116) & "tp"``, ``StrReverse("llehsrewop")``,
``String.fromCharCode(…)``, ``'he'+'llo'``, ``[char]72 + [char]105``, ``"{1}{0}" -f 'b','a'``, a value built over
ten lines of ``x = x & "…"``. All of that is constant: it can be worked out from the text alone. This module does
exactly that and nothing more, for VBScript, JScript and PowerShell:

- a lexer per language (strings, numbers, names, punctuation; comments are dropped);
- an evaluator of **constant** expressions: literals, concatenation, integer arithmetic, and a closed list of pure
  functions of the language (``FUNCTIONS`` below). Anything else (a call it does not know, a name that is not a
  constant, a property of an object) makes the expression *not constant*, and it is left as written;
- constant names: a name given one constant value, or built by appending constants to itself, stands for that value
  where it is used after its last assignment.

**Nothing is run.** There is no ``eval``, no interpreter of the language, no object model, no I/O: a script that asks
the network, the registry or the clock for a value gets no answer here, and that value stays unknown. Every loop of
this module is bounded by the length of the text or by a count (``STEPS``), and no value it builds is larger than
``VALUE_MAX``.

``fold(source, language)`` gives the source with every constant expression replaced by its value (as a literal of the
language, so that it still reads as the script), the places it replaced, and what it found out on the way.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

VALUE_MAX = 2 * 1024 * 1024  # characters of one folded value
STEPS = 400_000  # evaluator steps for one source
PASSES = 6  # times a source is folded again (a value that names another)
LANGUAGES = ("vbscript", "jscript", "powershell")


class NotConstant(Exception):
    """The expression is not one this module can work out from the text."""


@dataclass
class Token:
    kind: str  # str | num | id | var | type | op | nl
    value: Any
    start: int
    end: int


@dataclass
class Fold:
    line: int  # the line of the source it is on (folding keeps the lines where they are)
    before: str  # as written
    value: str
    techniques: tuple[str, ...]


@dataclass
class Folded:
    text: str
    folds: list[Fold] = field(default_factory=list)
    constants: dict[str, str] = field(default_factory=dict)  # name -> value, for names that are constant
    code: list[tuple[int, str]] = field(default_factory=list)  # (offset in the folded text, text run as code)


# --------------------------------------------------------------------------- #
# Lexers                                                                      #
# --------------------------------------------------------------------------- #
_VBS = re.compile(
    r"""(?P<ws>[ \t]+|_[ \t]*\r?\n)
      |(?P<nl>\r?\n|:)
      |(?P<comment>'[^\r\n]*|\bRem\b[^\r\n]*)
      |(?P<str>"(?:[^"\r\n]|"")*")
      |(?P<hex>&[hH][0-9A-Fa-f]+&?)
      |(?P<num>\d+(?:\.\d+)?)
      |(?P<id>[A-Za-z_][A-Za-z0-9_]*)
      |(?P<op><>|<=|>=|.)""",
    re.VERBOSE | re.IGNORECASE | re.DOTALL,
)
_JS = re.compile(
    r"""(?P<ws>[ \t\r]+)
      |(?P<nl>\n|;)
      |(?P<comment>//[^\n]*|/\*.*?\*/)
      |(?P<str>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\$]|\\.)*`)
      |(?P<hex>0[xX][0-9A-Fa-f]+)
      |(?P<num>\d+(?:\.\d+)?)
      |(?P<id>[A-Za-z_$][A-Za-z0-9_$]*)
      |(?P<op>===|!==|==|!=|<=|>=|&&|\|\||\+\+|--|.)""",
    re.VERBOSE | re.DOTALL,
)
_PS = re.compile(
    r"""(?P<ws>[ \t\r]+|`\r?\n)
      |(?P<nl>\n|;)
      |(?P<comment><\#.*?\#>|\#[^\n]*)
      |(?P<str>'(?:[^']|'')*'|"(?:[^"`$]|`.|"")*")
      |(?P<hex>0[xX][0-9A-Fa-f]+)
      |(?P<num>\d+(?:\.\d+)?)
      |(?P<var>\$\{[^}\n]{1,80}\}|\$[A-Za-z_][A-Za-z0-9_:]*)
      |(?P<type>\[[A-Za-z_][A-Za-z0-9_.]*(?:\[\])?\])
      |(?P<dash>-[A-Za-z]+)
      |(?P<id>[A-Za-z_][A-Za-z0-9_.-]*)
      |(?P<op>::|.)""",
    re.VERBOSE | re.DOTALL,
)
_JS_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
_PS_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}


def _js_string(raw: str) -> str:
    body, out, i = raw[1:-1], [], 0
    while i < len(body):
        char = body[i]
        if char != "\\" or i + 1 >= len(body):
            out.append(char)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt == "x" and re.fullmatch(r"[0-9A-Fa-f]{2}", body[i + 2 : i + 4] or ""):
            out.append(chr(int(body[i + 2 : i + 4], 16)))
            i += 4
        elif nxt == "u" and re.fullmatch(r"[0-9A-Fa-f]{4}", body[i + 2 : i + 6] or ""):
            out.append(chr(int(body[i + 2 : i + 6], 16)))
            i += 6
        elif nxt == "\n":
            i += 2
        else:
            out.append(_JS_ESCAPES.get(nxt, nxt))
            i += 2
    return "".join(out)


def _ps_string(raw: str) -> str:
    if raw[0] == "'":
        return raw[1:-1].replace("''", "'")
    body, out, i = raw[1:-1], [], 0
    while i < len(body):
        char = body[i]
        if char == "`" and i + 1 < len(body):
            out.append(_PS_ESCAPES.get(body[i + 1], body[i + 1]))
            i += 2
        elif char == '"' and body[i + 1 : i + 2] == '"':
            out.append('"')
            i += 2
        else:
            out.append(char)
            i += 1
    return "".join(out)


def tokens(source: str, language: str) -> list[Token]:
    """The tokens of a source, comments and white space left out. A statement end is a ``nl`` token."""
    pattern = {"vbscript": _VBS, "jscript": _JS, "powershell": _PS}[language]
    out: list[Token] = []
    for match in pattern.finditer(source):
        kind = match.lastgroup
        raw = match.group()
        if kind in ("ws", "comment"):
            continue
        if kind == "str":
            if language == "vbscript":
                value: Any = raw[1:-1].replace('""', '"')
            elif language == "jscript":
                value = _js_string(raw)
            else:
                value = _ps_string(raw)
        elif kind == "hex":
            digits = raw.strip("&hH") if language == "vbscript" else raw[2:]
            value, kind = int(digits or "0", 16), "num"
        elif kind == "num":
            value = float(raw) if "." in raw else int(raw)
        elif kind == "type":
            value = raw[1:-1].lower().removeprefix("system.")
        elif kind == "dash":
            value, kind = raw.lower(), "op"
        elif kind == "id" and language != "jscript":
            value = raw.lower()
        else:
            value = raw
        out.append(Token(kind, value, match.start(), match.end()))
    return out


# --------------------------------------------------------------------------- #
# Values                                                                      #
# --------------------------------------------------------------------------- #
def _text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        raise NotConstant
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return str(int(value)) if value == int(value) else repr(value)
    raise NotConstant


def _number(value: Any) -> int | float:
    if isinstance(value, bool):
        raise NotConstant
    if isinstance(value, int | float):
        return value
    if isinstance(value, str) and re.fullmatch(r"\s*-?\d+\s*", value):
        return int(value)
    raise NotConstant


def _integer(value: Any) -> int:
    number = _number(value)
    if abs(number) > 10**9:
        raise NotConstant
    return int(number)


def _char(value: Any) -> str:
    code = _integer(value)
    if not 0 <= code <= 0x10FFFF or 0xD800 <= code <= 0xDFFF:
        raise NotConstant
    return chr(code)


def _bounded(value: Any) -> Any:
    if isinstance(value, str) and len(value) > VALUE_MAX:
        raise NotConstant
    if isinstance(value, list) and len(value) > 100_000:
        raise NotConstant
    return value


def decode_base64(text: str) -> bytes | None:
    """The bytes a Base64 text stands for, or None when it is not Base64 (white space is allowed in it)."""
    packed = re.sub(r"\s+", "", text)
    if len(packed) < 4 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", packed):
        return None
    try:
        return base64.b64decode(packed + "=" * (-len(packed) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def text_of(data: bytes, encoding: str = "") -> str | None:
    """Bytes as the text they hold, when they hold one: UTF-16LE (PowerShell), UTF-8 or ASCII."""
    tries = [encoding] if encoding else ["utf-16-le", "utf-8"]
    if not encoding and (len(data) < 2 or data[1:2] != b"\x00"):
        tries.reverse()
    for name in tries:
        try:
            text = data.decode(name)
        except (UnicodeDecodeError, LookupError):
            continue
        shown = sum(1 for char in text if char.isprintable() or char in "\r\n\t")
        if text and shown >= len(text) * 0.95:
            return text
    return None


# --------------------------------------------------------------------------- #
# The evaluator                                                               #
# --------------------------------------------------------------------------- #
class _Reader:
    """A cursor over the tokens of one source, with the constants known so far and what was used to fold."""

    def __init__(self, toks: list[Token], constants: dict[str, tuple[Any, int]], language: str) -> None:
        self.toks, self.constants, self.language = toks, constants, language
        self.i = 0
        self.steps = 0
        self.used: set[str] = set()

    def peek(self, offset: int = 0) -> Token | None:
        index = self.i + offset
        return self.toks[index] if 0 <= index < len(self.toks) else None

    def step(self) -> None:
        self.steps += 1
        if self.steps > STEPS:
            raise NotConstant

    def take(self) -> Token:
        token = self.peek()
        if token is None:
            raise NotConstant
        self.i += 1
        self.step()
        return token

    def op(self, *values: str) -> bool:
        token = self.peek()
        if token is not None and token.kind == "op" and token.value in values:
            self.i += 1
            return True
        return False

    def need(self, value: str) -> None:
        if not self.op(value):
            raise NotConstant

    def name(self, *values: str) -> bool:
        token = self.peek()
        if token is not None and token.kind == "id" and str(token.value).lower() in values:
            self.i += 1
            return True
        return False

    def constant(self, name: str, at: int) -> Any:
        held = self.constants.get(name)
        if held is None or at < held[1]:  # not a constant, or used before the end of its last assignment
            raise NotConstant
        self.used.add("variables")
        return held[0]

    def arguments(self, parse, close: str = ")") -> list[Any]:
        out: list[Any] = []
        if self.op(close):
            return out
        while True:
            out.append(parse())
            if self.op(close):
                return out
            self.need(",")


# ----------------------------------------------------------------- VBScript --
_VBS_CONSTANTS = {
    "vbcrlf": "\r\n",
    "vbcr": "\r",
    "vblf": "\n",
    "vbnewline": "\r\n",
    "vbtab": "\t",
    "vbnullstring": "",
    "vbnullchar": "\0",
}


def _vbs_function(reader: _Reader, name: str, args: list[Any]) -> Any:
    used = reader.used
    if name in ("chr", "chrw", "chrb") and len(args) == 1:
        used.add("Chr()")
        return _char(args[0])
    if name == "strreverse" and len(args) == 1:
        used.add("StrReverse")
        return _text(args[0])[::-1]
    if name == "replace" and len(args) == 3:
        used.add("Replace")
        find = _text(args[1])
        return _text(args[0]).replace(find, _text(args[2])) if find else _text(args[0])
    if name == "mid" and len(args) in (2, 3):
        used.add("Mid")
        start = _integer(args[1])
        if start < 1:
            raise NotConstant
        text = _text(args[0])[start - 1 :]
        return text[: max(0, _integer(args[2]))] if len(args) == 3 else text
    if name == "left" and len(args) == 2:
        used.add("Left")
        return _text(args[0])[: max(0, _integer(args[1]))]
    if name == "right" and len(args) == 2:
        used.add("Right")
        count = max(0, _integer(args[1]))
        return _text(args[0])[-count:] if count else ""
    if name in ("lcase", "ucase", "trim", "ltrim", "rtrim", "cstr") and len(args) == 1:
        text = _text(args[0])
        return {
            "lcase": text.lower(),
            "ucase": text.upper(),
            "trim": text.strip(" "),
            "ltrim": text.lstrip(" "),
            "rtrim": text.rstrip(" "),
            "cstr": text,
        }[name]
    if name in ("cint", "clng", "cbyte", "int", "fix") and len(args) == 1:
        return _integer(args[0])
    if name == "asc" and len(args) == 1 and _text(args[0]):
        return ord(_text(args[0])[0])
    if name == "len" and len(args) == 1:
        return len(_text(args[0]))
    if name == "space" and len(args) == 1:
        return _bounded(" " * min(max(0, _integer(args[0])), VALUE_MAX + 1))
    if name == "string" and len(args) == 2:
        char = _char(args[1]) if not isinstance(args[1], str) else _text(args[1])[:1]
        return _bounded(char * min(max(0, _integer(args[0])), VALUE_MAX + 1))
    if name == "array":
        return list(args)
    if name == "split" and len(args) in (1, 2):
        used.add("Split")
        separator = _text(args[1]) if len(args) == 2 else " "
        return _text(args[0]).split(separator) if separator else [_text(args[0])]
    if name == "join" and len(args) in (1, 2) and isinstance(args[0], list):
        used.add("Join")
        return (_text(args[1]) if len(args) == 2 else " ").join(_text(item) for item in args[0])
    if name == "hex" and len(args) == 1:
        return format(_integer(args[0]), "X")
    raise NotConstant


def _vbs_primary(reader: _Reader) -> Any:
    token = reader.take()
    if token.kind in ("str", "num"):
        return token.value
    if token.kind == "op" and token.value == "(":
        value = _vbs_concat(reader)
        reader.need(")")
        return value
    if token.kind == "op" and token.value == "-":
        return -_number(_vbs_primary(reader))
    if token.kind == "id":
        name = token.value
        if name in _VBS_CONSTANTS:
            return _VBS_CONSTANTS[name]
        if reader.op("("):
            args = reader.arguments(lambda: _vbs_concat(reader))
            value = _bounded(_vbs_function(reader, name, args))
            # An item of an array: Split("a,b", ",")(1)
            while isinstance(value, list) and reader.op("("):
                index = _integer(_vbs_concat(reader))
                reader.need(")")
                if not 0 <= index < len(value):
                    raise NotConstant
                value = value[index]
            return value
        following = reader.peek()
        if following is not None and following.kind == "op" and following.value == ".":
            raise NotConstant
        return reader.constant(name, token.start)
    raise NotConstant


def _vbs_mul(reader: _Reader) -> Any:
    value = _vbs_primary(reader)
    while True:
        if reader.op("*"):
            value = _number(value) * _number(_vbs_primary(reader))
        elif reader.op("/"):
            divisor = _number(_vbs_primary(reader))
            if not divisor:
                raise NotConstant
            value = _number(value) / divisor
        elif reader.op("\\"):
            divisor = _integer(_vbs_primary(reader))
            if not divisor:
                raise NotConstant
            value = _integer(value) // divisor
        elif reader.name("mod"):
            divisor = _integer(_vbs_primary(reader))
            if not divisor:
                raise NotConstant
            value = _integer(value) % divisor
        elif reader.name("xor"):
            reader.used.add("Xor")
            value = _integer(value) ^ _integer(_vbs_primary(reader))
        else:
            return value


def _vbs_add(reader: _Reader) -> Any:
    value = _vbs_mul(reader)
    while True:
        if reader.op("+"):
            other = _vbs_mul(reader)
            if isinstance(value, str) and isinstance(other, str):
                value = _bounded(value + other)
            else:
                value = _number(value) + _number(other)
        elif reader.op("-"):
            value = _number(value) - _number(_vbs_mul(reader))
        else:
            return value


def _vbs_concat(reader: _Reader) -> Any:
    value = _vbs_add(reader)
    while reader.op("&"):
        value = _bounded(_text(value) + _text(_vbs_add(reader)))
    return value


# ------------------------------------------------------------------ JScript --
def _js_method(reader: _Reader, value: Any, name: str, args: list[Any]) -> Any:
    used = reader.used
    if isinstance(value, list):
        if name == "join" and len(args) <= 1:
            used.add("join")
            return (_text(args[0]) if args else ",").join(_text(item) for item in value)
        if name == "reverse" and not args:
            used.add("reverse")
            return value[::-1]
        if name == "concat":
            return value + [item for arg in args for item in (arg if isinstance(arg, list) else [arg])]
        raise NotConstant
    text = _text(value)
    if name == "split" and len(args) == 1:
        used.add("split")
        separator = _text(args[0])
        return list(text) if separator == "" else text.split(separator)
    if name == "replace" and len(args) == 2:
        used.add("replace")
        return text.replace(_text(args[0]), _text(args[1]), 1)
    if name in ("substr", "substring", "slice") and len(args) in (1, 2):
        used.add(name)
        start = _integer(args[0])
        if name == "substr":
            if start < 0:
                start = max(0, len(text) + start)
            return text[start : start + max(0, _integer(args[1]))] if len(args) == 2 else text[start:]
        end = _integer(args[1]) if len(args) == 2 else len(text)
        if name == "substring":
            start, end = max(0, start), max(0, end)
            start, end = min(start, end), max(start, end)
        return text[start:end]
    if name == "charat" and len(args) == 1:
        index = _integer(args[0])
        return text[index] if 0 <= index < len(text) else ""
    if name == "charcodeat" and len(args) <= 1:
        index = _integer(args[0]) if args else 0
        if not 0 <= index < len(text):
            raise NotConstant
        return ord(text[index])
    if name in ("tolowercase", "touppercase", "tostring", "trim") and not args:
        return {"tolowercase": text.lower(), "touppercase": text.upper(), "tostring": text, "trim": text.strip()}[name]
    if name == "concat":
        return _bounded(text + "".join(_text(arg) for arg in args))
    raise NotConstant


def _js_function(reader: _Reader, name: str, args: list[Any]) -> Any:
    used = reader.used
    if name == "string.fromcharcode":
        used.add("String.fromCharCode")
        return "".join(_char(arg) for arg in args)
    if name in ("unescape", "decodeuricomponent", "decodeuri") and len(args) == 1:
        used.add("unescape")
        text = re.sub(r"%u([0-9A-Fa-f]{4})", lambda found: chr(int(found[1], 16)), _text(args[0]))
        return unquote(text, encoding="latin-1" if name == "unescape" else "utf-8", errors="replace")
    if name == "atob" and len(args) == 1:
        data = decode_base64(_text(args[0]))
        if data is None:
            raise NotConstant
        used.add("Base64")
        return data.decode("latin-1")
    if name == "parseint" and len(args) in (1, 2):
        radix = _integer(args[1]) if len(args) == 2 else 10
        if not 2 <= radix <= 36:
            raise NotConstant
        try:
            return int(_text(args[0]).strip(), radix)
        except ValueError:
            raise NotConstant from None
    if name in ("string", "number") and len(args) == 1:
        return _text(args[0]) if name == "string" else _number(args[0])
    raise NotConstant


def _js_primary(reader: _Reader) -> Any:
    token = reader.take()
    if token.kind in ("str", "num"):
        value: Any = token.value
    elif token.kind == "op" and token.value == "(":
        value = _js_add(reader)
        reader.need(")")
    elif token.kind == "op" and token.value == "[":
        value = reader.arguments(lambda: _js_add(reader), "]")
    elif token.kind == "op" and token.value == "-":
        return -_number(_js_primary(reader))
    elif token.kind == "id":
        name = token.value
        dotted = name
        while name in ("String", "window") and reader.op("."):
            dotted += "." + reader.take().value
        dotted = dotted.removeprefix("window.")
        if reader.op("("):
            value = _js_function(reader, dotted.lower(), reader.arguments(lambda: _js_add(reader)))
        elif dotted != name:
            raise NotConstant
        else:
            value = reader.constant(name, token.start)
    else:
        raise NotConstant
    while True:  # what follows it: a method, a property, an index
        mark = reader.i
        if reader.op("."):
            member = reader.take()
            if member.kind != "id":
                raise NotConstant
            if reader.op("("):
                args = reader.arguments(lambda: _js_add(reader))
                value = _bounded(_js_method(reader, value, member.value.lower(), args))
            elif member.value == "length" and isinstance(value, str | list):
                value = len(value)
            else:
                raise NotConstant
        elif reader.op("["):
            index = _integer(_js_add(reader))
            reader.need("]")
            if not isinstance(value, str | list) or not 0 <= index < len(value):
                raise NotConstant
            value = value[index]
        else:
            reader.i = mark
            return value


def _js_mul(reader: _Reader) -> Any:
    value = _js_primary(reader)
    while True:
        if reader.op("*"):
            value = _number(value) * _number(_js_primary(reader))
        elif reader.op("/"):
            divisor = _number(_js_primary(reader))
            if not divisor:
                raise NotConstant
            value = _number(value) / divisor
        elif reader.op("%"):
            divisor = _integer(_js_primary(reader))
            if not divisor:
                raise NotConstant
            value = _integer(value) % divisor
        elif reader.op("^"):
            reader.used.add("Xor")
            value = _integer(value) ^ _integer(_js_primary(reader))
        else:
            return value


def _js_add(reader: _Reader) -> Any:
    value = _js_mul(reader)
    while True:
        if reader.op("+"):
            other = _js_mul(reader)
            if isinstance(value, list) or isinstance(other, list):
                raise NotConstant
            if isinstance(value, str) or isinstance(other, str):
                value = _bounded(_text(value) + _text(other))
            else:
                value = _number(value) + _number(other)
        elif reader.op("-"):
            value = _number(value) - _number(_js_mul(reader))
        else:
            return value


# --------------------------------------------------------------- PowerShell --
_PS_ENCODINGS = {
    "unicode": "utf-16-le",
    "utf8": "utf-8",
    "ascii": "latin-1",
    "default": "latin-1",
    "utf7": "utf-7",
    "bigendianunicode": "utf-16-be",
    "utf32": "utf-32-le",
}


def _ps_static(reader: _Reader, type_name: str) -> Any:
    """``[Type]::Member(…)`` for the few pure members that hide text."""
    reader.need("::")
    member = reader.take()
    if member.kind != "id":
        raise NotConstant
    name = member.value
    if type_name == "convert" and name == "frombase64string":
        reader.need("(")
        (arg,) = reader.arguments(lambda: _ps_binary(reader)) or [None]
        data = decode_base64(_text(arg))
        if data is None:
            raise NotConstant
        reader.used.add("Base64")
        return data
    if type_name in ("text.encoding", "text.utf8encoding", "text.unicodeencoding"):
        encoding = _PS_ENCODINGS.get(name.split(".")[0])
        if encoding is None or not name.endswith(".getstring"):
            raise NotConstant
        reader.need("(")
        (arg,) = reader.arguments(lambda: _ps_binary(reader)) or [None]
        if not isinstance(arg, bytes):
            raise NotConstant
        try:
            return arg.decode(encoding)
        except UnicodeDecodeError:
            raise NotConstant from None
    if type_name == "string" and name == "join":
        reader.need("(")
        args = reader.arguments(lambda: _ps_binary(reader))
        if len(args) < 2:
            raise NotConstant
        items = args[1] if len(args) == 2 and isinstance(args[1], list) else args[1:]
        reader.used.add("join")
        return _text(args[0]).join(_text(item) for item in items)
    if type_name == "string" and name == "concat":
        reader.need("(")
        return "".join(_text(arg) for arg in reader.arguments(lambda: _ps_binary(reader)))
    if type_name == "char" and name in ("convertfromutf32",):
        reader.need("(")
        (arg,) = reader.arguments(lambda: _ps_binary(reader)) or [None]
        return _char(arg)
    raise NotConstant


def _ps_primary(reader: _Reader) -> Any:
    token = reader.take()
    if token.kind in ("str", "num"):
        value: Any = token.value
    elif token.kind == "var":
        value = reader.constant(str(token.value).lower().strip("${}"), token.start)
    elif token.kind == "type":
        if token.value in ("char", "string", "int", "int32", "byte"):
            following = reader.peek()
            if following is not None and following.kind == "op" and following.value == "::":
                value = _ps_static(reader, token.value)
            else:
                inner = _ps_primary(reader)
                if token.value == "char":
                    reader.used.add("[char]")
                    value = _char(inner)
                elif token.value == "string":
                    value = "".join(_text(item) for item in inner) if isinstance(inner, list) else _text(inner)
                else:
                    value = _integer(inner)
        elif token.value == "char[]":
            inner = _ps_primary(reader)
            reader.used.add("[char]")
            value = [_char(item) for item in inner] if isinstance(inner, list) else list(_text(inner))
        else:
            value = _ps_static(reader, token.value)
    elif token.kind == "op" and token.value == "(":
        value = _ps_expression(reader)
        reader.need(")")
    elif token.kind == "op" and token.value == "@":
        reader.need("(")
        value = reader.arguments(lambda: _ps_binary(reader))
    elif token.kind == "op" and token.value == "-join":
        reader.used.add("-join")
        inner = _ps_primary(reader)
        if not isinstance(inner, list):
            raise NotConstant
        return "".join(_text(item) for item in inner)
    elif token.kind == "op" and token.value == "-":
        return -_number(_ps_primary(reader))
    else:
        raise NotConstant
    while True:  # .Replace('a','b'), .ToCharArray(), [index]
        mark = reader.i
        if reader.op("."):
            member = reader.take()
            if member.kind != "id" or not reader.op("("):
                raise NotConstant
            args = reader.arguments(lambda: _ps_binary(reader))
            name = member.value
            if name == "replace" and len(args) == 2:
                reader.used.add("Replace")
                find = _text(args[0])
                value = _text(value).replace(find, _text(args[1])) if find else _text(value)
            elif name in ("tolower", "toupper", "tostring", "trim") and not args:
                text = _text(value)
                value = {"tolower": text.lower(), "toupper": text.upper(), "tostring": text, "trim": text.strip()}[name]
            elif name == "substring" and len(args) in (1, 2):
                start = _integer(args[0])
                text = _text(value)
                value = text[start : start + _integer(args[1])] if len(args) == 2 else text[start:]
            elif name == "tochararray" and not args:
                value = list(_text(value))
            elif name == "split" and len(args) == 1:
                separator = _text(args[0])
                value = _text(value).split(separator) if separator else [_text(value)]
            else:
                raise NotConstant
        elif reader.op("["):
            index = _ps_expression(reader)
            reader.need("]")
            if not isinstance(value, str | list):
                raise NotConstant
            if isinstance(index, list):
                value = [value[_integer(item)] for item in index if -len(value) <= _integer(item) < len(value)]
            else:
                number = _integer(index)
                if not -len(value) <= number < len(value):
                    raise NotConstant
                value = value[number]
        else:
            reader.i = mark
            return _bounded(value)


def _ps_binary(reader: _Reader) -> Any:
    value = _ps_primary(reader)
    while True:
        if reader.op("+"):
            other = _ps_primary(reader)
            if isinstance(value, list):
                value = value + (other if isinstance(other, list) else [other])
            elif isinstance(value, str) or isinstance(other, str):
                value = _bounded(_text(value) + _text(other))
            else:
                value = _number(value) + _number(other)
        elif reader.op("-"):
            value = _number(value) - _number(_ps_primary(reader))
        elif reader.op("*"):
            other = _ps_primary(reader)
            if isinstance(value, str):
                value = _bounded(value * min(max(0, _integer(other)), VALUE_MAX + 1))
            else:
                value = _number(value) * _number(other)
        elif reader.op("-bxor"):
            reader.used.add("Xor")
            value = _integer(value) ^ _integer(_ps_primary(reader))
        elif reader.op("-join"):
            reader.used.add("-join")
            separator = _text(_ps_primary(reader))
            if not isinstance(value, list):
                raise NotConstant
            value = separator.join(_text(item) for item in value)
        elif reader.op("-f"):
            reader.used.add("-f")
            items = _ps_list(reader)
            template = _text(value)

            def placed(found: re.Match[str], items: list[Any] = items) -> str:
                index = int(found[1])
                if index >= len(items):
                    raise NotConstant
                return _text(items[index])

            value = _bounded(re.sub(r"\{(\d{1,3})\}", placed, template))
        elif reader.op("-replace", "-creplace", "-ireplace"):
            find = _text(_ps_primary(reader))
            reader.need(",")
            put = _text(_ps_primary(reader))
            # -replace takes a regular expression: only a pattern that is plain text is worked out.
            if not find or re.search(r"[\\^$.|?*+()\[\]{}]", find) or "$" in put:
                raise NotConstant
            reader.used.add("-replace")
            value = re.sub(re.escape(find), lambda _found, put=put: put, _text(value), flags=re.IGNORECASE)
        else:
            return value


def _ps_list(reader: _Reader) -> list[Any]:
    items = [_ps_primary(reader)]
    while reader.op(","):
        items.append(_ps_primary(reader))
    return items


def _ps_expression(reader: _Reader) -> Any:
    value = _ps_binary(reader)
    if reader.op(","):
        items = [value, _ps_binary(reader)]
        while reader.op(","):
            items.append(_ps_binary(reader))
        return items
    return value


_PARSERS = {"vbscript": _vbs_concat, "jscript": _js_add, "powershell": _ps_expression}
_CONCAT = {"vbscript": ("&", "+"), "jscript": ("+",), "powershell": ("+",)}
# A token after which an expression starts: nothing binds tighter to what follows.
_OPENERS = frozenset({"(", ",", "=", "[", "{", "?", ":", "return", "==", "===", "!=", "!==", "<>"})


# --------------------------------------------------------------------------- #
# Constant names                                                              #
# --------------------------------------------------------------------------- #
def _assignments(toks: list[Token], language: str) -> dict[str, list[tuple[int, int]]]:
    """Every place a name is given a value: name -> [(index of the name's token, index after the ``=``)]."""
    found: dict[str, list[tuple[int, int]]] = {}
    for index, token in enumerate(toks):
        if language == "powershell":
            is_name = token.kind == "var"
        else:
            is_name = token.kind == "id"
        if not is_name or index + 1 >= len(toks):
            continue
        following = toks[index + 1]
        if following.kind != "op" or following.value != "=":
            continue
        after = toks[index + 2] if index + 2 < len(toks) else None
        if after is not None and after.kind == "op" and after.value == "=":
            continue  # a comparison
        before = toks[index - 1] if index else None
        starts = before is None or before.kind == "nl" or (before.kind == "op" and before.value in ("{", "}", ")"))
        if before is not None and before.kind == "id":
            starts = str(before.value).lower() in ("var", "let", "const", "set", "dim", "then", "else", "do")
        if not starts:
            continue
        name = str(token.value).lower().strip("${}") if language == "powershell" else token.value
        found.setdefault(name, []).append((index, index + 2))
    return found


def _statement_end(toks: list[Token], index: int) -> bool:
    token = toks[index] if index < len(toks) else None
    return token is None or token.kind == "nl" or (token.kind == "op" and token.value in ("}", ","))


def _constants(toks: list[Token], language: str) -> dict[str, tuple[Any, int]]:
    """The names that stand for one value the text gives: a single constant assignment, or a first one followed
    only by appends of constants (``x = x & "…"``). Each with the offset after which it holds."""
    parse = _PARSERS[language]
    held: dict[str, tuple[Any, int]] = {}
    for _round in range(PASSES):
        grew = False
        for name, places in _assignments(toks, language).items():
            if name in held:
                continue
            value: Any = None
            ok = True
            last_end = 0
            for order, (_at, start) in enumerate(places):
                reader = _Reader(toks, held, language)
                reader.i = start
                append = False
                first = toks[start] if start < len(toks) else None
                own = first is not None and (
                    (first.kind == "var" and str(first.value).lower().strip("${}") == name)
                    if language == "powershell"
                    else (first.kind == "id" and first.value == name)
                )
                if order and own:
                    following = toks[start + 1] if start + 1 < len(toks) else None
                    if following is not None and following.kind == "op" and following.value in _CONCAT[language]:
                        reader.i, append = start + 2, True
                try:
                    part = parse(reader)
                except (NotConstant, RecursionError):
                    ok = False
                    break
                if not _statement_end(toks, reader.i) or isinstance(part, bytes):
                    ok = False
                    break
                last_end = toks[reader.i - 1].end  # the name stands for the value after this statement
                if append:
                    try:
                        value = _bounded(_text(value) + _text(part))
                    except NotConstant:
                        ok = False
                        break
                elif order:
                    ok = False  # given another value later: not a constant
                    break
                else:
                    value = part
            if ok and places and isinstance(value, str | int | float | list):
                held[name] = (value, last_end)
                grew = True
        if not grew:
            break
    return held


# --------------------------------------------------------------------------- #
# Folding a source                                                            #
# --------------------------------------------------------------------------- #
def literal(value: str, language: str) -> str:
    """A value as a literal of the language, on one line."""
    if language == "vbscript":
        text = value.replace('"', '""')
        text = text.replace("\r\n", '" & vbCrLf & "').replace("\n", '" & vbLf & "').replace("\r", '" & vbCr & "')
        return '"' + text + '"'
    if language == "powershell":
        if "\n" not in value and "\r" not in value:
            return "'" + value.replace("'", "''") + "'"
        text = value.replace("`", "``").replace('"', '`"').replace("$", "`$")
        return '"' + text.replace("\r", "`r").replace("\n", "`n") + '"'
    text = value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n")
    return '"' + text + '"'


_CODE = {
    "vbscript": ("execute", "executeglobal", "eval"),
    "jscript": ("eval", "Function", "execScript", "setTimeout", "setInterval"),
    "powershell": ("iex", "invoke-expression"),
}


def fold(source: str, language: str) -> Folded:
    """``source`` with its constant expressions worked out. See the module's text for what that means."""
    if language not in LANGUAGES:
        return Folded(text=source)
    text = source
    folds: list[Fold] = []
    constants: dict[str, tuple[Any, int]] = {}
    for _pass in range(PASSES):
        toks = tokens(text, language)
        if len(toks) > 600_000:
            break
        constants = _constants(toks, language)
        text, made = _fold_once(text, toks, constants, language)
        if not made:
            break
        folds.extend(made)
    out = Folded(text=text, folds=folds)
    out.constants = {
        name: value for name, (value, _at) in constants.items() if isinstance(value, str) and len(value) <= 200_000
    }
    # Text handed to what runs text as code. Brackets are looked through: Execute("…"), IEX ('…'), & ('iex') ('…').
    toks = [t for t in tokens(text, language) if not (t.kind == "op" and t.value in ("(", ")"))]
    names = _CODE[language]
    for index, token in enumerate(toks):
        following = toks[index + 1] if index + 1 < len(toks) else None
        if following is None:
            break
        if token.kind == "id" and (token.value if language == "jscript" else str(token.value).lower()) in names:
            if following.kind == "str" and len(following.value) >= 4:
                out.code.append((token.start, following.value))
        elif language == "powershell" and token.kind == "op" and token.value in ("&", ".") and index + 2 < len(toks):
            argument = toks[index + 2]
            if following.kind == "str" and str(following.value).lower() in names and argument.kind == "str":
                out.code.append((token.start, argument.value))
        elif language == "powershell" and token.kind == "str" and following.value == "|" and index + 2 < len(toks):
            after = toks[index + 2]
            if after.kind == "id" and after.value in names and len(token.value) >= 4:
                out.code.append((token.start, token.value))
    return out


def _fold_once(
    text: str, toks: list[Token], constants: dict[str, tuple[Any, int]], language: str
) -> tuple[str, list[Fold]]:
    parse = _PARSERS[language]
    assigned = {index for places in _assignments(toks, language).values() for index, _start in places}
    pieces: list[str] = []
    folds: list[Fold] = []
    cursor = 0
    index = 0
    budget = STEPS
    line, counted = 1, 0
    while index < len(toks) and budget > 0:
        token = toks[index]
        starts = token.kind in ("str", "num", "id", "var", "type") or (
            token.kind == "op" and token.value in ("(", "[", "-join", "@")
        )
        if not starts or index in assigned:
            index += 1
            continue
        before = toks[index - 1] if index else None
        if before is not None and before.kind == "op" and before.value in (".", "::", ")", "]"):
            index += 1
            continue
        if token.kind == "op" and token.value == "(" and before is not None and before.kind in ("id", "var", "str"):
            index += 1  # the brackets of a call: what is inside them is folded, they stay
            continue
        if before is not None and before.kind in ("str", "num") and language != "vbscript":
            index += 1
            continue
        reader = _Reader(toks, constants, language)
        reader.i = index
        try:
            value = parse(reader)
        except (NotConstant, RecursionError, ValueError, IndexError, OverflowError, ZeroDivisionError):
            budget -= reader.steps + 1
            index += 1
            continue
        budget -= reader.steps + 1
        end = reader.i
        after = toks[end] if end < len(toks) else None
        single = end == index + 1
        # A lone literal is not a fold; a lone name is, when it stands for a text.
        if not isinstance(value, str) or (single and token.kind in ("str", "num")):
            index = end if not isinstance(value, str) and not single else index + 1
            continue
        if after is not None and after.kind == "op" and after.value in (".", "[", "(", "::"):
            index += 1  # what follows binds to its last part: leave it as written
            continue
        if before is not None and before.kind == "op" and before.value not in _OPENERS:
            if before.value not in _CONCAT[language] and before.value not in ("|", "+", "&"):
                index += 1
                continue
        if before is not None and before.kind == "id" and language == "jscript":
            if before.value not in ("return", "var", "let", "const", "case", "typeof", "in", "new"):
                index += 1
                continue
        start, stop = token.start, toks[end - 1].end
        replaced = text[start:stop]
        shown = literal(value, language)
        if shown == replaced:
            index = end
            continue
        pieces.append(text[cursor:start])
        pieces.append(shown)
        pieces.append("\n" * replaced.count("\n"))  # the lines keep their numbers
        techniques = tuple(sorted(reader.used)) or ("joined",)
        line += text.count("\n", counted, start)
        counted = start
        folds.append(Fold(line, replaced[:2000], value, techniques))
        cursor = stop
        index = end
    if not folds:
        return text, []
    pieces.append(text[cursor:])
    return "".join(pieces), folds
