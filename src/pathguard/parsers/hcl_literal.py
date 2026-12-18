"""Parse HCL literal expressions (as found inside ``jsonencode(...)``) into Python.

python-hcl2 returns ``policy = jsonencode({...})`` as the raw string
``${jsonencode({...})}``. IAM policy documents are almost always written this
way, so PathGuard converts the literal object/tuple syntax itself. Anything
that is not a literal (a reference, a function call, an operator) is kept as an
interpolation string ``${...}`` so the reference resolver can still handle it.
This parser never evaluates code.
"""

from __future__ import annotations

from typing import Any

_MAX_DEPTH = 64
_MAX_LEN = 1_000_000


class HclLiteralError(ValueError):
    pass


class _Parser:
    def __init__(self, text: str) -> None:
        if len(text) > _MAX_LEN:
            raise HclLiteralError("expression too large")
        self.s = text
        self.i = 0

    def _skip(self, newlines: bool = True) -> None:
        while self.i < len(self.s):
            c = self.s[self.i]
            if c in " \t\r" or (newlines and c == "\n"):
                self.i += 1
            elif c == "#" or self.s.startswith("//", self.i):
                while self.i < len(self.s) and self.s[self.i] != "\n":
                    self.i += 1
            else:
                break

    def _peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def parse(self) -> Any:
        self._skip()
        value = self._value(0)
        self._skip()
        if self.i != len(self.s):
            raise HclLiteralError(f"unexpected trailing input at {self.i}")
        return value

    def _value(self, depth: int) -> Any:
        if depth > _MAX_DEPTH:
            raise HclLiteralError("nesting too deep")
        self._skip()
        c = self._peek()
        if c == "{":
            return self._object(depth)
        if c == "[":
            return self._tuple(depth)
        if c == '"':
            return self._string()
        return self._bare()

    def _object(self, depth: int) -> dict[str, Any]:
        self.i += 1
        out: dict[str, Any] = {}
        while True:
            self._skip()
            if self._peek() == "}":
                self.i += 1
                return out
            if not self._peek():
                raise HclLiteralError("unterminated object")
            key = self._string() if self._peek() == '"' else self._identifier()
            self._skip()
            if self._peek() not in ("=", ":"):
                raise HclLiteralError(f"expected '=' after key {key!r}")
            self.i += 1
            out[key] = self._value(depth + 1)
            self._skip(newlines=False)
            if self._peek() == ",":
                self.i += 1

    def _tuple(self, depth: int) -> list[Any]:
        self.i += 1
        out: list[Any] = []
        while True:
            self._skip()
            if self._peek() == "]":
                self.i += 1
                return out
            if not self._peek():
                raise HclLiteralError("unterminated tuple")
            out.append(self._value(depth + 1))
            self._skip()
            if self._peek() == ",":
                self.i += 1

    def _identifier(self) -> str:
        start = self.i
        while self.i < len(self.s) and (self.s[self.i].isalnum() or self.s[self.i] in "_-"):
            self.i += 1
        if start == self.i:
            raise HclLiteralError(f"expected identifier at {start}")
        return self.s[start : self.i]

    def _string(self) -> str:
        self.i += 1  # opening quote
        out: list[str] = []
        while self.i < len(self.s):
            c = self.s[self.i]
            if c == "\\" and self.i + 1 < len(self.s):
                nxt = self.s[self.i + 1]
                out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(nxt, "\\" + nxt))
                self.i += 2
                continue
            if c == "$" and self.s.startswith("${", self.i):
                end = self._match_braces(self.i + 1)
                out.append(self.s[self.i : end + 1])
                self.i = end + 1
                continue
            if c == '"':
                self.i += 1
                return "".join(out)
            out.append(c)
            self.i += 1
        raise HclLiteralError("unterminated string")

    def _match_braces(self, open_idx: int) -> int:
        depth = 0
        j = open_idx
        in_str = False
        while j < len(self.s):
            c = self.s[j]
            if in_str:
                if c == "\\":
                    j += 2
                    continue
                if c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c in "{[(":
                depth += 1
            elif c in "}])":
                depth -= 1
                if depth == 0:
                    return j
            j += 1
        raise HclLiteralError("unbalanced braces")

    def _bare(self) -> Any:
        """Numbers, booleans, null, or a non-literal expression kept as ``${...}``."""
        start = self.i
        depth = 0
        while self.i < len(self.s):
            c = self.s[self.i]
            if c == '"':
                self._string()
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and (c in ",\n#" or self.s.startswith("//", self.i)):
                break
            self.i += 1
        literal = self.s[start : self.i].strip()
        if not literal:
            raise HclLiteralError(f"empty value at {start}")
        if literal == "true":
            return True
        if literal == "false":
            return False
        if literal == "null":
            return None
        try:
            return int(literal)
        except ValueError:
            pass
        try:
            return float(literal)
        except ValueError:
            return "${" + literal + "}"


def parse_hcl_literal(text: str) -> Any:
    return _Parser(text).parse()


def unwrap_jsonencode(value: str) -> Any | None:
    """``${jsonencode({...})}`` -> parsed object, or None if not that shape."""
    v = value.strip()
    prefix = "${jsonencode("
    if not (v.startswith(prefix) and v.endswith(")}")):
        return None
    return parse_hcl_literal(v[len(prefix) : -2])
