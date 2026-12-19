import ast
import io
import re
import subprocess
import sys
import tokenize
from pathlib import Path

RUST_LITERAL = (
    r'\b(?:b|c)?r(?P<hash>#{0,255})".*?"(?P=hash)'
    r'|"(?:\\.|[^"\\])*"'
    r"|'(?:\\.|[^'\\\n])'"
)
RUST = re.compile(RUST_LITERAL + r"|(?P<comment>//|/\*)|(?P<attribute>#!?\s*\[)", re.S)
LITERAL = re.compile(RUST_LITERAL, re.S)
HEREDOC = re.compile(r"(?<!<)<<(?!<)(-?)\s*(['\"]?)([A-Za-z_]\w*)\2")
PYTHON = re.compile(r"\bpython3?\b")
SHELL = {".sh", ".bash", ".zsh", ".fish"}
TOML = ".toml"
TOML_QUOTES = ('"""', "'''", '"', "'")
HASH = {TOML, ".yaml", ".yml", ".dict"}
UNIT = "#;"
LINE_SUFFIXES = {".service": UNIT, ".container": UNIT, ".pod": UNIT, ".volume": UNIT,
                 ".properties": "#!", ".conf": "#"}
LINE_FILES = {".gitignore", ".dockerignore", "Containerfile"}
DATA = {"LICENSE", "Cargo.lock", "docs/PROTOCOL.i2p-bt", "fuzz/seed-corpus.tar.gz"}


def python_lines(text):
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if token.type == tokenize.COMMENT:
            yield token.start[0]
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if ast.get_docstring(node, clean=False) is not None:
                yield node.body[0].lineno


def starts_comment(line, i, suffix):
    if suffix == TOML or i == 0 or line[i - 1].isspace():
        return True
    return suffix in SHELL and line[i - 1] in ";|&()"


def next_quote(line, i, quote):
    if quote:
        return None if line[i] == quote[-1] else quote
    return "$'" if line[i] == "'" and line[i - 1:i] == "$" else line[i]


def scan_hash(line, suffix, quote=None):
    heredocs = []
    i = 0
    while i < len(line):
        if line[i] == "\\" and (quote != "'" or suffix == ".fish"):
            i += 2
            continue
        if quote or line[i] in "\"'":
            quote = next_quote(line, i, quote)
        elif line[i] == "#" and starts_comment(line, i, suffix):
            return True, None, heredocs
        elif suffix in SHELL and (heredoc := HEREDOC.match(line, i)):
            heredocs.append(heredoc)
            i = heredoc.end()
            continue
        i += 1
    return False, quote, heredocs


def hash_comment(line, suffix):
    return scan_hash(line, suffix)[0]


def heredoc_body(lines, start, heredoc):
    body = [line.lstrip("\t") for line in lines[start:]] if heredoc[1] else lines[start:]
    end = body.index(heredoc[3]) if heredoc[3] in body else len(body)
    return body[:end], start + end + 1


def shell_lines(text, suffix):
    lines = text.split("\n")
    quote = None
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        comment, quote, heredocs = scan_hash(line, suffix, quote)
        if comment:
            yield index
        for heredoc in heredocs:
            body, after = heredoc_body(lines, index, heredoc)
            if PYTHON.search(line):
                numbers = python_lines("\n".join(body) + "\n")
            else:
                numbers = (n for n, text in enumerate(body, 1) if hash_comment(text, suffix))
            yield from sorted(index + n for n in numbers)
            index = after


def toml_string_step(line, i, quote):
    if quote[0] == '"' and line[i] == "\\":
        return i + 2, quote
    if not line.startswith(quote, i):
        return i + 1, quote
    end = i + len(quote)
    while len(quote) == 3 and line[end:end + 1] == quote[0]:
        end += 1
    return end, None


def toml_scan(line, quote):
    i = 0
    while i < len(line):
        if quote:
            i, quote = toml_string_step(line, i, quote)
        elif line[i] == "#":
            return True, None
        else:
            quote = next((q for q in TOML_QUOTES if line.startswith(q, i)), None)
            i += len(quote) if quote else 1
    return False, quote


def toml_lines(text):
    quote = None
    for number, line in enumerate(text.split("\n"), 1):
        comment, quote = toml_scan(line, quote if quote in TOML_QUOTES[:2] else None)
        if comment:
            yield number


def rust_items(text, start=0):
    depth = 0
    i = start
    while i < len(text):
        literal = LITERAL.match(text, i)
        if literal:
            i = literal.end()
            continue
        char = text[i]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth < 0:
                yield text[start:i]
                return
        elif char == "," and depth == 0:
            yield text[start:i]
            start = i + 1
        i += 1
    yield text[start:]


def rust_documents(meta):
    meta = meta.strip()
    if re.match(r"doc\s*=", meta):
        return True
    nested = re.fullmatch(r"cfg_attr\s*\((.*)\)", meta, re.S)
    return bool(nested) and any(rust_documents(item) for item in list(rust_items(nested[1]))[1:])


def rust_lines(text):
    last = 0
    line = 1
    for match in RUST.finditer(text):
        if match["attribute"]:
            commented = rust_documents(",".join(rust_items(text, match.end())))
        else:
            commented = bool(match["comment"])
        if commented and match.start() >= last:
            line += text.count("\n", last, match.start())
            yield line
            last = text.find("\n", match.start())
            if last == -1:
                return


def line_comment(path, line):
    ext = path.suffix
    if path.name in LINE_FILES or ext in LINE_SUFFIXES:
        markers = LINE_SUFFIXES.get(ext, "#")
        return line.lstrip().startswith(tuple(markers))
    if path.name == "Makefile" and not line.startswith("\t"):
        return re.search(r"(?<!\\)#", line)
    if ext in HASH or path.name == "Makefile":
        return hash_comment(line, ext)
    raise ValueError(f"{path}: add comment rules or classify as data")


def findings(path, text):
    if path.suffix == ".rs":
        yield from rust_lines(text)
    elif path.suffix == ".py":
        yield from python_lines(text)
    elif path.suffix == TOML:
        yield from toml_lines(text)
    elif path.suffix in SHELL:
        yield from shell_lines(text, path.suffix)
    else:
        for number, line in enumerate(text.splitlines(), 1):
            if line_comment(path, line):
                yield number


def check(path):
    if path.as_posix() in DATA or path.suffix in {".md", ".json"}:
        return True
    if path.parent == Path("man") and path.suffix in {".1", ".5", ".7", ".8"}:
        return True
    text = path.read_text(encoding="utf-8")
    valid = True
    for number in findings(path, text):
        if number == 1 and path.suffix in SHELL | {".py"}:
            if text.startswith(("#!/bin/", "#!/usr/bin/")):
                continue
            if path.suffix == ".zsh" and text.splitlines()[0] == "#compdef clove":
                continue
        print(f"{path}:{number}: code comments are forbidden", file=sys.stderr)
        valid = False
    return valid


def main():
    files = subprocess.check_output(["git", "ls-files", "-z", "--cached", "--others",
                                     "--exclude-standard"]).decode().split("\0")
    failed = False
    for name in files:
        if name and Path(name).is_file():
            try:
                if not check(Path(name)):
                    failed = True
            except (ValueError, SyntaxError, tokenize.TokenError) as error:
                print(f"{name}: {error}", file=sys.stderr)
                failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
