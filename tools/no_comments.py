import ast
import io
import re
import subprocess
import sys
import tokenize
from pathlib import Path

RUST = re.compile(
    r'\b(?:b|c)?r(?P<hash>#{0,255})".*?"(?P=hash)'
    r'|"(?:\\.|[^"\\])*"'
    r"|'(?:\\.|[^'\\\n])'"
    r'|(?P<comment>//|/\*|#!?\s*\[\s*doc\s*=)',
    re.S,
)
SHELL = {".sh", ".bash", ".zsh", ".fish"}
HASH = {".toml", ".yaml", ".yml", ".dict"}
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
    if suffix == ".toml" or i == 0 or line[i - 1].isspace():
        return True
    return suffix in SHELL and line[i - 1] in ";|&()"


def hash_comment(line, suffix):
    quote = None
    escaped = False
    for i, char in enumerate(line):
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote == char:
            quote = None
        elif not quote and char in "\"'":
            quote = char
        elif not quote and char == "#" and starts_comment(line, i, suffix):
            return True
    return False


def rust_lines(text):
    last = 0
    line = 1
    for match in RUST.finditer(text):
        if match["comment"] and match.start() >= last:
            line += text.count("\n", last, match.start())
            yield line
            last = text.find("\n", match.start())
            if last == -1:
                return


def line_comment(path, line):
    ext = path.suffix
    if path.name == ".gitignore" or ext in {".service", ".properties", ".conf"}:
        markers = {".service": "#;", ".properties": "#!"}.get(ext, "#")
        return line.lstrip().startswith(tuple(markers))
    if path.name == "Makefile" and not line.startswith("\t"):
        return re.search(r"(?<!\\)#", line)
    if ext in SHELL | HASH or path.name == "Makefile":
        return hash_comment(line, ext)
    raise ValueError(f"{path}: add comment rules or classify as data")


def findings(path, text):
    if path.suffix == ".rs":
        yield from rust_lines(text)
    elif path.suffix == ".py":
        yield from python_lines(text)
    else:
        for number, line in enumerate(text.splitlines(), 1):
            if line_comment(path, line):
                yield number


def check(path):
    if path.as_posix() in DATA or path.suffix == ".md":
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
