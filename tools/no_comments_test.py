import shutil
import subprocess
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from no_comments import check, findings, main


class CommentTests(unittest.TestCase):
    def test_rust(self):
        text = r'''fn f<'a>(s: &'a str) {
    let a = br##"a"# // value"##;
    let b = "escaped \" /* value */";
    let c = '"';
    let d = "http://example"; // trailing
    /* outer /* inner */ */
}
/// doc
//! doc
#[doc = "doc"]
'''
        self.assertEqual(list(findings(Path("a.rs"), text)), [5, 6, 8, 9, 10])

    def test_rust_conditional_doc(self):
        text = r'''#[cfg_attr(test, doc = "hello")]
#[cfg_attr(a, cfg_attr(b, inline, doc = r#"x"#))]
#![cfg_attr(docsrs, doc = include_str!("../README.md"))]
#[cfg_attr(doc, derive(Debug))]
#[cfg_attr(feature = "doc", serde(rename = "doc = x"))]
#[cfg_attr(test, serde(doc = 1))]
#[doc(hidden)]
#[cfg_attr(test, doc(hidden))]
#[cfg_attr(test, foo(x, doc = "a"))]
#[cfg_attr(doc = "x", inline)]
#[cfg_attr(feature = "x, doc = y", inline)]
#[cfg_attr(test, inline, doc = "[")]
#[cfg_attr(test, path[x], doc = "a")]
#[allow(dead_code)]
'''
        self.assertEqual(list(findings(Path("a.rs"), text)), [1, 2, 3, 12, 13])

    def test_python(self):
        text = '"""module"""\ndef f():\n    "doc"\n    return "# value"  # trailing\n'
        self.assertCountEqual(findings(Path("a.py"), text), [1, 3, 4])

    def test_hash(self):
        for name in ("ci.yml", "ci.yaml", "a.toml", "a.dict", "a.sh", "a.bash",
                     "a.zsh", "a.fish", "Makefile"):
            with self.subTest(name=name):
                text = '# heading\n\techo "a # b" # trailing\n'
                self.assertEqual(list(findings(Path(name), text)), [1, 2])
        self.assertEqual(list(findings(Path("a.sh"), 'echo $# ${#name} foo#bar\n')), [])
        self.assertEqual(list(findings(Path("a.toml"), 'a=1#note\n')), [1])

    def test_multiline_strings(self):
        cases = (
            ("a.toml", 's = """alpha\n# beta\n""" # trailing\n', [3]),
            ("a.toml", "s = '''alpha\n# beta\n''' # trailing\n", [3]),
            ("a.toml", 's = """a\\"""\n# b\n"""" # trailing\n', [3]),
            ("a.toml", "s = 'a\\'\n# b\n", [2]),
            ("a.toml", 's = "a\n# b\n', [2]),
            ("a.sh", 'printf "%s" "first\n# second\nend" # trailing\n', [3]),
            ("a.sh", "echo 'first\n# second' # trailing\n", [2]),
            ("a.sh", "echo $'it\\'s\n# second'\n# trailing\n", [3]),
            ("a.sh", "echo 'a\\'\n# b\n", [2]),
            ("a.fish", "echo 'it\\'s\n# second'\n# trailing\n", [3]),
        )
        for name, text, expected in cases:
            with self.subTest(name=name, text=text):
                self.assertEqual(list(findings(Path(name), text)), expected)

    def test_heredocs(self):
        cases = (
            ('out=$(python3 - "$x" <<\'PY\' || exit 1\n"""doc"""\ns = "# data"  # note\nPY\n)\n',
             [2, 3]),
            ("python3 - <<PY\ns = 'it\\'s # data'\nPY\necho \"a\n# b\"\n", []),
            ("cat <<-EOF > conf\n\tvalue # note\n\tEOF\necho \"a\n# b\"\n", [2]),
            ("cat <<EOF\nEOF \nx\nEOF\necho \"a\n# b\"\n", []),
            ("cat <<< '# here' # trailing\n", [1]),
            ("python3 - <<-'PY'\n\tif True:\n\t    print(1)\n\tPY\n", []),
            ("python3 - <<-'PY'\n\t\"\"\"doc\"\"\"\n\tprint(1)\n\tPY\necho \"a\n# b\"\n", [2]),
            ('cat <<<word\necho "a\n# b"\n', []),
            ("cat <<EOF\na b # note\nEOF\n", [2]),
            ("cat <<EOF\na\nb \"\n# open\"", [4]),
        )
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(list(findings(Path("a.sh"), text)), expected)

    def test_line_comments(self):
        for name in ("a.properties", ".gitignore", ".dockerignore", "Containerfile", "a.service",
                     "a.container", "a.pod", "a.volume", "a.conf"):
            self.assertEqual(list(findings(Path(name), "  # comment\nkey=a#b")), [1])
        for name in ("a.service", "a.container", "a.pod", "a.volume"):
            self.assertEqual(list(findings(Path(name), "; comment")), [1])

    def test_directives(self):
        for name, directive in (("ci.sh", "#!/bin/sh"), ("a.py", "#!/usr/bin/env python3"),
                                ("_clove.zsh", "#compdef clove")):
            with patch.object(Path, "read_text", return_value=directive + "\n"):
                self.assertTrue(check(Path(name)))
            with patch.object(Path, "read_text", return_value="\n" + directive + "\n"), \
                    patch("sys.stderr"):
                self.assertFalse(check(Path(name)))

    def test_escaped_hash(self):
        text = "echo \\#literal;#note\n"
        self.assertEqual(list(findings(Path("a.sh"), text)), [1])

    def test_documentation_and_data(self):
        for name in ("Cargo.lock", "man/clove.1", "README.md", "profile.json"):
            self.assertTrue(check(Path(name)))

    @patch("subprocess.check_output", return_value=b"tools/no_comments.py\0gone.rs\0")
    def test_clean_run(self, files):
        self.assertEqual(main(), 0)
        files.assert_called_once()

    @patch("subprocess.check_output", return_value=b"tools/no_comments.py\0")
    def test_diagnostics(self, files):
        for source, expected in (("x = 1\n# note", ":2: code comments"), ("if :", "invalid syntax")):
            with patch.object(Path, "read_text", return_value=source), patch("sys.stderr", new_callable=StringIO) as errors:
                self.assertEqual(main(), 1)
                self.assertIn("tools/no_comments.py", errors.getvalue())
                self.assertIn(expected, errors.getvalue())
        self.assertEqual(files.call_count, 2)

    def test_coverage_output_ignored(self):
        tools = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            shutil.copy(tools.parent / ".gitignore", root / ".gitignore")
            (root / ".coverage").write_bytes(b"SQLite format 3\0\x95\xff")
            (root / "coverage").mkdir()
            (root / "coverage" / "python.xml").write_text("<coverage/>\n")
            (root / "coverage" / "lcov.info").write_text("TN:\n")
            (root / "new.rs").write_text("fn f() {}\n")
            lint = [sys.executable, "-B", str(tools / "no_comments.py")]
            clean = subprocess.run(lint, cwd=root, capture_output=True, text=True)
            self.assertEqual((clean.returncode, clean.stderr), (0, ""))
            (root / "new.rs").write_text("// note\n")
            dirty = subprocess.run(lint, cwd=root, capture_output=True, text=True)
            self.assertEqual(dirty.returncode, 1)
            self.assertIn("new.rs:1: code comments", dirty.stderr)

    def test_unknown_type(self):
        with self.assertRaises(ValueError):
            list(findings(Path("source.new"), "text"))


if __name__ == "__main__":
    unittest.main()
