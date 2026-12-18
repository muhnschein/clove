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

    def test_line_comments(self):
        for name in ("a.properties", ".gitignore", "a.service", "a.conf"):
            self.assertEqual(list(findings(Path(name), "  # comment\nkey=a#b")), [1])
        self.assertEqual(list(findings(Path("a.service"), "; comment")), [1])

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
        for name in ("Cargo.lock", "man/clove.1", "README.md"):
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

    def test_unknown_type(self):
        with self.assertRaises(ValueError):
            list(findings(Path("source.new"), "text"))


if __name__ == "__main__":
    unittest.main()
