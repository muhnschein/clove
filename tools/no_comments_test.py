import unittest
from pathlib import Path
from unittest.mock import patch

from no_comments import check, findings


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
        for name in ("a.properties", ".gitignore", "a.service"):
            self.assertEqual(list(findings(Path(name), "  # comment\nkey=a#b")), [1])
        self.assertEqual(list(findings(Path("a.service"), "; comment")), [1])

    def test_directives(self):
        for name, directive in (("ci.sh", "#!/bin/sh"), ("a.py", "#!/usr/bin/env python3"),
                                ("_clove.zsh", "#compdef clove")):
            with patch.object(Path, "read_text", return_value=directive + "\n"):
                self.assertTrue(check(Path(name)))
            with patch.object(Path, "read_text", return_value="\n" + directive + "\n"):
                with patch("sys.stderr"):
                    self.assertFalse(check(Path(name)))

    def test_unknown_type(self):
        with self.assertRaises(ValueError):
            list(findings(Path("source.new"), "text"))


if __name__ == "__main__":
    unittest.main()
