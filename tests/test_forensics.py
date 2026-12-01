"""Zero-network unit tests for windows-forensics-toolkit."""

import py_compile
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from file_defanger import defang_indicator, refang_indicator


def test_all_modules_compile_cleanly():
    py_files = sorted(ROOT.glob("*.py"))
    assert len(py_files) >= 5
    for py_file in py_files:
        py_compile.compile(str(py_file), doraise=True)


def test_defang_and_refang_roundtrip():
    raw = "Check http://malicious.example.com/drop.exe or evil@phish.org"
    defanged = defang_indicator(raw)
    assert "hxxp://" in defanged
    assert "[.]" in defanged
    assert "[at]" in defanged
    assert refang_indicator(defanged) == raw
