"""Tests for scripts/package_submission.py: the files we upload must carry the names the
assignment asks for, hold only committed files, and fail loudly instead of packaging nothing."""

import importlib.util
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

# scripts/ is not a package, so load the script from its path.
_PATH = Path(__file__).resolve().parent.parent / "scripts" / "package_submission.py"
_SPEC = importlib.util.spec_from_file_location("package_submission", _PATH)
package_submission = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(package_submission)


def make_repo(path: Path, files: dict[str, str], tag: str = "final-report") -> Path:
    """A tiny git repository with `files` committed and tagged, plus one untracked file."""
    path.mkdir(parents=True)
    git = ["git", "-C", str(path), "-c", "user.name=Test", "-c", "user.email=test@example.com"]
    subprocess.run([*git, "init", "-q"], check=True)  # noqa: S603
    for name, text in files.items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(text, encoding="utf-8")
    subprocess.run([*git, "add", "."], check=True)  # noqa: S603
    subprocess.run([*git, "commit", "-q", "-m", "init"], check=True)  # noqa: S603
    subprocess.run([*git, "tag", tag], check=True)  # noqa: S603
    # Not committed, so it must never reach a submission zip.
    (path / ".env").write_text("SECRET=1", encoding="utf-8")
    return path


class NamesTest(unittest.TestCase):
    def test_report_name_follows_the_assignment(self):
        # DescriptivePhrase_ProjReport: an underscore, then ProjReport.
        self.assertTrue(package_submission.REPORT_NAME.endswith("_ProjReport.pdf"))
        self.assertNotIn(" ", package_submission.REPORT_NAME)


class PackageTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.research = make_repo(
            self.tmp / "research", {"report/main.tex": "tex", "datasets/a.csv": "x", "README.md": "r"}
        )
        self.backend = make_repo(self.tmp / "backend", {"app/main.py": "print()"})
        self.frontend = make_repo(self.tmp / "frontend", {"index.html": "<p>"})
        self.pdf = self.tmp / "main.pdf"
        self.pdf.write_bytes(b"%PDF-1.5")

    def tearDown(self):
        self._tmp.cleanup()

    def run_package(self, ref="final-report"):
        return package_submission.package(
            self.research, self.backend, self.frontend, ref, self.pdf, self.tmp / "out"
        )

    def test_builds_three_files_with_committed_files_only(self):
        report, source, artifacts = self.run_package()
        self.assertEqual(report.read_bytes(), b"%PDF-1.5")
        with zipfile.ZipFile(source) as z:
            names = set(z.namelist())
        self.assertIn("report-source/report/main.tex", names)
        self.assertNotIn("report-source/datasets/a.csv", names)
        with zipfile.ZipFile(artifacts) as z:
            names = set(z.namelist())
        for expected in [
            "workforce-ops-research/datasets/a.csv",
            "workforce-ops-backend/app/main.py",
            "workforce-ops-frontend/index.html",
        ]:
            self.assertIn(expected, names)
        self.assertFalse(any(n.endswith(".env") for n in names))

    def test_missing_tag_fails_instead_of_packaging_nothing(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_package(ref="no-such-tag")

    def test_missing_pdf_fails(self):
        self.pdf.unlink()
        with self.assertRaises(FileNotFoundError):
            self.run_package()


if __name__ == "__main__":
    unittest.main()
