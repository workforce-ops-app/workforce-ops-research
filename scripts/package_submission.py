"""Build the files each teammate uploads to Canvas for the final report.

The course assignment asks every team member to submit, separately:
  1. the report, named DescriptivePhrase_ProjReport.PDF,
  2. the LaTeX source in a zip archive,
  3. all datasets and artifacts (source code, scripts) in a zip archive.

Everything is taken from one git tag (default "final-report") with `git archive`, so only
committed files go in: no .env, no local caches, no unredacted evidence kept outside git.

Usage, from this repository's root, after building the PDF (report/README.md, "Building"):
    python scripts/package_submission.py
    python scripts/package_submission.py --ref final-report --out dist/submission

The backend and frontend checkouts are expected beside this one (../workforce-ops-backend and
../workforce-ops-frontend); pass --backend and --frontend to point elsewhere. Each needs the
tag fetched (git fetch --tags).
"""

import argparse
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

# The descriptive phrase, written once so the three file names always match.
PHRASE = "SecureWorkforceOperations"
REPORT_NAME = f"{PHRASE}_ProjReport.pdf"
SOURCE_NAME = f"{PHRASE}_LaTeXSource.zip"
ARTIFACTS_NAME = f"{PHRASE}_Artifacts.zip"

ROOT = Path(__file__).resolve().parent.parent


def git_archive(repo: Path, ref: str, prefix: str, target: Path, *paths: str) -> None:
    """Write the committed files of `repo` at `ref` (optionally only `paths`) to a zip.

    Every entry starts with `prefix`, so several repositories can share one archive.
    Fails if the ref does not exist, so a missing tag is never packaged as an empty zip.
    """
    # A fixed git command on our own checkouts; only the ref and paths vary.
    command = ["git", "-C", str(repo), "archive", "--format=zip", f"--prefix={prefix}", "-o", str(target)]
    subprocess.run([*command, ref, *paths], check=True)  # noqa: S603, S607


def merge_zips(parts: list[Path], target: Path) -> int:
    """Copy every entry of each zip in `parts` into one new zip; return the entry count."""
    count = 0
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as out:
        for part in parts:
            with zipfile.ZipFile(part) as src:
                for info in src.infolist():
                    out.writestr(info, src.read(info))
                    count += 1
    return count


def package(research: Path, backend: Path, frontend: Path, ref: str, pdf: Path, out: Path) -> list[Path]:
    """Build the three submission files in `out` and return their paths."""
    if not pdf.is_file():
        raise FileNotFoundError(f"{pdf} not found: build the report first (report/README.md)")
    out.mkdir(parents=True, exist_ok=True)

    # 1. The report, under the name the assignment asks for.
    report = out / REPORT_NAME
    shutil.copyfile(pdf, report)

    # 2. The LaTeX source: only the committed report/ folder.
    source = out / SOURCE_NAME
    git_archive(research, ref, "report-source/", source, "report")

    # 3. The datasets and artifacts: all three repositories, each in its own folder.
    artifacts = out / ARTIFACTS_NAME
    with tempfile.TemporaryDirectory() as tmp:
        parts = []
        for name, repo in [
            ("workforce-ops-research", research),
            ("workforce-ops-backend", backend),
            ("workforce-ops-frontend", frontend),
        ]:
            part = Path(tmp) / f"{name}.zip"
            git_archive(repo, ref, f"{name}/", part)
            parts.append(part)
        merge_zips(parts, artifacts)
    return [report, source, artifacts]


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--ref", default="final-report", help="tag or commit to package (default final-report)"
    )
    parser.add_argument("--backend", type=Path, default=ROOT.parent / "workforce-ops-backend")
    parser.add_argument("--frontend", type=Path, default=ROOT.parent / "workforce-ops-frontend")
    parser.add_argument("--pdf", type=Path, default=ROOT / "report" / "main.pdf")
    parser.add_argument("--out", type=Path, default=ROOT / "dist" / "submission")
    args = parser.parse_args()
    try:
        files = package(ROOT, args.backend, args.frontend, args.ref, args.pdf, args.out)
    except (FileNotFoundError, subprocess.CalledProcessError) as err:
        print(f"Not packaged: {err}", file=sys.stderr)
        return 1
    for path in files:
        print(f"{path.stat().st_size / 1_000_000:8.1f} MB  {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
