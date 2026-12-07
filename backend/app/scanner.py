
"""SBOM generation for ReachGuard using cdxgen."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_PROJECT_DIR = REPO_ROOT / "sample-project"
OUTPUT_DIR = REPO_ROOT / "output"

CDXGEN_TIMEOUT_SECONDS = 180

PROJECT_MANIFESTS = {
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "pyproject.toml",
    "Pipfile",
    "poetry.lock",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "go.mod",
    "Cargo.toml",
    "Gemfile",
    "composer.json",
}


class ScanError(Exception):
    """Raised when SBOM generation fails."""


def validate_target(target: Path) -> Path:
    """Validate a supported project directory."""

    target = Path(target).resolve()

    if not target.exists() or not target.is_dir():
        raise ScanError("The selected project directory does not exist.")

    if not any(
        (target / manifest).is_file()
        for manifest in PROJECT_MANIFESTS
    ):
        raise ScanError(
            "No supported project manifest was found in the project root."
        )

    return target


def _find_executable(name: str) -> str | None:
    """Find an installed command, including Windows .cmd launchers."""

    candidates = [f"{name}.cmd", name] if os.name == "nt" else [name]

    for candidate in candidates:
        found = shutil.which(candidate)
        if found:
            return found

    return None


def _cdxgen_command(target: Path, output: Path) -> list[str]:
    """Build a command that lets cdxgen detect the project ecosystem."""

    cdxgen = _find_executable("cdxgen")
    npx = _find_executable("npx")

    if cdxgen:
        base = [cdxgen]
    elif npx:
        base = [npx, "--yes", "@cyclonedx/cdxgen"]
    else:
        raise ScanError(
            "cdxgen was not found. Install it using "
            "npm install -g @cyclonedx/cdxgen"
        )

    return base + ["-o", str(output), str(target)]


def generate_sbom(
    target: Path | None = None,
    output_path: Path | None = None,
) -> Path:
    """Generate a fresh CycloneDX SBOM for a supported project."""

    if target is None:
        target = SAMPLE_PROJECT_DIR

    target = validate_target(target)

    if output_path is None:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        output_path = OUTPUT_DIR / "sbom.cdx.json"

    output_path = Path(output_path).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Prevent an old SBOM from being mistaken for the current result.
    if output_path.exists():
        output_path.unlink()

    command = _cdxgen_command(target, output_path)

    try:
        result = subprocess.run(
            command,
            cwd=target,
            capture_output=True,
            text=True,
            timeout=CDXGEN_TIMEOUT_SECONDS,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanError(
            f"SBOM generation timed out after "
            f"{CDXGEN_TIMEOUT_SECONDS} seconds."
        ) from exc
    except OSError as exc:
        raise ScanError(f"Could not start cdxgen: {exc}") from exc

    if result.returncode != 0:
        error = (result.stderr or result.stdout or "").strip()[-1000:]
        raise ScanError(f"cdxgen failed: {error}")

    if not output_path.is_file():
        raise ScanError("cdxgen completed without producing an SBOM.")

    return output_path


"""Safe cdxgen execution for ReachGuard.

Only a fixed, pre-configured sample project can be scanned. No user input
ever reaches the command line, and no shell string is built.
"""


# from __future__ import annotations

# import os
# import shutil
# import subprocess
# from pathlib import Path

# REPO_ROOT = Path(__file__).resolve().parents[2]
# SAMPLE_PROJECT_DIR = (REPO_ROOT / "sample-project").resolve()
# OUTPUT_DIR = (REPO_ROOT / "output").resolve()
# SBOM_PATH = OUTPUT_DIR / "sbom.cdx.json"

# CDXGEN_TIMEOUT_SECONDS = 180


# class ScanError(Exception):
#     """Raised when SBOM generation fails in a way the API should report."""


# def validate_target(target: Path = SAMPLE_PROJECT_DIR) -> Path:
#     """Confirm the target is the configured sample project and looks like Node.js."""
#     target = target.resolve()
#     if target != SAMPLE_PROJECT_DIR:
#         raise ScanError("Only the configured sample project may be scanned.")
#     if not target.is_dir():
#         raise ScanError(f"Sample project folder not found: {target}")
#     if not (target / "package.json").is_file():
#         raise ScanError("Sample project has no package.json.")
#     return target


# def _find_executable(name: str) -> str | None:
#     """Return the full path to a tool, preferring the .cmd launcher on Windows.

#     npm installs tools like cdxgen/npx as .cmd files on Windows; subprocess
#     cannot start the extensionless shell shim, which causes WinError 2.
#     """
#     candidates = [f"{name}.cmd", name] if os.name == "nt" else [name]
#     for candidate in candidates:
#         found = shutil.which(candidate)
#         if found:
#             return found
#     return None


# def _cdxgen_command(target: Path, output: Path) -> list[str]:
#     """Build the cdxgen argument list (never a shell string)."""
#     cdxgen = _find_executable("cdxgen")
#     npx = _find_executable("npx")
#     if cdxgen:
#         base = [cdxgen]
#     elif npx:
#         base = [npx, "--yes", "@cyclonedx/cdxgen"]
#     else:
#         raise ScanError(
#             "cdxgen not found. Install it with: npm install -g @cyclonedx/cdxgen"
#         )
#     return base + ["-t", "js", "-o", str(output), str(target)]


# def generate_sbom() -> Path:
#     """Run cdxgen on the sample project and return the path to the SBOM JSON."""
#     target = validate_target()
#     OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
#     if SBOM_PATH.exists():
#         SBOM_PATH.unlink()  # never return a stale SBOM from a previous run

#     cmd = _cdxgen_command(target, SBOM_PATH)
#     try:
#         result = subprocess.run(
#             cmd,
#             cwd=target,
#             capture_output=True,
#             text=True,
#             timeout=CDXGEN_TIMEOUT_SECONDS,
#             shell=False,
#             check=False,
#         )
#     except subprocess.TimeoutExpired as exc:
#         raise ScanError(f"cdxgen timed out after {CDXGEN_TIMEOUT_SECONDS}s.") from exc
#     except OSError as exc:
#         raise ScanError(f"Could not start cdxgen: {exc}") from exc

#     if result.returncode != 0:
#         tail = (result.stderr or "").strip()[-500:]
#         raise ScanError(f"cdxgen failed (exit {result.returncode}): {tail}")
#     if not SBOM_PATH.is_file():
#         raise ScanError("cdxgen finished but no SBOM file was produced.")
#     return SBOM_PATH
