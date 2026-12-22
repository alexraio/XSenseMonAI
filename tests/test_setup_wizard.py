"""Automated tests for the thin Docker Compose launcher (setup.sh)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SETUP_SCRIPT = PROJECT_ROOT / "setup.sh"


def _run_setup(*args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["XSENSEMON_DRY_RUN"] = "1"
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["bash", str(SETUP_SCRIPT), *args],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def test_setup_script_syntax_size_and_compatibility() -> None:
    """Verify setup.sh is executable, compact, bash-3.2 safe, and passes syntax/shellcheck."""
    assert SETUP_SCRIPT.exists(), "setup.sh must exist in project root"
    assert os.access(SETUP_SCRIPT, os.X_OK), "setup.sh must have executable permissions (+x)"

    syntax = subprocess.run(
        ["bash", "-n", str(SETUP_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert syntax.returncode == 0, f"bash -n failed: {syntax.stderr}"

    content = SETUP_SCRIPT.read_text(encoding="utf-8")
    assert len(content.splitlines()) <= 150, "setup.sh should stay a thin launcher (~100 lines)"
    assert not re.search(r"\bdeclare\s+-[a-zA-Z]*[An]\b", content)
    assert "mapfile" not in content
    assert "readarray" not in content

    shellcheck = shutil.which("shellcheck")
    if shellcheck:
        lint = subprocess.run(
            [shellcheck, str(SETUP_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert lint.returncode == 0, f"shellcheck failed:\n{lint.stdout}\n{lint.stderr}"


def test_setup_script_version_and_help_flags() -> None:
    """Verify --version and --help expose only the thin launcher interface."""
    ver_res = _run_setup("--version")
    assert ver_res.returncode == 0
    assert "setup.sh version 2.0.0" in ver_res.stdout

    help_res = _run_setup("--help")
    assert help_res.returncode == 0
    assert "--dev" in help_res.stdout
    assert "--no-pull" in help_res.stdout
    for removed_flag in ("--isolated", "--router", "--test-only", "--non-interactive", "--check"):
        assert removed_flag not in help_res.stdout


def test_setup_script_dry_run_modes_and_unknown_flags() -> None:
    """Verify standalone, --no-pull, --dev dry-run commands and rejection of legacy flags."""
    standalone = _run_setup()
    assert standalone.returncode == 0, standalone.stderr
    assert "[dry-run] docker compose pull" in standalone.stdout
    assert "[dry-run] docker compose up -d" in standalone.stdout
    assert "docker-compose.dev.yml" not in standalone.stdout

    no_pull = _run_setup("--no-pull")
    assert no_pull.returncode == 0, no_pull.stderr
    assert "docker compose pull" not in no_pull.stdout
    assert "[dry-run] docker compose up -d" in no_pull.stdout

    dev = _run_setup("--dev")
    assert dev.returncode == 0, dev.stderr
    assert "docker compose pull" not in dev.stdout
    assert "[dry-run] docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build" in dev.stdout

    legacy = _run_setup("--isolated")
    assert legacy.returncode != 0
    assert "unknown option '--isolated'" in legacy.stderr
