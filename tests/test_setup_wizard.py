"""Automated tests for the interactive Quick-Start & onboarding wizard (setup.sh)."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SETUP_SCRIPT = PROJECT_ROOT / "setup.sh"


_APP_ENV_PREFIXES = (
    "LLM_",
    "ANTHROPIC_",
    "OPENAI_",
    "OPENROUTER_",
    "OLLAMA_",
    "TELEGRAM_",
    "LOKI_",
    "VECTOR_",
    "PFSENSE_",
    "ROUTER_",
    "FRITZBOX_",
    "ANALYSIS_",
    "MAX_CATCHUP_",
    "MONITORING_",
    "ONBOARDING_",
    "WAN_",
    "OUTBOUND_",
    "AUTH_EVENT_",
    "ALERT_DEDUP_",
    "MAX_PROMPT_",
    "WHITELIST_",
    "KNOWN_",
    "ENABLE_",
    "ENDPOINT_",
    "AI_REPORT_",
    "DHCP_",
)


def _base_env(**overrides: str) -> dict[str, str]:
    # Strip workspace .env variables (e.g. auto-loaded by VS Code Test Explorer) so tests stay hermetic
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(_APP_ENV_PREFIXES)
    }
    env["NO_COLOR"] = "1"
    env["PFSENSEMON_SKIP_DOCKER_CHECK"] = "1"
    env["PFSENSEMON_ENV_ONLY"] = "1"
    env.update(overrides)
    return env


def test_setup_sh_syntax_and_macos_bash32_compatibility() -> None:
    """Verify setup.sh is executable, passes bash -n, and avoids Bash 4+ only constructs."""
    assert SETUP_SCRIPT.exists(), "setup.sh must exist in project root"
    assert os.access(SETUP_SCRIPT, os.X_OK), "setup.sh must have executable permissions (+x)"

    res = subprocess.run(
        ["/bin/bash", "-n", str(SETUP_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"bash -n failed: {res.stderr}"

    content = SETUP_SCRIPT.read_text(encoding="utf-8")
    # Ensure no Bash 4+ associative arrays or case-modification expansions that break macOS /bin/bash 3.2
    assert "declare -A" not in content
    assert "readarray" not in content
    assert "mapfile" not in content
    assert not re.search(r"\$\{[a-zA-Z0-9_]+\^\^\}", content), "Avoid ${var^^} for macOS Bash 3.2 compatibility"


def test_setup_sh_help_and_version() -> None:
    """Verify --help and --version flags return 0 and expected output."""
    help_res = subprocess.run(
        ["/bin/bash", str(SETUP_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        env=_base_env(),
        check=False,
    )
    assert help_res.returncode == 0
    assert "--check" in help_res.stdout
    assert "--test-only" in help_res.stdout
    assert "--non-interactive" in help_res.stdout

    ver_res = subprocess.run(
        ["/bin/bash", str(SETUP_SCRIPT), "--version"],
        capture_output=True,
        text=True,
        env=_base_env(),
        check=False,
    )
    assert ver_res.returncode == 0
    assert "setup.sh version" in ver_res.stdout


def test_setup_sh_non_interactive_generates_0600_env_and_backup(tmp_path: Path) -> None:
    """Verify --non-interactive writes .env with 0600 permissions and creates .env.bak on re-run."""
    env_file = tmp_path / ".env"

    res1 = subprocess.run(
        ["/bin/bash", str(SETUP_SCRIPT), "--non-interactive", "--env-file", str(env_file)],
        capture_output=True,
        text=True,
        env=_base_env(
            LLM_PROVIDER="openai",
            LLM_BASE_URL="http://host.docker.internal:1234/v1",
            LLM_MODEL="google/gemma-4-12b",
            TELEGRAM_BOT_TOKEN="123456789:AAF_dummy_test_token_value",
            TELEGRAM_CHAT_ID="123456789",
        ),
        check=False,
    )
    assert res1.returncode == 0, f"setup.sh failed: {res1.stderr}\n{res1.stdout}"
    assert env_file.exists()

    mode = stat.S_IMODE(env_file.stat().st_mode)
    assert mode == 0o600, f"Expected 0600 permissions on .env, got {oct(mode)}"

    text1 = env_file.read_text(encoding="utf-8")
    assert "LLM_PROVIDER=openai" in text1
    assert "LLM_MODEL=google/gemma-4-12b" in text1
    assert "TELEGRAM_CHAT_ID=123456789" in text1

    # Re-run with a different model and verify .env.bak is created with 0600 permissions
    res2 = subprocess.run(
        ["/bin/bash", str(SETUP_SCRIPT), "--non-interactive", "--env-file", str(env_file)],
        capture_output=True,
        text=True,
        env=_base_env(
            LLM_PROVIDER="ollama",
            LLM_MODEL="qwen2.5:14b",
        ),
        check=False,
    )
    assert res2.returncode == 0
    bak_file = tmp_path / ".env.bak"
    assert bak_file.exists(), "Expected .env.bak to be created when .env already exists"
    assert stat.S_IMODE(bak_file.stat().st_mode) == 0o600
    assert "LLM_MODEL=google/gemma-4-12b" in bak_file.read_text(encoding="utf-8")
    assert "LLM_MODEL=qwen2.5:14b" in env_file.read_text(encoding="utf-8")


def test_setup_sh_check_mode_validates_env(tmp_path: Path) -> None:
    """Verify --check succeeds on valid .env and fails on missing or invalid .env."""
    missing_env = tmp_path / "missing.env"
    res_missing = subprocess.run(
        ["/bin/bash", str(SETUP_SCRIPT), "--check", "--env-file", str(missing_env)],
        capture_output=True,
        text=True,
        env=_base_env(),
        check=False,
    )
    assert res_missing.returncode != 0

    valid_env = tmp_path / ".env"
    valid_env.write_text(
        "LLM_PROVIDER=ollama\n"
        "LLM_MODEL=qwen2.5:14b\n"
        "TELEGRAM_BOT_TOKEN=123456789:AAF_dummy_test_token_value\n"
        "TELEGRAM_CHAT_ID=123456789\n",
        encoding="utf-8",
    )
    res_valid = subprocess.run(
        ["/bin/bash", str(SETUP_SCRIPT), "--check", "--env-file", str(valid_env)],
        capture_output=True,
        text=True,
        env=_base_env(),
        check=False,
    )
    assert res_valid.returncode == 0, f"Expected --check to pass: {res_valid.stderr}"

    invalid_env = tmp_path / "invalid.env"
    invalid_env.write_text("LLM_PROVIDER=unsupported_vendor\n", encoding="utf-8")
    res_invalid = subprocess.run(
        ["/bin/bash", str(SETUP_SCRIPT), "--check", "--env-file", str(invalid_env)],
        capture_output=True,
        text=True,
        env=_base_env(),
        check=False,
    )
    assert res_invalid.returncode != 0


def test_setup_sh_interactive_lm_studio_model_autodiscovery(tmp_path: Path) -> None:
    """Verify interactive wizard probes localhost:/v1/models and writes host.docker.internal into .env."""

    class _MockModelsHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/v1/models":
                payload = {
                    "object": "list",
                    "data": [
                        {"id": "google/gemma-4-12b"},
                        {"id": "qwen/qwen3.5-9b"},
                    ],
                }
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), _MockModelsHandler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        env_file = tmp_path / ".env"
        # Interactive answers:
        # 1 -> Choose pfSense / OPNsense router backend
        # 1 -> Choose LM Studio
        # <port> -> Custom LM Studio port on host
        # 2 -> Select 2nd discovered model (qwen/qwen3.5-9b)
        # English -> Report language
        # Y -> Enable GeoIP
        # 1234567890:AAF-replace-with-your-botfather-token -> Keep placeholder token (skips external network call)
        # 123456789 -> Telegram Chat ID
        # N -> Skip advanced settings
        user_inputs = "\n".join(
            [
                "1",
                "1",
                str(port),
                "2",
                "English",
                "Y",
                "1234567890:AAF-replace-with-your-botfather-token",
                "123456789",
                "N",
                "",
            ]
        )

        res = subprocess.run(
            ["/bin/bash", str(SETUP_SCRIPT), "--env-file", str(env_file)],
            input=user_inputs,
            capture_output=True,
            text=True,
            env=_base_env(),
            check=False,
        )
        assert res.returncode == 0, f"Interactive wizard failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        assert env_file.exists()

        env_content = env_file.read_text(encoding="utf-8")
        assert "LLM_PROVIDER=openai" in env_content
        assert f"LLM_BASE_URL=http://host.docker.internal:{port}/v1" in env_content
        assert "LLM_MODEL=qwen/qwen3.5-9b" in env_content
        assert "LLM_TIMEOUT_SECONDS=240" in env_content
        assert "AI_REPORT_LANGUAGE=English" in env_content
        assert "ENABLE_GEOIP=true" in env_content
    finally:
        server.shutdown()
        server.server_close()


def test_setup_sh_interactive_minimax_clears_conflicting_llm_vars(tmp_path: Path) -> None:
    """When choosing MiniMax Cloud in setup.sh, local LLM_* variables must be cleared to prevent conflicts."""
    env_file = tmp_path / ".env"
    # Pre-populate with old/stale LM Studio variables to simulate reconfiguration
    env_file.write_text(
        "LLM_PROVIDER=openai\n"
        "LLM_BASE_URL=http://host.docker.internal:1234/v1\n"
        "LLM_MODEL=google/gemma-4-12b\n"
        "LLM_API_KEY=not-needed\n",
        encoding="utf-8",
    )

    # Answers:
    # 2 -> Reconfigure .env
    # 1 -> Choose pfSense / OPNsense router backend
    # 3 -> MiniMax Cloud
    # sk-ant-dummy-minimax-key-test -> MiniMax API key
    # MiniMax-M3 -> Model name
    # Italian -> Report language
    # Y -> GeoIP
    # 1234567890:AAF-replace-with-your-botfather-token -> Placeholder token
    # 123456789 -> Chat ID
    # N -> Skip advanced settings
    user_inputs = "\n".join(
        [
            "2",
            "1",
            "3",
            "sk-ant-dummy-minimax-key-test",
            "MiniMax-M3",
            "Italian",
            "Y",
            "1234567890:AAF-replace-with-your-botfather-token",
            "123456789",
            "N",
            "",
        ]
    )

    res = subprocess.run(
        ["/bin/bash", str(SETUP_SCRIPT), "--env-file", str(env_file)],
        input=user_inputs,
        capture_output=True,
        text=True,
        env=_base_env(),
        check=False,
    )
    assert res.returncode == 0, f"Wizard failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"

    content = env_file.read_text(encoding="utf-8")
    assert "LLM_PROVIDER=anthropic" in content
    assert "ANTHROPIC_BASE_URL=https://api.minimax.io/anthropic" in content
    assert "ANTHROPIC_MODEL=MiniMax-M3" in content
    assert "ANTHROPIC_API_KEY=sk-ant-dummy-minimax-key-test" in content
    # Crucial: local LLM variables must be empty to avoid routing conflicts
    assert "LLM_BASE_URL=\n" in content or "LLM_BASE_URL=" not in content or re.search(r"LLM_BASE_URL=\s*\n", content)
    assert "LLM_API_KEY=\n" in content or "LLM_API_KEY=" not in content or re.search(r"LLM_API_KEY=\s*\n", content)


def test_setup_sh_interactive_fritzbox_mode_and_non_interactive_flag(tmp_path: Path) -> None:
    """Verify setup.sh supports interactive and --non-interactive --router fritzbox modes."""
    env_file = tmp_path / ".env.fb"
    user_inputs = "\n".join(
        [
            "2",  # AVM FRITZ!Box Standalone
            "192.168.178.1",  # FRITZ!Box IP
            "49443",  # TR-064 TLS port
            "fritzboxmon",  # TR-064 user
            "dummy-fritz-pass",  # TR-064 password
            "fritzbox-7530",  # Router label
            "3",  # MiniMax Cloud
            "sk-ant-dummy-minimax-key-test",
            "MiniMax-M3",
            "Italian",
            "Y",
            "1234567890:AAF-replace-with-your-botfather-token",
            "123456789",
            "N",
            "",
        ]
    )

    res = subprocess.run(
        ["/bin/bash", str(SETUP_SCRIPT), "--env-file", str(env_file)],
        input=user_inputs,
        capture_output=True,
        text=True,
        env=_base_env(),
        check=False,
    )
    assert res.returncode == 0, f"Interactive FRITZ!Box wizard failed:\n{res.stdout}\n{res.stderr}"
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600
    content = env_file.read_text(encoding="utf-8")
    assert "ROUTER_SOURCE=fritzbox" in content
    assert "FRITZBOX_HOST=192.168.178.1" in content
    assert "FRITZBOX_PORT=49443" in content
    assert "FRITZBOX_USER=fritzboxmon" in content
    assert "FRITZBOX_ROUTER_NAME=fritzbox-7530" in content
    token_match = re.search(r"^FRITZBOX_INGEST_TOKEN=(.+)$", content, re.MULTILINE)
    assert token_match is not None and len(token_match.group(1).strip()) >= 16

    env_ni = tmp_path / ".env.fb.ni"
    res_ni = subprocess.run(
        [
            "/bin/bash",
            str(SETUP_SCRIPT),
            "--non-interactive",
            "--router",
            "fritzbox",
            "--env-file",
            str(env_ni),
        ],
        capture_output=True,
        text=True,
        env=_base_env(FRITZBOX_HOST="192.168.178.254", FRITZBOX_USER="audituser"),
        check=False,
    )
    assert res_ni.returncode == 0, f"--non-interactive --router fritzbox failed: {res_ni.stderr}"
    ni_text = env_ni.read_text(encoding="utf-8")
    assert "ROUTER_SOURCE=fritzbox" in ni_text
    assert "FRITZBOX_HOST=192.168.178.254" in ni_text
    assert "FRITZBOX_USER=audituser" in ni_text


def test_setup_sh_isolated_fritzbox_defaults(tmp_path: Path) -> None:
    """Verify --isolated defaults to fritzbox, alternate ports (3101/5144), and generates a token."""
    help_res = subprocess.run(
        ["/bin/bash", str(SETUP_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        env=_base_env(),
        check=False,
    )
    assert help_res.returncode == 0
    assert "--isolated" in help_res.stdout
    assert "--router" in help_res.stdout

    env_iso = tmp_path / ".env.fritzbox"
    res = subprocess.run(
        [
            "/bin/bash",
            str(SETUP_SCRIPT),
            "--isolated",
            "--non-interactive",
            "--env-file",
            str(env_iso),
        ],
        capture_output=True,
        text=True,
        env=_base_env(),
        check=False,
    )
    assert res.returncode == 0, f"--isolated failed: {res.stderr}\n{res.stdout}"
    assert stat.S_IMODE(env_iso.stat().st_mode) == 0o600
    text = env_iso.read_text(encoding="utf-8")
    assert "ROUTER_SOURCE=fritzbox" in text
    assert "LOKI_HTTP_PORT=3101" in text
    assert "VECTOR_ENDPOINT_PORT=5144" in text
    assert "VECTOR_FRITZBOX_PORT=5143" in text
    token_match = re.search(r"^FRITZBOX_INGEST_TOKEN=(.+)$", text, re.MULTILINE)
    assert token_match is not None and len(token_match.group(1).strip()) >= 16

