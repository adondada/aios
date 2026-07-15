from __future__ import annotations

import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "assistant"))

from assistantd import (  # noqa: E402
    AssistantBroker,
    LlamaRunner,
    format_model_prompt,
    parse_llama_output,
)
from client import AssistantUnavailable, ask  # noqa: E402
from protocol import PROTOCOL_VERSION, ProtocolError, validate_request  # noqa: E402


def request(message: str = "What does encryption do?") -> dict[str, object]:
    return validate_request(
        {
            "version": PROTOCOL_VERSION,
            "type": "chat",
            "surface": "installer",
            "page": "storage",
            "message": message,
            "choices": {"shell_id": "xfce", "web_policy": "ask"},
        }
    )


class ProtocolTests(unittest.TestCase):
    def test_request_accepts_only_the_narrow_chat_schema(self) -> None:
        validated = request()
        self.assertEqual(validated["surface"], "installer")
        with self.assertRaises(ProtocolError):
            validate_request({**validated, "tool": "read_file"})
        with self.assertRaises(ProtocolError):
            validate_request({**validated, "type": "command"})

    def test_credential_fields_are_rejected_from_installer_context(self) -> None:
        unsafe = request()
        unsafe["choices"] = {"username": "alice", "password": "do-not-send"}
        with self.assertRaisesRegex(ProtocolError, "credential fields"):
            validate_request(unsafe)

    def test_control_characters_and_oversized_messages_are_rejected(self) -> None:
        with self.assertRaises(ProtocolError):
            request("hello\x1b[31m")
        with self.assertRaises(ProtocolError):
            request("x" * 40_000)

    def test_llama_parser_returns_only_the_generated_answer(self) -> None:
        prompt = format_model_prompt(request())
        output = f"{prompt}Local answer.\n".encode()
        self.assertEqual(parse_llama_output(output, prompt), "Local answer.")
        with self.assertRaisesRegex(RuntimeError, "unrecognized"):
            parse_llama_output(b"banner only", prompt)


class RunnerTests(unittest.TestCase):
    def test_runner_uses_argv_and_noninteractive_stdin(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            model = root / "model.gguf"
            model.write_bytes(b"fake model")
            binary = root / "fake-llama"
            binary.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "prompt = sys.argv[-1]\n"
                "sys.stdout.write(prompt + 'Offline fake answer.\\n')\n",
                encoding="utf-8",
            )
            binary.chmod(0o755)
            marker = root / "must-not-exist"
            runner = LlamaRunner(model=model, binary=binary, timeout=5, output_limit=8_192)

            answer = runner.generate(request(f"Explain this: $(touch {marker})"))

            self.assertEqual(answer, "Offline fake answer.")
            self.assertFalse(marker.exists())

    def test_runner_terminates_oversized_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            model = root / "model.gguf"
            model.write_bytes(b"fake model")
            binary = root / "noisy-llama"
            binary.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "sys.stdout.write('x' * 10000)\n",
                encoding="utf-8",
            )
            binary.chmod(0o755)
            runner = LlamaRunner(model=model, binary=binary, timeout=2, output_limit=4_096)

            with self.assertRaisesRegex(RuntimeError, "output limit"):
                runner.generate(request())

    def test_runner_terminates_a_timed_out_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            model = root / "model.gguf"
            model.write_bytes(b"fake model")
            binary = root / "slow-llama"
            binary.write_text(
                "#!/usr/bin/env python3\n"
                "import time\n"
                "time.sleep(10)\n",
                encoding="utf-8",
            )
            binary.chmod(0o755)
            runner = LlamaRunner(model=model, binary=binary, timeout=0.1, output_limit=4_096)
            started = time.monotonic()

            with self.assertRaisesRegex(RuntimeError, "timed out"):
                runner.generate(request())

            self.assertLess(time.monotonic() - started, 2.0)


class BrokerClientTests(unittest.TestCase):
    def test_private_socket_round_trip_and_response_metadata(self) -> None:
        class FakeRunner:
            model = Path("fake-local.gguf")

            def self_test(self) -> None:
                return None

            def generate(self, validated: dict[str, object]) -> str:
                return f"Local: {validated['message']}"

        with tempfile.TemporaryDirectory() as directory:
            socket_dir = Path(directory) / "aios"
            socket_dir.mkdir(mode=0o700)
            path = socket_dir / "assistant.sock"
            broker = AssistantBroker(FakeRunner(), path=path)  # type: ignore[arg-type]
            thread = threading.Thread(target=broker.serve, kwargs={"once": True}, daemon=True)
            thread.start()
            for _attempt in range(100):
                if path.exists():
                    break
                time.sleep(0.01)
            self.assertTrue(path.exists())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

            with patch.dict(os.environ, {"AIOS_ASSISTANT_SOCKET": str(path)}):
                response = ask("hello", surface="desktop", timeout=2)
            thread.join(timeout=2)

            self.assertFalse(thread.is_alive())
            self.assertEqual(response["text"], "Local: hello")
            self.assertEqual(response["mode"], "local")
            self.assertEqual(response["model"], "fake-local.gguf")

    def test_client_rejects_a_world_readable_socket(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "assistant.sock"
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(path))
                path.chmod(0o666)
                with patch.dict(os.environ, {"AIOS_ASSISTANT_SOCKET": str(path)}):
                    with self.assertRaisesRegex(AssistantUnavailable, "permissions"):
                        ask("hello", timeout=1)


if __name__ == "__main__":
    unittest.main()
