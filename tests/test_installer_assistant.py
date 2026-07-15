import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "installer"))

from aios_setup import ask_assistant, fallback_help  # noqa: E402


class InstallerAssistantTests(unittest.TestCase):
    def test_fallback_identifies_missing_model(self) -> None:
        self.assertIn("local AI service is not running", fallback_help("hello", "welcome"))

    def test_request_uses_private_unix_socket_and_sanitized_context(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            socket_dir = runtime / "aios"
            socket_dir.mkdir(mode=0o700)
            socket_path = socket_dir / "assistant.sock"
            received: list[dict[str, object]] = []

            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                socket_path.chmod(0o600)
                server.listen(1)

                def serve_once() -> None:
                    connection, _ = server.accept()
                    with connection:
                        data = b""
                        while b"\n" not in data:
                            data += connection.recv(4096)
                        received.append(json.loads(data.split(b"\n", 1)[0]))
                        connection.sendall(
                            b'{"version":1,"type":"chat_result","mode":"local",'
                            b'"model":"test.gguf","text":"Local answer"}\n'
                        )

                thread = threading.Thread(target=serve_once, daemon=True)
                thread.start()
                with patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime)}):
                    text, connected = ask_assistant(
                        "Which desktop?",
                        "experience",
                        {"shell_id": "xfce", "web_policy": "ask"},
                    )
                thread.join(timeout=2)

            self.assertTrue(connected)
            self.assertEqual(text, "Local answer")
            self.assertEqual(received[0]["surface"], "installer")
            self.assertEqual(received[0]["page"], "experience")
            serialized = json.dumps(received[0]).casefold()
            self.assertNotIn("password", serialized)
            self.assertNotIn("passphrase", serialized)

    def test_unavailable_broker_fails_to_non_ai_help(self) -> None:
        with tempfile.TemporaryDirectory() as runtime:
            with patch.dict(os.environ, {"XDG_RUNTIME_DIR": runtime}):
                text, connected = ask_assistant("What does encryption do?", "storage", {})
        self.assertFalse(connected)
        self.assertIn("protects the installed data", text)


if __name__ == "__main__":
    unittest.main()
