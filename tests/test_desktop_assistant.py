from __future__ import annotations

import io
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "assistant"))

import ai  # noqa: E402
from aios_chat import unavailable_message  # noqa: E402
from presentation import (  # noqa: E402
    CAPABILITY_NOTICE,
    ChatTurn,
    ConversationHistory,
    format_turn,
    response_text,
)


class PresentationTests(unittest.TestCase):
    def test_history_renders_notice_and_plain_text_turns(self) -> None:
        history = ConversationHistory()
        history.append("user", "  What can you do?  ")
        history.append("assistant", "I can explain things locally.\nNo actions.")

        rendered = history.render()

        self.assertTrue(rendered.startswith(CAPABILITY_NOTICE))
        self.assertIn("You:\nWhat can you do?", rendered)
        self.assertIn("AI OS:\nI can explain things locally.\nNo actions.", rendered)

    def test_history_is_bounded_and_clearable(self) -> None:
        history = ConversationHistory(max_turns=2)
        history.append("user", "first")
        history.append("assistant", "second")
        history.append("user", "third")

        self.assertEqual([turn.text for turn in history.turns], ["second", "third"])
        history.clear()
        self.assertEqual(history.turns, ())
        self.assertEqual(history.render(), CAPABILITY_NOTICE + "\n")

    def test_turn_and_response_validation(self) -> None:
        self.assertEqual(format_turn(ChatTurn("status", "  waiting  ")), "Status:\nwaiting")
        self.assertEqual(response_text({"text": "  answer  "}), "answer")
        with self.assertRaises(ValueError):
            response_text({"text": "  "})
        with self.assertRaises(ValueError):
            format_turn(ChatTurn("tool", "unsafe"))

    def test_unavailable_message_does_not_claim_an_answer(self) -> None:
        message = unavailable_message(ConnectionRefusedError())
        self.assertIn("local assistant is unavailable", message)
        self.assertIn("No web, file, command, or device action", message)


class CliTests(unittest.TestCase):
    def test_cli_sends_argument_prompt_to_desktop_surface(self) -> None:
        calls: list[tuple[str, dict[str, object]]] = []

        def ask(prompt: str, **kwargs: object) -> dict[str, str]:
            calls.append((prompt, kwargs))
            return {"text": "Local answer"}

        stdout = io.StringIO()
        stderr = io.StringIO()
        result = ai.main(
            ["--timeout", "7", "why", "encrypt?"],
            ask_fn=ask,
            standard_input=io.StringIO(),
            standard_output=stdout,
            standard_error=stderr,
        )

        self.assertEqual(result, 0)
        self.assertEqual(stdout.getvalue(), "Local answer\n")
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(calls, [("why encrypt?", {"surface": "desktop", "timeout": 7.0})])

    def test_cli_accepts_a_piped_prompt(self) -> None:
        class Pipe(io.StringIO):
            def isatty(self) -> bool:
                return False

        stdout = io.StringIO()
        result = ai.main(
            [],
            ask_fn=lambda prompt, **_kwargs: {"text": prompt.upper()},
            standard_input=Pipe("local only\n"),
            standard_output=stdout,
            standard_error=io.StringIO(),
        )

        self.assertEqual(result, 0)
        self.assertEqual(stdout.getvalue(), "LOCAL ONLY\n")

    def test_cli_reports_broker_failure_without_an_action_claim(self) -> None:
        def fail(_prompt: str, **_kwargs: object) -> dict[str, str]:
            raise TimeoutError("timed out")

        stderr = io.StringIO()
        result = ai.main(
            ["hello"],
            ask_fn=fail,
            standard_input=io.StringIO(),
            standard_output=io.StringIO(),
            standard_error=stderr,
        )

        self.assertEqual(result, 1)
        self.assertIn("local assistant is unavailable", stderr.getvalue())
        self.assertIn("no web, file, or command action was attempted", stderr.getvalue())

    def test_cli_rejects_empty_interactive_prompt(self) -> None:
        class Terminal(io.StringIO):
            def isatty(self) -> bool:
                return True

        stderr = io.StringIO()
        result = ai.main(
            [],
            ask_fn=lambda _prompt, **_kwargs: {"text": "unexpected"},
            standard_input=Terminal(),
            standard_output=io.StringIO(),
            standard_error=stderr,
        )

        self.assertEqual(result, 2)
        self.assertIn("provide a prompt", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
