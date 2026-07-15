"""Presentation helpers shared by the AI OS desktop assistant surfaces.

This module deliberately has no GTK or broker dependency.  Keeping transcript
state and response validation here makes both the graphical and terminal
interfaces straightforward to test without a display or running model.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


CAPABILITY_NOTICE = (
    "Local and offline. This chat cannot access the web, files, commands, "
    "or devices."
)

_ROLE_LABELS = {
    "user": "You",
    "assistant": "AI OS",
    "status": "Status",
}


def clean_text(value: str) -> str:
    """Return display-ready text while preserving intentional line breaks."""

    if not isinstance(value, str):
        raise TypeError("chat text must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("chat text must not be empty")
    return cleaned


def response_text(response: Any) -> str:
    """Extract and validate the user-visible text from a broker response."""

    if not isinstance(response, dict):
        raise ValueError("assistant response must be an object")
    try:
        text = response["text"]
    except KeyError as exc:
        raise ValueError("assistant response has no text") from exc
    if not isinstance(text, str) or not text.strip():
        raise ValueError("assistant response has no usable text")
    return text.strip()


@dataclass(frozen=True, slots=True)
class ChatTurn:
    """One rendered transcript entry."""

    role: str
    text: str


def format_turn(turn: ChatTurn) -> str:
    """Format a turn without markup so model text is always treated as text."""

    try:
        label = _ROLE_LABELS[turn.role]
    except KeyError as exc:
        raise ValueError(f"unsupported chat role: {turn.role}") from exc
    return f"{label}:\n{clean_text(turn.text)}"


class ConversationHistory:
    """Bounded, in-memory transcript for the current desktop session."""

    def __init__(self, max_turns: int = 80) -> None:
        if max_turns < 1:
            raise ValueError("max_turns must be positive")
        self._max_turns = max_turns
        self._turns: list[ChatTurn] = []

    @property
    def turns(self) -> tuple[ChatTurn, ...]:
        """Expose an immutable snapshot for renderers and tests."""

        return tuple(self._turns)

    def append(self, role: str, text: str) -> ChatTurn:
        if role not in _ROLE_LABELS:
            raise ValueError(f"unsupported chat role: {role}")
        turn = ChatTurn(role=role, text=clean_text(text))
        self._turns.append(turn)
        if len(self._turns) > self._max_turns:
            del self._turns[: len(self._turns) - self._max_turns]
        return turn

    def clear(self) -> None:
        self._turns.clear()

    def render(self) -> str:
        sections = [CAPABILITY_NOTICE]
        sections.extend(format_turn(turn) for turn in self._turns)
        return "\n\n".join(sections) + "\n"
