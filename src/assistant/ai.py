#!/usr/bin/env python3
"""Terminal client for the per-user AI OS assistant broker."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
import sys
from typing import Any, TextIO

try:
    from . import presentation as _presentation
except ImportError:  # Direct execution from the installed source directory.
    import presentation as _presentation  # type: ignore[no-redef]

CAPABILITY_NOTICE = _presentation.CAPABILITY_NOTICE
response_text = _presentation.response_text


AskFunction = Callable[..., dict[str, Any]]


def _broker_ask() -> AskFunction:
    """Load the shared client lazily, allowing display-free helper tests."""

    try:
        from . import client as client_module
    except ImportError:  # Direct execution from the installed source directory.
        import client as client_module  # type: ignore[no-redef]
    return client_module.ask


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai",
        description="Ask AI OS's on-device local assistant.",
        epilog=CAPABILITY_NOTICE,
    )
    parser.add_argument(
        "prompt",
        nargs="*",
        help="question to ask; when omitted, a prompt may be piped on standard input",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        metavar="SECONDS",
        help="maximum time to wait for a local answer (default: 120)",
    )
    return parser


def select_prompt(parts: Sequence[str], standard_input: TextIO) -> str:
    """Select an argument prompt first, otherwise consume piped input."""

    if parts:
        return " ".join(parts).strip()
    if not standard_input.isatty():
        return standard_input.read().strip()
    return ""


def main(
    argv: Sequence[str] | None = None,
    *,
    ask_fn: AskFunction | None = None,
    standard_input: TextIO | None = None,
    standard_output: TextIO | None = None,
    standard_error: TextIO | None = None,
) -> int:
    input_stream = standard_input if standard_input is not None else sys.stdin
    output_stream = standard_output if standard_output is not None else sys.stdout
    error_stream = standard_error if standard_error is not None else sys.stderr
    args = build_parser().parse_args(argv)

    if args.timeout <= 0:
        print("ai: --timeout must be greater than zero", file=error_stream)
        return 2

    prompt = select_prompt(args.prompt, input_stream)
    if not prompt:
        print("ai: provide a prompt as arguments or pipe one on standard input", file=error_stream)
        return 2

    try:
        ask = ask_fn if ask_fn is not None else _broker_ask()
        response = ask(prompt, surface="desktop", timeout=args.timeout)
        answer = response_text(response)
    except (OSError, TimeoutError, ValueError, RuntimeError) as exc:
        print(
            "ai: the local assistant is unavailable; no web, file, or command "
            f"action was attempted ({exc})",
            file=error_stream,
        )
        return 1

    print(answer, file=output_stream)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
