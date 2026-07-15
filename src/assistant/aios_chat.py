#!/usr/bin/env python3
"""GTK 4 desktop client for the local AI OS assistant."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
import threading
from typing import Any

try:
    from . import presentation as _presentation
except ImportError:  # Direct execution from the installed source directory.
    import presentation as _presentation  # type: ignore[no-redef]

CAPABILITY_NOTICE = _presentation.CAPABILITY_NOTICE
ConversationHistory = _presentation.ConversationHistory
response_text = _presentation.response_text


def _broker_ask() -> Callable[..., dict[str, Any]]:
    """Load the shared Unix-socket client only when a request is sent."""

    try:
        from . import client as client_module
    except ImportError:  # Direct execution from the installed source directory.
        import client as client_module  # type: ignore[no-redef]
    return client_module.ask


def unavailable_message(_error: BaseException) -> str:
    """Return a stable, non-technical error suitable for the transcript."""

    return (
        "The local assistant is unavailable. No web, file, command, or device "
        "action was attempted."
    )


def run_gui(*, smoke_test: bool = False) -> int:
    try:
        import gi

        gi.require_version("Gtk", "4.0")
        from gi.repository import GLib, Gtk
    except (ImportError, ValueError) as exc:
        print(f"AI OS Assistant requires GTK 4 and PyGObject: {exc}")
        return 2

    class AssistantApplication(Gtk.Application):
        def __init__(self) -> None:
            super().__init__(application_id="org.aios.Assistant")
            self.history = ConversationHistory()
            self.transcript: Any | None = None
            self.transcript_buffer: Any | None = None
            self.entry: Any | None = None
            self.send_button: Any | None = None
            self.clear_button: Any | None = None
            self.spinner: Any | None = None
            self.status: Any | None = None
            self._request_number = 0

        def do_activate(self) -> None:
            existing = self.get_active_window()
            if existing is not None:
                existing.present()
                return

            window = Gtk.ApplicationWindow(application=self)
            window.set_title("AI OS Assistant")
            window.set_default_size(720, 620)

            outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
            outer.set_margin_top(20)
            outer.set_margin_bottom(20)
            outer.set_margin_start(20)
            outer.set_margin_end(20)

            title = Gtk.Label(label="AI OS Assistant", xalign=0)
            title.add_css_class("title-1")
            notice = Gtk.Label(label=CAPABILITY_NOTICE, xalign=0, wrap=True)
            notice.add_css_class("dim-label")

            self.transcript = Gtk.TextView(
                editable=False,
                cursor_visible=False,
                wrap_mode=Gtk.WrapMode.WORD_CHAR,
            )
            self.transcript.set_left_margin(12)
            self.transcript.set_right_margin(12)
            self.transcript.set_top_margin(12)
            self.transcript.set_bottom_margin(12)
            self.transcript_buffer = self.transcript.get_buffer()
            self._render_history()

            scroll = Gtk.ScrolledWindow(vexpand=True, hexpand=True)
            scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            scroll.set_child(self.transcript)

            input_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.entry = Gtk.Entry(
                hexpand=True,
                placeholder_text="Ask the local assistant…",
            )
            self.entry.set_activates_default(True)
            self.entry.connect("activate", self._on_send)
            self.send_button = Gtk.Button(label="Send")
            self.send_button.add_css_class("suggested-action")
            self.send_button.connect("clicked", self._on_send)
            input_row.append(self.entry)
            input_row.append(self.send_button)

            footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.spinner = Gtk.Spinner()
            self.status = Gtk.Label(label="Ready — answers stay on this device", xalign=0)
            self.status.set_hexpand(True)
            self.status.add_css_class("dim-label")
            self.clear_button = Gtk.Button(label="Clear chat")
            self.clear_button.connect("clicked", self._on_clear)
            footer.append(self.spinner)
            footer.append(self.status)
            footer.append(self.clear_button)

            outer.append(title)
            outer.append(notice)
            outer.append(scroll)
            outer.append(input_row)
            outer.append(footer)
            window.set_child(outer)
            window.set_default_widget(self.send_button)
            window.present()
            self.entry.grab_focus()

            if smoke_test:
                GLib.timeout_add(750, self._finish_smoke_test)

        def _finish_smoke_test(self) -> bool:
            print("AI OS Assistant GTK smoke test passed")
            self.quit()
            return False

        def _render_history(self) -> None:
            if self.transcript_buffer is None:
                return
            self.transcript_buffer.set_text(self.history.render())
            if self.transcript is not None:
                end = self.transcript_buffer.get_end_iter()
                mark = self.transcript_buffer.create_mark(None, end, False)
                self.transcript.scroll_to_mark(mark, 0.0, True, 0.0, 1.0)
                self.transcript_buffer.delete_mark(mark)

        def _set_busy(self, busy: bool) -> None:
            if self.entry is not None:
                self.entry.set_sensitive(not busy)
            if self.send_button is not None:
                self.send_button.set_sensitive(not busy)
            if self.clear_button is not None:
                self.clear_button.set_sensitive(not busy)
            if self.spinner is not None:
                self.spinner.start() if busy else self.spinner.stop()
            if self.status is not None:
                self.status.set_text(
                    "Thinking locally…" if busy else "Ready — answers stay on this device"
                )

        def _on_send(self, _widget: Any) -> None:
            if self.entry is None:
                return
            message = self.entry.get_text().strip()
            if not message:
                return

            self.entry.set_text("")
            self.history.append("user", message)
            self._render_history()
            self._set_busy(True)
            self._request_number += 1
            request_number = self._request_number

            worker = threading.Thread(
                target=self._ask_in_worker,
                args=(request_number, message),
                name="aios-local-assistant",
                daemon=True,
            )
            worker.start()

        def _ask_in_worker(self, request_number: int, message: str) -> None:
            try:
                response = _broker_ask()(
                    message,
                    surface="desktop",
                    timeout=120.0,
                )
                answer = response_text(response)
            except Exception as exc:  # The worker must always return control to GTK.
                GLib.idle_add(self._finish_request, request_number, None, exc)
                return
            GLib.idle_add(self._finish_request, request_number, answer, None)

        def _finish_request(
            self,
            request_number: int,
            answer: str | None,
            error: BaseException | None,
        ) -> bool:
            if request_number != self._request_number:
                return False
            if error is None and answer is not None:
                self.history.append("assistant", answer)
            else:
                assert error is not None
                self.history.append("status", unavailable_message(error))
            self._render_history()
            self._set_busy(False)
            if self.entry is not None:
                self.entry.grab_focus()
            return False

        def _on_clear(self, _widget: Any) -> None:
            self.history.clear()
            self._render_history()
            if self.status is not None:
                self.status.set_text("Chat cleared — ready for a local question")

    return AssistantApplication().run([])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI OS local desktop assistant")
    parser.add_argument(
        "--smoke-test",
        action="store_true",
        help="open the GTK window briefly, then exit successfully",
    )
    args = parser.parse_args(argv)
    return run_gui(smoke_test=args.smoke_test)


if __name__ == "__main__":
    raise SystemExit(main())
