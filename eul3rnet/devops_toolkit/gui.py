"""Tkinter desktop interface for Eul3rNet."""

from __future__ import annotations

import json
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

from devops_toolkit import PROJECT_NAME
from devops_toolkit.cli import parse_ports
from devops_toolkit.encoding import base64_decode, base64_encode
from devops_toolkit.hashing import generate_hashes
from devops_toolkit.ip_lookup import lookup_ip
from devops_toolkit.passwords import check_password_strength
from devops_toolkit.scanner import scan_ports


class Eul3rNetApp(tk.Tk):
    """Main Tkinter application."""

    def __init__(self) -> None:
        super().__init__()
        self.title(PROJECT_NAME)
        self.geometry("860x620")
        self.minsize(760, 540)
        self.last_result: dict[str, Any] | None = None

        self._configure_style()
        self._build_layout()

    def _configure_style(self) -> None:
        """Apply a compact, professional ttk theme."""
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background="#f6f8fa")
        style.configure("Header.TLabel", background="#f6f8fa", font=("Segoe UI", 16, "bold"))
        style.configure("Subheader.TLabel", background="#f6f8fa", foreground="#57606a")
        style.configure("TLabel", background="#f6f8fa", font=("Segoe UI", 10))
        style.configure("TButton", font=("Segoe UI", 10))
        style.configure("TNotebook", background="#f6f8fa")
        style.configure("TNotebook.Tab", padding=(14, 8), font=("Segoe UI", 10))

    def _build_layout(self) -> None:
        """Create all tabs and shared output controls."""
        root = ttk.Frame(self, padding=16)
        root.pack(fill=tk.BOTH, expand=True)

        ttk.Label(root, text=PROJECT_NAME, style="Header.TLabel").pack(anchor=tk.W)
        ttk.Label(
            root,
            text="A desktop interface for scanning, IP lookup, hashes, passwords, and Base64.",
            style="Subheader.TLabel",
        ).pack(anchor=tk.W, pady=(2, 14))

        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        self._build_scan_tab()
        self._build_ip_tab()
        self._build_hash_tab()
        self._build_password_tab()
        self._build_base64_tab()

        output_frame = ttk.Frame(root)
        output_frame.pack(fill=tk.BOTH, expand=False, pady=(14, 0))

        toolbar = ttk.Frame(output_frame)
        toolbar.pack(fill=tk.X)
        ttk.Label(toolbar, text="Output").pack(side=tk.LEFT)
        ttk.Button(toolbar, text="Save JSON", command=self._save_json).pack(side=tk.RIGHT)
        ttk.Button(toolbar, text="Clear", command=self._clear_output).pack(side=tk.RIGHT, padx=(0, 8))

        self.output = tk.Text(
            output_frame,
            height=10,
            wrap=tk.WORD,
            font=("Consolas", 10),
            borderwidth=1,
            relief=tk.SOLID,
        )
        self.output.pack(fill=tk.BOTH, expand=True, pady=(6, 0))

    def _build_scan_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=14)
        self.notebook.add(tab, text="Port Scanner")

        form = ttk.Frame(tab)
        form.pack(fill=tk.X)
        self.scan_target = self._entry_row(form, "Target IP", 0, "127.0.0.1")
        self.scan_ports = self._entry_row(form, "Ports", 1, "Common ports")
        self.scan_timeout = self._entry_row(form, "Timeout", 2, "0.5")
        self.scan_workers = self._entry_row(form, "Workers", 3, "100")
        self.scan_authorized = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            form,
            text="I have permission to scan this target.",
            variable=self.scan_authorized,
        ).grid(row=4, column=1, sticky=tk.W, pady=(8, 0))

        ttk.Button(tab, text="Scan", command=self._run_scan).pack(anchor=tk.W, pady=(14, 0))

    def _build_ip_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=14)
        self.notebook.add(tab, text="IP Lookup")

        self.ip_address = self._entry_row(tab, "IP Address", 0, "8.8.8.8")
        ttk.Button(tab, text="Lookup", command=self._run_ip_lookup).grid(
            row=1,
            column=1,
            sticky=tk.W,
            pady=(14, 0),
        )
        tab.columnconfigure(1, weight=1)

    def _build_hash_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=14)
        self.notebook.add(tab, text="Hash")

        self.hash_text = self._entry_row(tab, "Text", 0, "hello")
        ttk.Button(tab, text="Generate Hashes", command=self._run_hash).grid(
            row=1,
            column=1,
            sticky=tk.W,
            pady=(14, 0),
        )
        tab.columnconfigure(1, weight=1)

    def _build_password_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=14)
        self.notebook.add(tab, text="Password")

        self.password_text = self._entry_row(tab, "Password", 0, "", show="*")
        ttk.Button(tab, text="Check Strength", command=self._run_password).grid(
            row=1,
            column=1,
            sticky=tk.W,
            pady=(14, 0),
        )
        tab.columnconfigure(1, weight=1)

    def _build_base64_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=14)
        self.notebook.add(tab, text="Base64")

        self.base64_text = self._entry_row(tab, "Text", 0, "test")
        actions = ttk.Frame(tab)
        actions.grid(row=1, column=1, sticky=tk.W, pady=(14, 0))
        ttk.Button(actions, text="Encode", command=self._run_base64_encode).pack(side=tk.LEFT)
        ttk.Button(actions, text="Decode", command=self._run_base64_decode).pack(side=tk.LEFT, padx=(8, 0))
        tab.columnconfigure(1, weight=1)

    def _entry_row(
        self,
        parent: ttk.Frame,
        label: str,
        row: int,
        placeholder: str,
        show: str | None = None,
    ) -> ttk.Entry:
        """Create a labeled entry row."""
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky=tk.W, padx=(0, 12), pady=6)
        entry = ttk.Entry(parent, show=show)
        if placeholder:
            entry.insert(0, placeholder)
        entry.grid(row=row, column=1, sticky=tk.EW, pady=6)
        parent.columnconfigure(1, weight=1)
        return entry

    def _run_scan(self) -> None:
        """Start a scan in a worker thread to keep the GUI responsive."""
        target = self.scan_target.get().strip()
        ports_text = self.scan_ports.get().strip()
        timeout_text = self.scan_timeout.get().strip()
        workers_text = self.scan_workers.get().strip()
        if not self.scan_authorized.get():
            self._show_error("Confirm that you have permission to scan this target.")
            return

        def job() -> dict[str, Any]:
            ports = parse_ports(None if ports_text.lower() == "common ports" else ports_text)
            return scan_ports(
                target=target,
                ports=ports,
                timeout=float(timeout_text),
                max_workers=int(workers_text),
            )

        self._run_background(job, self._format_scan_result, "Scanning...")

    def _run_ip_lookup(self) -> None:
        self._run_action(lambda: lookup_ip(self.ip_address.get().strip()), self._format_ip_result)

    def _run_hash(self) -> None:
        self._run_action(
            lambda: {"command": "hash", "status": "ok", **generate_hashes(self.hash_text.get())},
            self._format_hash_result,
        )

    def _run_password(self) -> None:
        self._run_action(
            lambda: {
                "command": "password-check",
                "status": "ok",
                **check_password_strength(self.password_text.get()),
            },
            self._format_password_result,
        )

    def _run_base64_encode(self) -> None:
        self._run_action(
            lambda: {
                "command": "base64",
                "action": "encode",
                "status": "ok",
                "result": base64_encode(self.base64_text.get()),
            },
            lambda result: result["result"],
        )

    def _run_base64_decode(self) -> None:
        self._run_action(
            lambda: {
                "command": "base64",
                "action": "decode",
                "status": "ok",
                "result": base64_decode(self.base64_text.get()),
            },
            lambda result: result["result"],
        )

    def _run_action(
        self,
        action: Callable[[], dict[str, Any]],
        formatter: Callable[[dict[str, Any]], str],
    ) -> None:
        """Run a short action and render the result."""
        try:
            result = action()
        except (OSError, ValueError) as exc:
            self._show_error(str(exc))
            return
        self._set_result(result, formatter(result))

    def _run_background(
        self,
        action: Callable[[], dict[str, Any]],
        formatter: Callable[[dict[str, Any]], str],
        pending_message: str,
    ) -> None:
        """Run a longer action in a thread and update the UI afterward."""
        self._write_output(pending_message)

        def worker() -> None:
            try:
                result = action()
            except (OSError, ValueError) as exc:
                self.after(0, lambda: self._show_error(str(exc)))
                return
            self.after(0, lambda: self._set_result(result, formatter(result)))

        threading.Thread(target=worker, daemon=True).start()

    def _set_result(self, result: dict[str, Any], text: str) -> None:
        self.last_result = result
        self._write_output(text)

    def _write_output(self, text: str) -> None:
        self.output.delete("1.0", tk.END)
        self.output.insert(tk.END, text)

    def _clear_output(self) -> None:
        self.last_result = None
        self._write_output("")

    def _show_error(self, message: str) -> None:
        self.last_result = {"status": "error", "error": message}
        self._write_output(f"Error: {message}")
        messagebox.showerror(PROJECT_NAME, message)

    def _save_json(self) -> None:
        if not self.last_result:
            messagebox.showinfo(PROJECT_NAME, "Run a tool before saving JSON.")
            return

        path = filedialog.asksaveasfilename(
            title="Save JSON result",
            defaultextension=".json",
            filetypes=(("JSON files", "*.json"), ("All files", "*.*")),
        )
        if not path:
            return

        Path(path).write_text(json.dumps(self.last_result, indent=2) + "\n", encoding="utf-8")
        messagebox.showinfo(PROJECT_NAME, f"Saved {path}")

    @staticmethod
    def _format_scan_result(result: dict[str, Any]) -> str:
        lines = [
            f"Scan complete: {result['target']}",
            f"Ports scanned: {result['ports_scanned']}",
            "",
        ]
        if not result["open_ports"]:
            lines.append("No open ports found.")
        else:
            lines.append("Open ports:")
            for item in result["open_ports"]:
                service = f" ({item['service']})" if item["service"] else ""
                lines.append(f"  {item['port']}/tcp{service}")
        return "\n".join(lines)

    @staticmethod
    def _format_ip_result(result: dict[str, Any]) -> str:
        return "\n".join(
            [
                f"IP lookup: {result['ip']}",
                f"Valid: {result['valid']}",
                f"Version: IPv{result['version']}",
                f"Type: {result['type']}",
                f"Private: {result['is_private']}",
                f"Loopback: {result['is_loopback']}",
                f"Multicast: {result['is_multicast']}",
                f"Geolocation: {result['geolocation']['status']}",
            ]
        )

    @staticmethod
    def _format_hash_result(result: dict[str, Any]) -> str:
        return "\n".join(
            [
                "Hashes:",
                f"MD5:    {result['md5']}",
                f"SHA256: {result['sha256']}",
            ]
        )

    @staticmethod
    def _format_password_result(result: dict[str, Any]) -> str:
        lines = [
            f"Strength: {result['strength'].upper()}",
            f"Score: {result['score']}/{result['max_score']}",
        ]
        if result["feedback"]:
            lines.append("")
            lines.append("Feedback:")
            lines.extend(f"  - {item}" for item in result["feedback"])
        return "\n".join(lines)


def main() -> None:
    """Launch the Tkinter application."""
    app = Eul3rNetApp()
    app.mainloop()
