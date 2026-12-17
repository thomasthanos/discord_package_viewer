"""Windows launcher for the standalone Discord Archive Viewer."""

import io
import json
import logging
import os
import sys
import threading
import tkinter as tk
import webbrowser
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from queue import Empty, SimpleQueue
from tkinter import filedialog, messagebox


BACKGROUND = "#131416"
PANEL = "#1d1e22"
EDGE = "#38393e"
PAPER = "#f0ede4"
MUTED = "#b8b6ae"
ACCENT = "#a3aaff"
GREEN = "#3ecf8e"
RED = "#ff9294"
STAGES = {
    "archive": "Unpack ZIP",
    "messages": "Read data",
    "checkpoint": "Build Checkpoint",
    "save": "Save HTML",
}


class LogStream(io.TextIOBase):
    """Forward generator output without calling Tk from a worker thread."""

    def __init__(self, events, tag, original):
        self.events = events
        self.tag = tag
        self.original = original

    @property
    def encoding(self):
        return "utf-8"

    def write(self, text):
        if self.original is not None:
            try:
                self.original.write(text)
            except (OSError, UnicodeError, ValueError):
                pass
        if text:
            self.events.put(("log", text, self.tag))
        return len(text)

    def flush(self):
        if self.original is not None:
            self.original.flush()


class DiscordViewerGUI:
    def __init__(self, ctk, generate, version, icon_path):
        self.ctk = ctk
        self.generate = generate
        self.version = version
        self.icon_path = icon_path
        self.root = ctk.CTk(fg_color=BACKGROUND)
        self.root.title("Discord Archive Viewer")
        self.root.geometry("740x488")
        self.root.minsize(630, 460)
        if sys.platform == "win32" and icon_path.is_file():
            self.set_icon()
            # CustomTkinter sets its own icon shortly after creating the window.
            self.root.after(250, self.set_icon)

        self.events = SimpleQueue()
        self.running = False
        self.selected_path = None
        self.output_path = None
        self.default_filename = "discord_archive.html"
        self.details_open = False
        self.details_size = None
        self.stage = None
        self.build()
        self.root.protocol("WM_DELETE_WINDOW", self.close)

    def set_icon(self):
        self.root.iconbitmap(default=str(self.icon_path))

    def label(self, parent, text="", *, size=14, color=PAPER, weight="normal", family="Segoe UI", style="roman", **options):
        return self.ctk.CTkLabel(
            parent, text=text, text_color=color,
            font=self.ctk.CTkFont(family=family, size=size, weight=weight, slant=style),
            anchor="w", **options,
        )

    def button(self, parent, text, command, *, primary=False, background=PANEL):
        scale = self.root._get_window_scaling()
        button = tk.Button(
            parent, text=text, command=command, takefocus=True, bd=0, relief="flat",
            font=("Segoe UI", -round(13 * scale), "bold" if primary else "normal"),
            bg=PAPER if primary else background, fg=BACKGROUND if primary else PAPER,
            activebackground=ACCENT if primary else EDGE, activeforeground=BACKGROUND if primary else PAPER,
            disabledforeground="#77766f", highlightthickness=1,
            highlightbackground=background, highlightcolor=ACCENT,
            padx=round(14 * scale), pady=round(7 * scale), cursor="hand2",
        )
        button.bind("<Return>", lambda event: button.invoke())
        return button

    def build(self):
        body = self.ctk.CTkFrame(self.root, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=28, pady=24)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(4, weight=1)

        header = self.ctk.CTkFrame(body, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 20))
        mark = tk.Canvas(header, width=36, height=36, bd=0, highlightthickness=0, bg=BACKGROUND)
        mark.pack(side="left", padx=(0, 12))
        for row in range(4):
            for col in range(4):
                if (row + col) % 2 == 0:
                    x = col * 7 + 7 - row * 2
                    y = row * 7 + 4
                    mark.create_rectangle(x, y, x + 7, y + 7, fill=PAPER, width=0)
        self.label(header, "Discord Archive Viewer", size=26, weight="bold").pack(side="left")
        self.label(header, f"v{self.version}", size=12, color=MUTED, family="Consolas").pack(side="right")

        archive = self.ctk.CTkFrame(body, fg_color=PANEL, border_color=EDGE, border_width=1, corner_radius=10)
        archive.grid(row=1, column=0, sticky="ew", pady=(0, 18))
        archive.columnconfigure(0, weight=1)
        self.label(archive, "Discord data package", size=21, family="Georgia", style="italic").grid(
            row=0, column=0, sticky="ew", padx=(16, 8), pady=(12, 0)
        )
        self.archive_name = self.ctk.CTkEntry(
            archive, text_color=PAPER, fg_color=PANEL, border_width=0, height=24,
            font=self.ctk.CTkFont(family="Segoe UI", size=14),
            textvariable=tk.StringVar(master=self.root, value="No ZIP selected"),
        )
        self.archive_value = self.archive_name.cget("textvariable")
        self.archive_name.configure(state="readonly")
        self.archive_name.grid(row=1, column=0, sticky="ew", padx=(15, 8))
        self.archive_hint = self.label(archive, "Request the package with Discord set to English.", size=12, color=MUTED)
        self.archive_hint.grid(row=2, column=0, sticky="ew", padx=(17, 8), pady=(0, 14))
        self.browse_btn = self.button(archive, "Choose ZIP…", self.browse_zip, primary=True)
        self.browse_btn.grid(row=0, column=1, rowspan=3, padx=(8, 16))

        progress = self.ctk.CTkFrame(body, fg_color="transparent")
        progress.grid(row=2, column=0, sticky="ew", pady=(0, 16))
        self.stage_widgets = {}
        for index, (key, title) in enumerate(STAGES.items()):
            progress.columnconfigure(index, weight=1, uniform="phase")
            segment = self.ctk.CTkProgressBar(progress, height=5, fg_color=EDGE, progress_color=ACCENT)
            segment.set(0)
            segment.grid(row=0, column=index, sticky="ew", padx=(0, 6 if index < len(STAGES) - 1 else 0))
            label = self.label(progress, title, size=13, color=MUTED)
            label.grid(row=1, column=index, sticky="w", pady=(5, 0))
            self.stage_widgets[key] = (segment, label)

        status = self.ctk.CTkFrame(body, fg_color="transparent")
        status.grid(row=3, column=0, sticky="ew", pady=(0, 14))
        self.status_title = self.label(status, "Choose a Discord ZIP to begin", size=19, weight="bold")
        self.status_title.pack(fill="x")
        self.status_detail = self.label(
            status, "Your viewer will be saved as an HTML file.", color=MUTED, justify="left", wraplength=560
        )
        self.status_detail.pack(fill="x")
        self.output_value = tk.StringVar(master=self.root)
        self.output_entry = self.ctk.CTkEntry(
            status, textvariable=self.output_value, state="readonly",
            font=self.ctk.CTkFont(family="Consolas", size=12), text_color=PAPER,
            fg_color=PANEL, border_color=EDGE,
        )

        self.details = self.ctk.CTkFrame(body, fg_color=PANEL, corner_radius=8)
        self.details.grid(row=4, column=0, sticky="nsew", pady=(0, 12))
        self.details.columnconfigure(0, weight=1)
        self.details.rowconfigure(0, weight=1)
        self.log_text = self.ctk.CTkTextbox(
            self.details, state="disabled", wrap="word", height=120, fg_color=PANEL, text_color=PAPER,
            font=self.ctk.CTkFont(family="Consolas", size=12),
        )
        self.log_text.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
        self.log_text.tag_config("warning", foreground="#efbf7b")
        self.log_text.tag_config("error", foreground=RED)
        self.copy_btn = self.button(self.details, "Copy log", self.copy_log)
        self.copy_btn.grid(row=1, column=0, sticky="e", padx=8, pady=(0, 6))
        self.details.grid_remove()

        actions = self.ctk.CTkFrame(body, fg_color="transparent")
        actions.grid(row=5, column=0, sticky="ew")
        self.details_btn = self.button(actions, "▸ Details", self.toggle_details, background=BACKGROUND)
        self.details_btn.pack(side="left")
        self.primary_btn = self.button(actions, "Create viewer", self.start_generation, primary=True, background=BACKGROUND)
        self.folder_btn = self.button(actions, "Open folder", self.open_folder, background=BACKGROUND)
        self.browse_btn.focus_set()

    def browse_zip(self):
        path = filedialog.askopenfilename(
            parent=self.root, title="Choose your Discord data package",
            filetypes=[("ZIP archives", "*.zip"), ("All files", "*.*")],
        )
        if path:
            self.select_archive(Path(path))

    def select_archive(self, path):
        try:
            if path.suffix.lower() != ".zip":
                raise ValueError("Choose the ZIP downloaded from Discord.")
            size = path.stat().st_size
            with zipfile.ZipFile(path) as archive:
                names = set(archive.namelist())
                prefix = ""
                if "Account/user.json" not in names:
                    folders = {name.split("/", 1)[0] for name in names if "/" in name}
                    if len(folders) == 1:
                        prefix = folders.pop() + "/"
                account = prefix + "Account/user.json"
                if account not in names or prefix + "Messages/index.json" not in names:
                    raise ValueError(
                        "This ZIP needs an Account and a Messages folder. Include Messages when requesting "
                        "your data and set Discord’s language to English if the folder names are translated."
                    )
                with archive.open(account) as stream:
                    user = json.load(stream)
                name = str(user.get("global_name") or user.get("username") or "")
        except (OSError, ValueError, zipfile.BadZipFile, AttributeError, RuntimeError) as error:
            messagebox.showerror("Couldn’t open the package", str(error), parent=self.root)
            return

        safe_name = "".join(char for char in name if char.isalnum() or char in "-_")[:80]
        self.default_filename = f"discord_archive_{safe_name}.html" if safe_name else "discord_archive.html"
        self.selected_path = path
        self.archive_value.set(path.name)
        self.archive_hint.configure(text=f"{size / 1024**2:,.1f} MB  ·  Discord data package")
        self.reset_result()
        self.status_title.configure(text="Ready to create your viewer", text_color=PAPER)
        self.status_detail.configure(text="Choose where to save the HTML file.")
        self.browse_btn.configure(bg=EDGE, fg=PAPER, activebackground=ACCENT, activeforeground=BACKGROUND)
        self.primary_btn.pack(side="right")
        self.primary_btn.configure(state="normal")
        self.primary_btn.focus_set()

    def reset_result(self):
        self.stage = None
        self.output_path = None
        self.output_entry.pack_forget()
        self.folder_btn.pack_forget()
        self.primary_btn.configure(text="Create viewer", command=self.start_generation)
        self.render_stages()
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")
        self.copy_btn.configure(text="Copy log")

    def start_generation(self):
        if self.running or self.selected_path is None:
            return
        path = filedialog.asksaveasfilename(
            parent=self.root, title="Save the viewer", defaultextension=".html",
            initialfile=self.default_filename, initialdir=self.selected_path.parent,
            filetypes=[("HTML file", "*.html")],
        )
        if not path:
            return
        output = Path(path)
        if output.resolve() == self.selected_path.resolve():
            messagebox.showerror("Choose another destination", "Save the viewer to a separate HTML file.", parent=self.root)
            return

        self.reset_result()
        self.running = True
        self.primary_btn.configure(text="Creating viewer…", state="disabled")
        self.browse_btn.configure(state="disabled")
        self.show_progress("archive", "Opening the ZIP", None)
        threading.Thread(target=self.worker, args=(self.selected_path, output), daemon=True).start()
        self.root.after(30, self.receive_events)

    def worker(self, source, output):
        logger = logging.getLogger("discord_viewer")
        handler = logging.StreamHandler(LogStream(self.events, "warning", None))
        handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        logger.addHandler(handler)
        try:
            stdout = LogStream(self.events, "stdout", sys.stdout)
            stderr = LogStream(self.events, "error", sys.stderr)
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.generate(str(source), str(output), progress=lambda *args: self.events.put(("progress", *args)))
            result = ("success", output)
        except Exception as error:
            result = ("failure", str(error))
        finally:
            logger.removeHandler(handler)
        self.events.put(result)

    def receive_events(self):
        # Batch widget updates and avoid flooding Tk with callbacks per log line.
        self.log_text.configure(state="normal")
        try:
            for _ in range(250):
                event, *args = self.events.get_nowait()
                if event == "log":
                    text, tag = args
                    self.log_text.insert("end", text, (tag,))
                elif event == "progress":
                    self.show_progress(*args)
                elif event == "success":
                    self.show_success(*args)
                else:
                    self.show_failure(*args)
        except Empty:
            pass
        finally:
            self.log_text.see("end")
            self.log_text.configure(state="disabled")
        if self.running:
            self.root.after(30, self.receive_events)

    def render_stages(self, fraction=None, *, failed=False, done=False):
        active = list(STAGES).index(self.stage) if self.stage is not None else -1
        for index, (segment, label) in enumerate(self.stage_widgets.values()):
            current = index == active
            complete = done or (active >= 0 and index < active)
            color = GREEN if done else PAPER if complete else MUTED
            fill = float(complete)
            if current:
                color = RED if failed else ACCENT
                fill = fraction if fraction is not None else 0
            track = ("#863e42" if failed else "#565c8f") if current else EDGE
            segment.configure(fg_color=track, progress_color=color)
            segment.set(fill)
            label.configure(text_color=color)

    def show_progress(self, stage, detail, fraction):
        self.stage = stage
        self.render_stages(fraction)
        self.status_title.configure(text=STAGES[stage], text_color=ACCENT)
        self.status_detail.configure(text=f"{detail}  ·  {fraction:.0%}" if fraction is not None else detail)

    def show_success(self, output):
        self.running = False
        self.output_path = output
        self.stage = None
        self.render_stages(done=True)
        self.status_title.configure(text="Your viewer is ready", text_color=GREEN)
        self.status_detail.configure(text="Saved to")
        self.output_value.set(str(output))
        self.output_entry.pack(fill="x", pady=(4, 0))
        self.browse_btn.configure(state="normal")
        self.primary_btn.configure(text="Open viewer", state="normal", command=self.open_viewer)
        self.folder_btn.pack(side="right", padx=(0, 8))
        self.primary_btn.focus_set()

    def show_failure(self, error):
        self.running = False
        self.render_stages(failed=True)
        self.status_title.configure(text="Couldn’t create the viewer", text_color=RED)
        self.status_detail.configure(text="Check the details below, then try again or choose another ZIP.")
        self.log_text.insert("end", f"\nError: {error}\n", ("error",))
        self.browse_btn.configure(state="normal")
        self.primary_btn.configure(text="Try again", state="normal")
        if not self.details_open:
            self.toggle_details()

    def toggle_details(self):
        self.details_open = not self.details_open
        size = self.root.geometry().split("+", 1)[0].split("-", 1)[0]
        if self.details_open:
            self.details.grid()
            self.details_btn.configure(text="▾ Details")
            width, height = (int(value) for value in size.split("x"))
            target = min(640, int(self.root.winfo_screenheight() / self.root._get_window_scaling()) - 100)
            tall = f"{width}x{target}"
            if height < target:
                self.details_size = size, tall
                self.root.geometry(tall)
        else:
            self.details.grid_remove()
            self.details_btn.configure(text="▸ Details")
            if self.details_size and size == self.details_size[1]:
                self.root.geometry(self.details_size[0])
            self.details_size = None

    def copy_log(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.log_text.get("1.0", "end-1c"))
        self.copy_btn.configure(text="Copied")

    def open_viewer(self):
        if self.output_path and self.output_path.is_file():
            webbrowser.open(self.output_path.resolve().as_uri())
        else:
            messagebox.showerror("Viewer file not found", "Create the viewer again to restore the HTML file.", parent=self.root)

    def open_folder(self):
        folder = self.output_path.parent
        if sys.platform == "win32":
            try:
                os.startfile(folder)
            except OSError as error:
                messagebox.showerror("Couldn’t open the folder", str(error), parent=self.root)
        else:
            webbrowser.open(folder.resolve().as_uri())

    def close(self):
        if self.running:
            self.root.iconify()
        else:
            self.root.destroy()

    def run(self):
        self.root.mainloop()
