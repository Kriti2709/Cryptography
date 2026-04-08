# gui.py
"""
Main GUI for Adversarial Adaptive Steganography Research Tool.
Fix: Extracted message shown in a secure dialog (not plain messagebox).
     Message text box is cleared/hidden after hiding - not visible during extraction.
"""

import os
import time
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from crypto_utils import (
    encrypt_message, decrypt_message,
    deniable_encrypt, deniable_decrypt,
    shamir_split, shamir_reconstruct,
)
from stegano_utils import hide_data, extract_data, rs_analysis
from steganalyzer import detect


class SecureMessageDialog(tk.Toplevel):
    """A secure dialog to display extracted messages — not visible in parent window."""

    def __init__(self, parent, title: str, message: str, role: str = None):
        super().__init__(parent)
        self.title(title)
        self.geometry("500x340")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        self.configure(bg="#1a1a2e")

        # Role badge
        if role:
            badge_color = "#c0392b" if role == "real" else "#27ae60"
            badge_text = "🔴 REAL SECRET MESSAGE" if role == "real" else "🟢 DECOY MESSAGE"
            tk.Label(self, text=badge_text, bg=badge_color, fg="white",
                     font=("Consolas", 11, "bold"), pady=6).pack(fill="x")

        tk.Label(self, text="Extracted Message:", bg="#1a1a2e", fg="#aaaacc",
                 font=("Segoe UI", 10)).pack(anchor="w", padx=16, pady=(14, 4))

        # Message in a masked text widget — shown only on demand
        frame = tk.Frame(self, bg="#1a1a2e")
        frame.pack(fill="both", expand=True, padx=16, pady=4)

        self._msg_var = message
        self._revealed = False

        self.msg_display = tk.Text(frame, height=7, width=54,
                                   font=("Consolas", 11),
                                   bg="#0f0f1a", fg="#00ff99",
                                   relief="flat", borderwidth=0,
                                   state="disabled", wrap="word")
        self.msg_display.pack(fill="both", expand=True)

        # Show masked by default
        self._mask_message()

        btn_row = tk.Frame(self, bg="#1a1a2e")
        btn_row.pack(pady=12)

        self.reveal_btn = tk.Button(btn_row, text="👁  Reveal Message",
                                    command=self._toggle_reveal,
                                    bg="#2c2c54", fg="white",
                                    font=("Segoe UI", 10), relief="flat",
                                    padx=12, pady=6, cursor="hand2")
        self.reveal_btn.pack(side="left", padx=8)

        tk.Button(btn_row, text="📋  Copy",
                  command=self._copy,
                  bg="#1a472a", fg="white",
                  font=("Segoe UI", 10), relief="flat",
                  padx=12, pady=6, cursor="hand2").pack(side="left", padx=8)

        tk.Button(btn_row, text="✖  Close",
                  command=self.destroy,
                  bg="#4a1a1a", fg="white",
                  font=("Segoe UI", 10), relief="flat",
                  padx=12, pady=6, cursor="hand2").pack(side="left", padx=8)

        self.wait_window()

    def _mask_message(self):
        self.msg_display.config(state="normal")
        self.msg_display.delete("1.0", tk.END)
        self.msg_display.insert("1.0", "●" * min(len(self._msg_var), 80) + "\n\n[Click 'Reveal Message' to view]")
        self.msg_display.config(state="disabled")

    def _reveal_message(self):
        self.msg_display.config(state="normal")
        self.msg_display.delete("1.0", tk.END)
        self.msg_display.insert("1.0", self._msg_var)
        self.msg_display.config(state="disabled")

    def _toggle_reveal(self):
        self._revealed = not self._revealed
        if self._revealed:
            self._reveal_message()
            self.reveal_btn.config(text="🙈  Hide Message")
        else:
            self._mask_message()
            self.reveal_btn.config(text="👁  Reveal Message")

    def _copy(self):
        self.clipboard_clear()
        self.clipboard_append(self._msg_var)
        messagebox.showinfo("Copied", "Message copied to clipboard.", parent=self)


class SteganographyApp:
    MAX_ATTEMPTS = 3
    COOLDOWN_SECONDS = 30

    def __init__(self, root: tk.Tk):
        self.root = root
        self.attempt_counter = 0
        self.locked_until = None

        self.root.title("Adversarial Adaptive Steganography — Research Tool")
        self.root.geometry("640x720")
        self.root.resizable(False, False)
        self.root.configure(bg="#f0f2f5")

        self._setup_style()
        self._build_ui()

    def _setup_style(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TLabel", font=("Segoe UI", 10), background="#f0f2f5")
        style.configure("Bold.TLabel", font=("Segoe UI", 10, "bold"), background="#f0f2f5")
        style.configure("Header.TLabel", font=("Segoe UI", 13, "bold"),
                        foreground="#1a237e", background="#f0f2f5")
        style.configure("Green.TButton", foreground="white", background="#2e7d32",
                        font=("Segoe UI", 10, "bold"))
        style.configure("Blue.TButton", foreground="white", background="#1565c0",
                        font=("Segoe UI", 10, "bold"))
        style.configure("Orange.TButton", foreground="white", background="#e65100",
                        font=("Segoe UI", 10, "bold"))
        style.map("Green.TButton", background=[("active", "#1b5e20")])
        style.map("Blue.TButton", background=[("active", "#0d47a1")])
        style.map("Orange.TButton", background=[("active", "#bf360c")])

    def _build_ui(self):
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=10, pady=10)

        self.tab_standard = ttk.Frame(notebook)
        self.tab_deniable = ttk.Frame(notebook)
        self.tab_shamir   = ttk.Frame(notebook)
        self.tab_analyze  = ttk.Frame(notebook)

        notebook.add(self.tab_standard, text="  🔒 Standard  ")
        notebook.add(self.tab_deniable, text="  🎭 Deniable  ")
        notebook.add(self.tab_shamir,   text="  🔑 Shamir Split  ")
        notebook.add(self.tab_analyze,  text="  🔬 Steganalysis  ")

        self._build_standard_tab()
        self._build_deniable_tab()
        self._build_shamir_tab()
        self._build_analyze_tab()

        status_frame = ttk.Frame(self.root)
        status_frame.pack(fill="x", padx=10, pady=(0, 6))
        self.status_var = tk.StringVar(value="Ready.")
        ttk.Label(status_frame, textvariable=self.status_var,
                  foreground="#555", font=("Segoe UI", 9, "italic")).pack(side="left")
        self.progress = ttk.Progressbar(status_frame, mode="indeterminate", length=200)
        self.progress.pack(side="right")

    # ── Shared helpers ───────────────────────────────────────────────────

    def _browse_image(self, var):
        path = filedialog.askopenfilename(title="Select PNG image",
                                          filetypes=[("PNG files", "*.png")])
        if path:
            var.set(path)

    def _toggle_pw(self, entry):
        entry.config(show="" if entry.cget("show") == "●" else "●")

    def _start_progress(self, msg):
        self.status_var.set(msg)
        self.progress.start(10)
        self.root.update_idletasks()

    def _stop_progress(self, msg="Ready."):
        self.progress.stop()
        self.status_var.set(msg)

    def _check_lockout(self) -> bool:
        if self.locked_until is not None:
            remaining = int(self.locked_until - time.time())
            if remaining > 0:
                messagebox.showerror("Locked Out",
                    f"Too many failed attempts. Wait {remaining}s.")
                return True
            else:
                self.attempt_counter = 0
                self.locked_until = None
                self.attempts_var.set("")
        return False

    def _open_folder(self, path):
        import subprocess, sys
        folder = os.path.dirname(os.path.abspath(path))
        try:
            if sys.platform == "win32":
                os.startfile(folder)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", folder])
            else:
                subprocess.Popen(["xdg-open", folder])
        except Exception:
            pass

    def _image_row(self, parent, row, label, var_name):
        ttk.Label(parent, text=label, style="Bold.TLabel").grid(
            row=row, column=0, sticky="w", padx=12, pady=(10, 2))
        var = tk.StringVar()
        ttk.Entry(parent, textvariable=var, width=50).grid(
            row=row+1, column=0, columnspan=2, padx=12, pady=2, sticky="ew")
        ttk.Button(parent, text="Browse",
                   command=lambda v=var: self._browse_image(v)).grid(
            row=row+1, column=2, padx=(0, 12))
        setattr(self, var_name, var)
        return var

    def _pw_row(self, parent, row, label, var_name):
        ttk.Label(parent, text=label, style="Bold.TLabel").grid(
            row=row, column=0, sticky="w", padx=12, pady=(8, 2))
        var = tk.StringVar()
        entry = ttk.Entry(parent, textvariable=var, show="●", width=38)
        entry.grid(row=row+1, column=0, columnspan=2, padx=12, pady=2, sticky="ew")
        ttk.Button(parent, text="👁", width=4,
                   command=lambda e=entry: self._toggle_pw(e)).grid(
            row=row+1, column=2, padx=(0, 12))
        setattr(self, var_name, var)
        return var, entry

    # ── Standard Tab ────────────────────────────────────────────────────

    def _build_standard_tab(self):
        f = self.tab_standard
        ttk.Label(f, text="Standard AES-GCM + Adaptive LSB Steganography",
                  style="Header.TLabel").grid(row=0, column=0, columnspan=3,
                                              sticky="w", padx=12, pady=(12, 4))
        self._image_row(f, 1, "Cover Image (PNG):", "std_image_var")

        # Message box — cleared after hiding
        ttk.Label(f, text="Secret Message:", style="Bold.TLabel").grid(
            row=3, column=0, sticky="w", padx=12, pady=(8, 2))
        self.std_msg = tk.Text(f, height=7, width=56, font=("Consolas", 10),
                               relief="solid", borderwidth=1)
        self.std_msg.grid(row=4, column=0, columnspan=3, padx=12, pady=2)
        self.std_msg.bind("<KeyRelease>", self._update_char_count)

        self.char_count_var = tk.StringVar(value="0 chars")
        ttk.Label(f, textvariable=self.char_count_var,
                  foreground="gray").grid(row=5, column=2, sticky="e", padx=12)

        self._pw_row(f, 6, "Password:", "std_pw_var")

        self.attempts_var = tk.StringVar(value="")
        ttk.Label(f, textvariable=self.attempts_var,
                  foreground="red").grid(row=8, column=0, columnspan=3,
                                         sticky="w", padx=12)

        btn_f = ttk.Frame(f)
        btn_f.grid(row=9, column=0, columnspan=3, pady=14)
        ttk.Button(btn_f, text="🔒 Hide Message", style="Green.TButton",
                   command=self._hide_standard, width=18).grid(row=0, column=0, padx=6)
        ttk.Button(btn_f, text="🔓 Extract Message", style="Blue.TButton",
                   command=self._extract_standard, width=18).grid(row=0, column=1, padx=6)
        ttk.Button(btn_f, text="✖ Clear", width=10,
                   command=self._clear_standard).grid(row=0, column=2, padx=6)

    def _update_char_count(self, _=None):
        count = len(self.std_msg.get("1.0", tk.END).strip())
        self.char_count_var.set(f"{count} chars")

    def _clear_standard(self):
        self.std_image_var.set("")
        self.std_msg.delete("1.0", tk.END)
        self.std_pw_var.set("")
        self.attempt_counter = 0
        self.attempts_var.set("")
        self.char_count_var.set("0 chars")
        self.status_var.set("Ready.")

    def _hide_standard(self):
        image_path = self.std_image_var.get().strip()
        message = self.std_msg.get("1.0", tk.END).strip()
        password = self.std_pw_var.get()
        if not all([image_path, message, password]):
            messagebox.showerror("Missing Input", "Image, message, and password are all required.")
            return
        if not os.path.isfile(image_path):
            messagebox.showerror("File Not Found", "Image file not found.")
            return

        def task():
            try:
                self._start_progress("Encrypting and hiding message…")
                encrypted = encrypt_message(message, password)
                output = hide_data(image_path, encrypted, password)
                # ✅ Clear message box after successful hiding
                self.root.after(0, lambda: self.std_msg.delete("1.0", tk.END))
                self.root.after(0, lambda: self.std_pw_var.set(""))
                self.root.after(0, lambda: self.char_count_var.set("0 chars"))
                self._stop_progress("Message hidden successfully.")
                ans = messagebox.askquestion("Success",
                    f"Message hidden!\nOutput: {output}\n\nOpen folder?", icon="info")
                if ans == "yes":
                    self._open_folder(output)
            except Exception as e:
                self._stop_progress("Error during hiding.")
                messagebox.showerror("Error", str(e))

        threading.Thread(target=task, daemon=True).start()

    def _extract_standard(self):
        if self._check_lockout():
            return
        image_path = self.std_image_var.get().strip()
        password = self.std_pw_var.get()
        if not all([image_path, password]):
            messagebox.showerror("Missing Input", "Image and password required.")
            return
        if not os.path.isfile(image_path):
            messagebox.showerror("File Not Found", "Image file not found.")
            return

        def task():
            try:
                self._start_progress("Extracting and decrypting…")
                encrypted = extract_data(image_path, password)
                decrypted = decrypt_message(encrypted, password)
                self.attempt_counter = 0
                self.locked_until = None
                self.attempts_var.set("")
                self.root.after(0, lambda: self.std_pw_var.set(""))
                self._stop_progress("Extraction successful.")
                # ✅ Show in secure dialog — NOT in message box or text field
                self.root.after(0, lambda: SecureMessageDialog(
                    self.root, "Extracted Message", decrypted))
            except Exception:
                self.attempt_counter += 1
                self.root.after(0, lambda: self.std_pw_var.set(""))
                remaining = self.MAX_ATTEMPTS - self.attempt_counter
                if self.attempt_counter >= self.MAX_ATTEMPTS:
                    self.locked_until = time.time() + self.COOLDOWN_SECONDS
                    self.root.after(0, lambda: self.attempts_var.set(
                        f"🔒 Locked for {self.COOLDOWN_SECONDS}s."))
                    self._stop_progress("Locked out.")
                    messagebox.showerror("Locked",
                        f"Max attempts reached. Wait {self.COOLDOWN_SECONDS}s.")
                else:
                    self.root.after(0, lambda: self.attempts_var.set(
                        f"⚠ Wrong password — {remaining} attempt(s) left."))
                    self._stop_progress("Wrong password.")
                    messagebox.showerror("Error",
                        f"Wrong password or no hidden data.\nAttempts remaining: {remaining}")

        threading.Thread(target=task, daemon=True).start()

    # ── Deniable Tab ─────────────────────────────────────────────────────

    def _build_deniable_tab(self):
        f = self.tab_deniable
        ttk.Label(f, text="Deniable Encryption — Two Messages, One Image",
                  style="Header.TLabel").grid(row=0, column=0, columnspan=3,
                                              sticky="w", padx=12, pady=(12, 4))
        ttk.Label(f, text="Password A → decoy.  Password B → real secret.",
                  foreground="#555").grid(row=1, column=0, columnspan=3,
                                          sticky="w", padx=12)
        self._image_row(f, 2, "Cover Image (PNG):", "den_image_var")

        ttk.Label(f, text="Decoy Message (Password A):", style="Bold.TLabel").grid(
            row=4, column=0, sticky="w", padx=12, pady=(8, 2))
        self.den_decoy_msg = tk.Text(f, height=3, width=56, font=("Consolas", 10),
                                     relief="solid", borderwidth=1)
        self.den_decoy_msg.grid(row=5, column=0, columnspan=3, padx=12, pady=2)

        ttk.Label(f, text="Real Secret Message (Password B):", style="Bold.TLabel").grid(
            row=6, column=0, sticky="w", padx=12, pady=(8, 2))
        self.den_real_msg = tk.Text(f, height=3, width=56, font=("Consolas", 10),
                                    relief="solid", borderwidth=1)
        self.den_real_msg.grid(row=7, column=0, columnspan=3, padx=12, pady=2)

        self._pw_row(f, 8,  "Password A (decoy):", "den_pw_a_var")
        self._pw_row(f, 10, "Password B (real):",  "den_pw_b_var")

        btn_f = ttk.Frame(f)
        btn_f.grid(row=12, column=0, columnspan=3, pady=14)
        ttk.Button(btn_f, text="🎭 Hide (Deniable)", style="Orange.TButton",
                   command=self._hide_deniable, width=20).grid(row=0, column=0, padx=6)
        ttk.Button(btn_f, text="🔓 Extract (Deniable)", style="Blue.TButton",
                   command=self._extract_deniable, width=20).grid(row=0, column=1, padx=6)

    def _hide_deniable(self):
        image_path = self.den_image_var.get().strip()
        decoy = self.den_decoy_msg.get("1.0", tk.END).strip()
        real  = self.den_real_msg.get("1.0", tk.END).strip()
        pw_a  = self.den_pw_a_var.get()
        pw_b  = self.den_pw_b_var.get()
        if not all([image_path, decoy, real, pw_a, pw_b]):
            messagebox.showerror("Missing Input", "All fields required.")
            return
        if pw_a == pw_b:
            messagebox.showerror("Password Error", "Passwords A and B must be different.")
            return

        def task():
            try:
                self._start_progress("Creating deniable ciphertext…")
                blob = deniable_encrypt(real, decoy, pw_b, pw_a)
                output = hide_data(image_path, blob, pw_b)
                # ✅ Clear both message boxes after hiding
                self.root.after(0, lambda: self.den_decoy_msg.delete("1.0", tk.END))
                self.root.after(0, lambda: self.den_real_msg.delete("1.0", tk.END))
                self.root.after(0, lambda: self.den_pw_a_var.set(""))
                self.root.after(0, lambda: self.den_pw_b_var.set(""))
                self._stop_progress("Deniable message hidden.")
                messagebox.showinfo("Success",
                    f"Hidden in: {output}\n\nPassword A → decoy\nPassword B → real message")
            except Exception as e:
                self._stop_progress("Error.")
                messagebox.showerror("Error", str(e))

        threading.Thread(target=task, daemon=True).start()

    def _extract_deniable(self):
        image_path = self.den_image_var.get().strip()
        pw = self._ask_password("Enter Password (A or B):")
        if not pw:
            return

        def task():
            try:
                self._start_progress("Extracting deniable message…")
                blob = extract_data(image_path, pw)
                msg, role = deniable_decrypt(blob, pw)
                self._stop_progress("Extraction complete.")
                # ✅ Show in secure dialog with role badge
                self.root.after(0, lambda: SecureMessageDialog(
                    self.root, "Deniable Extract", msg, role))
            except Exception as e:
                self._stop_progress("Failed.")
                messagebox.showerror("Error", str(e))

        threading.Thread(target=task, daemon=True).start()

    def _ask_password(self, prompt: str) -> str:
        dlg = tk.Toplevel(self.root)
        dlg.title("Password")
        dlg.geometry("320x130")
        dlg.transient(self.root)
        dlg.grab_set()
        result = {"value": None}
        ttk.Label(dlg, text=prompt).pack(pady=(16, 4))
        var = tk.StringVar()
        entry = ttk.Entry(dlg, textvariable=var, show="●", width=30)
        entry.pack()
        entry.focus()
        def on_ok():
            result["value"] = var.get()
            dlg.destroy()
        ttk.Button(dlg, text="OK", command=on_ok).pack(pady=10)
        dlg.bind("<Return>", lambda _: on_ok())
        dlg.wait_window()
        return result["value"]

    # ── Shamir Tab ───────────────────────────────────────────────────────

    def _build_shamir_tab(self):
        f = self.tab_shamir
        ttk.Label(f, text="Shamir Secret Sharing — K-of-N Threshold",
                  style="Header.TLabel").grid(row=0, column=0, columnspan=3,
                                              sticky="w", padx=12, pady=(12, 4))
        ttk.Label(f, text="Key is split across N images. Need K to reconstruct.",
                  foreground="#555").grid(row=1, column=0, columnspan=3, sticky="w", padx=12)

        self._image_row(f, 2, "Cover Image (PNG):", "sha_image_var")

        ttk.Label(f, text="Secret Message:", style="Bold.TLabel").grid(
            row=4, column=0, sticky="w", padx=12, pady=(8, 2))
        self.sha_msg = tk.Text(f, height=4, width=56, font=("Consolas", 10),
                               relief="solid", borderwidth=1)
        self.sha_msg.grid(row=5, column=0, columnspan=3, padx=12, pady=2)
        self._pw_row(f, 6, "Master Password:", "sha_pw_var")

        param_f = ttk.Frame(f)
        param_f.grid(row=8, column=0, columnspan=3, sticky="w", padx=12, pady=6)
        ttk.Label(param_f, text="Total shares (N):").pack(side="left")
        self.sha_n_var = tk.IntVar(value=5)
        ttk.Spinbox(param_f, from_=2, to=10, textvariable=self.sha_n_var,
                    width=4).pack(side="left", padx=6)
        ttk.Label(param_f, text="  Required (K):").pack(side="left")
        self.sha_k_var = tk.IntVar(value=3)
        ttk.Spinbox(param_f, from_=2, to=10, textvariable=self.sha_k_var,
                    width=4).pack(side="left", padx=6)

        self.sha_status_var = tk.StringVar(value="")
        ttk.Label(f, textvariable=self.sha_status_var,
                  foreground="#555", wraplength=560).grid(
            row=9, column=0, columnspan=3, sticky="w", padx=12, pady=4)

        btn_f = ttk.Frame(f)
        btn_f.grid(row=10, column=0, columnspan=3, pady=14)
        ttk.Button(btn_f, text="🔑 Split & Hide", style="Green.TButton",
                   command=self._shamir_hide, width=18).grid(row=0, column=0, padx=6)
        ttk.Button(btn_f, text="📂 Reconstruct", style="Blue.TButton",
                   command=self._shamir_reconstruct, width=18).grid(row=0, column=1, padx=6)

        self._shamir_shares = []

    def _shamir_hide(self):
        image_path = self.sha_image_var.get().strip()
        message = self.sha_msg.get("1.0", tk.END).strip()
        password = self.sha_pw_var.get()
        n, k = self.sha_n_var.get(), self.sha_k_var.get()
        if not all([image_path, message, password]):
            messagebox.showerror("Missing Input", "All fields required.")
            return
        if k > n:
            messagebox.showerror("Parameter Error", "K cannot exceed N.")
            return

        def task():
            try:
                self._start_progress(f"Splitting into {n} shares…")
                import secrets as _sec
                session_key = _sec.token_bytes(32)
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
                nonce = _sec.token_bytes(12)
                ct = AESGCM(session_key).encrypt(nonce, message.encode(), None)
                payload = nonce + ct
                shares = shamir_split(session_key, n, k)
                self._shamir_shares = shares
                output = hide_data(image_path, payload, password)
                self.root.after(0, lambda: self.sha_msg.delete("1.0", tk.END))
                self.root.after(0, lambda: self.sha_pw_var.set(""))
                preview = "\n".join([f"  Share {x}: {s[:6].hex()}…" for x, s in shares])
                self._stop_progress(f"{n} shares generated.")
                self.root.after(0, lambda: self.sha_status_var.set(
                    f"✓ {n} shares generated (need {k}). Payload hidden in: {os.path.basename(output)}"))
                messagebox.showinfo("Shamir Split",
                    f"Output: {output}\n\n{n} shares (need any {k}):\n{preview}")
            except Exception as e:
                self._stop_progress("Error.")
                messagebox.showerror("Error", str(e))

        threading.Thread(target=task, daemon=True).start()

    def _shamir_reconstruct(self):
        if not self._shamir_shares:
            messagebox.showinfo("No Shares", "Run 'Split & Hide' first to generate shares.")
            return
        image_path = self.sha_image_var.get().strip()
        password = self.sha_pw_var.get()
        k = self.sha_k_var.get()
        if not all([image_path, password]):
            messagebox.showerror("Missing Input", "Image and password required.")
            return

        def task():
            try:
                self._start_progress("Reconstructing…")
                session_key = shamir_reconstruct(self._shamir_shares[:k])
                payload = extract_data(image_path, password)
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
                nonce, ct = payload[:12], payload[12:]
                message = AESGCM(session_key).decrypt(nonce, ct, None).decode()
                self.root.after(0, lambda: self.sha_pw_var.set(""))
                self._stop_progress("Reconstruction successful.")
                # ✅ Show in secure dialog
                self.root.after(0, lambda: SecureMessageDialog(
                    self.root, "Reconstructed Message", message))
            except Exception as e:
                self._stop_progress("Failed.")
                messagebox.showerror("Error", str(e))

        threading.Thread(target=task, daemon=True).start()

    # ── Steganalysis Tab ─────────────────────────────────────────────────

    def _build_analyze_tab(self):
        f = self.tab_analyze
        ttk.Label(f, text="Steganalysis — Detect Hidden Data",
                  style="Header.TLabel").grid(row=0, column=0, columnspan=3,
                                              sticky="w", padx=12, pady=(12, 4))
        self._image_row(f, 1, "Image to Analyse:", "ana_image_var")

        self.ana_result_var = tk.StringVar(value="Run analysis to see results.")
        ttk.Label(f, textvariable=self.ana_result_var, wraplength=560,
                  justify="left", font=("Consolas", 10)).grid(
            row=3, column=0, columnspan=3, padx=12, pady=8, sticky="w")

        btn_f = ttk.Frame(f)
        btn_f.grid(row=4, column=0, columnspan=3, pady=10)
        ttk.Button(btn_f, text="🔬 RS-Analysis", style="Blue.TButton",
                   command=self._run_rs, width=18).grid(row=0, column=0, padx=6)
        ttk.Button(btn_f, text="🧠 ML Detect", style="Orange.TButton",
                   command=self._run_ml_detect, width=18).grid(row=0, column=1, padx=6)
        ttk.Button(btn_f, text="🗺 Entropy Map", style="Green.TButton",
                   command=self._show_entropy_map, width=16).grid(row=0, column=2, padx=6)

    def _run_rs(self):
        path = self.ana_image_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Error", "Please select a valid image.")
            return
        def task():
            self._start_progress("Running RS-Analysis…")
            r = rs_analysis(path)
            self._stop_progress("Done.")
            flag = "⚠ STEGO LIKELY DETECTED" if r["flagged"] else "✓ IMAGE APPEARS CLEAN"
            self.root.after(0, lambda: self.ana_result_var.set(
                f"RS-Analysis: {flag}\n"
                f"RS Score:    {r['rs_score']:.5f}\n"
                f"Est. Rate:   {r['estimated_rate']*100:.2f}%\n\n{r['detail']}"))
        threading.Thread(target=task, daemon=True).start()

    def _run_ml_detect(self):
        path = self.ana_image_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Error", "Please select a valid image.")
            return
        def task():
            self._start_progress("Running ML detection…")
            r = detect(path)
            self._stop_progress("Done.")
            icon = {"stego": "⚠", "clean": "✓", "uncertain": "⚡"}.get(r["verdict"], "?")
            self.root.after(0, lambda: self.ana_result_var.set(
                f"ML Verdict:  {icon} {r['verdict'].upper()}\n"
                f"Confidence:  {r['confidence']*100:.1f}%\n\n{r['detail']}"))
        threading.Thread(target=task, daemon=True).start()

    def _show_entropy_map(self):
        path = self.ana_image_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Error", "Please select a valid image.")
            return
        def task():
            self._start_progress("Generating entropy map…")
            try:
                import matplotlib.pyplot as plt
                import numpy as np
                from PIL import Image as PILImage
                from entropy_map import compute_entropy_map_fast, get_embedding_mask
                img = np.array(PILImage.open(path).convert("RGB"))
                emap = compute_entropy_map_fast(img)
                mask = get_embedding_mask(emap)
                fig, axes = plt.subplots(1, 3, figsize=(14, 4))
                axes[0].imshow(img); axes[0].set_title("Original"); axes[0].axis("off")
                im = axes[1].imshow(emap, cmap="hot"); axes[1].set_title("Entropy Map"); axes[1].axis("off")
                plt.colorbar(im, ax=axes[1], fraction=0.046)
                overlay = img.copy(); overlay[~mask] = (overlay[~mask] * 0.3).astype(np.uint8)
                axes[2].imshow(overlay); axes[2].set_title("Embedding Region"); axes[2].axis("off")
                plt.tight_layout()
                self._stop_progress("Entropy map ready.")
                plt.show()
            except Exception as e:
                self._stop_progress("Error.")
                messagebox.showerror("Error", str(e))
        threading.Thread(target=task, daemon=True).start()


if __name__ == "__main__":
    root = tk.Tk()
    app = SteganographyApp(root)
    root.mainloop()
