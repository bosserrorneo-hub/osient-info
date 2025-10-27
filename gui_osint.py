import os
import sys
import threading
import json
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox

# Ensure project root is importable when running from scripts/
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from dotenv import load_dotenv
load_dotenv()

from osint import social_check, email_check, report, virustotal, recon


class OSINTGUI:
    def __init__(self, root):
        self.root = root
        root.title("OSINT Person — Friendly GUI")
        root.geometry("820x640")

        # Styling
        style = ttk.Style(root)
        try:
            style.theme_use('clam')
        except Exception:
            pass
        style.configure('Header.TLabel', font=('Segoe UI', 16, 'bold'))
        style.configure('TButton', padding=6)

        # Header
        header = ttk.Label(root, text="OSINT Person", style='Header.TLabel')
        header.pack(padx=12, pady=(12, 6), anchor='w')

        # Main frame
        main = ttk.Frame(root)
        main.pack(fill='both', expand=True, padx=12, pady=6)

        left = ttk.Frame(main)
        left.grid(row=0, column=0, sticky='nswe', padx=(0,8))
        right = ttk.Frame(main)
        right.grid(row=0, column=1, sticky='nswe')
        main.columnconfigure(0, weight=0)
        main.columnconfigure(1, weight=1)
        main.rowconfigure(0, weight=1)

        # Inputs
        self.entries = {}
        fields = [
            ('Full name', 'name'),
            ('Username', 'username'),
            ('Email', 'email'),
            ('URL to check', 'vt_url')
        ]

        for i, (label, key) in enumerate(fields):
            ttk.Label(left, text=label).grid(row=i, column=0, sticky='w', pady=4)
            ent = ttk.Entry(left, width=36)
            ent.grid(row=i, column=1, sticky='w', pady=4)
            self.entries[key] = ent

        # Show whether VT API key is available via environment
        vt_key = os.environ.get('VT_API_KEY')
        if vt_key:
            ttk.Label(left, text='VirusTotal API:').grid(row=len(fields), column=0, sticky='w', pady=(8,4))
            ttk.Label(left, text='(Loaded from environment)').grid(row=len(fields), column=1, sticky='w', pady=(8,4))
        else:
            ttk.Label(left, text='VirusTotal API:').grid(row=len(fields), column=0, sticky='w', pady=(8,4))
            ttk.Label(left, text='(Not configured)').grid(row=len(fields), column=1, sticky='w', pady=(8,4))

        # Buttons
        btn_frame = ttk.Frame(left)
        btn_frame.grid(row=len(fields), column=0, columnspan=2, pady=(12,0))
        self.run_btn = ttk.Button(btn_frame, text="Run All Checks", command=self.run_all)
        self.run_btn.grid(row=0, column=0, padx=6)
        self.vt_btn = ttk.Button(btn_frame, text="Check VirusTotal Only", command=self.run_vt_only)
        self.vt_btn.grid(row=0, column=1, padx=6)
        self.save_btn = ttk.Button(btn_frame, text="Save Last Report", command=self.save_last_report)
        self.save_btn.grid(row=0, column=2, padx=6)
        self.open_btn = ttk.Button(btn_frame, text="Open Output Folder", command=self.open_output)
        self.open_btn.grid(row=0, column=3, padx=6)

        # Status and progress
        self.status_var = tk.StringVar(value="Idle")
        ttk.Label(left, textvariable=self.status_var).grid(row=len(fields)+1, column=0, columnspan=2, pady=(8,0), sticky='w')

        # Result area
        ttk.Label(right, text="Results").pack(anchor='w')
        self.text = scrolledtext.ScrolledText(right, wrap='word', state='disabled', font=('Consolas', 10))
        self.text.pack(fill='both', expand=True, padx=(0,6), pady=(6,0))

        self.last_report = None

    def append_text(self, msg):
        self.text.configure(state='normal')
        self.text.insert('end', msg + "\n")
        self.text.see('end')
        self.text.configure(state='disabled')

    def set_status(self, s):
        self.status_var.set(s)

    def run_all(self):
        # collect inputs
        name = self.entries['name'].get().strip() or None
        username = self.entries['username'].get().strip() or None
        email = self.entries['email'].get().strip() or None
        vt_api = self.entries['vt_api'].get().strip() or None
        vt_url = self.entries['vt_url'].get().strip() or None

        if not any([username, email, name, (vt_api and vt_url)]):
            messagebox.showinfo("Input required", "Please provide at least one of: username, email, name or VirusTotal API+URL")
            return

        self.disable_buttons()
        self.text.configure(state='normal')
        self.text.delete('1.0', 'end')
        self.text.configure(state='disabled')
        self.set_status('Running checks...')

        def worker():
            result = {"query": {"name": name, "username": username, "email": email}}
            try:
                if username:
                    self.root.after(0, lambda: self.append_text('[*] Checking social profiles...'))
                    result['profiles'] = social_check.check_username(username)
                    self.root.after(0, lambda: self.append_text('[*] Social checks done.'))

                if email:
                    self.root.after(0, lambda: self.append_text('[*] Checking Gravatar...'))
                    result['gravatar'] = email_check.gravatar_check(email)
                    self.root.after(0, lambda: self.append_text('[*] Checking crt.sh...'))
                    result['crtsh'] = email_check.crtsh_check(email)
                    self.root.after(0, lambda: self.append_text('[*] Email checks done.'))

                if vt_api and vt_url:
                    self.root.after(0, lambda: self.append_text(f'[*] Submitting {vt_url} to VirusTotal...'))
                    vtres = virustotal.check_malicious_url(vt_url, vt_api)
                    result['virustotal'] = vtres
                    self.root.after(0, lambda: self.append_text('[*] VirusTotal check done.'))

                # Recon
                self.root.after(0, lambda: self.append_text('[*] Running recon...'))
                result['recon'] = recon.gather_person(name, username, email)
                self.root.after(0, lambda: self.append_text('[*] Recon done.'))

            except Exception as e:
                result.setdefault('errors', []).append(str(e))
                self.root.after(0, lambda: self.append_text(f'[!] Error: {e}'))

            # Save and display
            identifier = username or (email.split('@')[0] if email else (name.replace(' ','_') if name else 'person'))
            outfile = report.save_json_report(result, identifier)
            self.last_report = outfile
            self.root.after(0, lambda: self.append_text(f'[+] Report saved to {outfile}'))
            # summary
            self.root.after(0, lambda: self.show_summary(result))
            self.root.after(0, self.enable_buttons)
            self.root.after(0, lambda: self.set_status('Idle'))

        threading.Thread(target=worker, daemon=True).start()

    def run_vt_only(self):
        vt_api = self.entries['vt_api'].get().strip() or None
        vt_url = self.entries['vt_url'].get().strip() or None
        if not (vt_api and vt_url):
            messagebox.showinfo('Missing', 'Provide VirusTotal API key and URL to check')
            return

        self.disable_buttons()
        self.text.configure(state='normal')
        self.text.delete('1.0', 'end')
        self.text.configure(state='disabled')
        self.set_status('Running VirusTotal check...')

        def worker():
            res = virustotal.check_malicious_url(vt_url, vt_api)
            self.last_report = None
            self.root.after(0, lambda: self.append_text(f'VirusTotal result: {res}'))
            self.root.after(0, self.enable_buttons)
            self.root.after(0, lambda: self.set_status('Idle'))

        threading.Thread(target=worker, daemon=True).start()

    def show_summary(self, report_obj):
        self.append_text('\n=== Summary ===')
        if report_obj.get('profiles'):
            for k, v in report_obj['profiles'].items():
                exists = v.get('exists')
                status = 'Found' if exists else 'Not found'
                self.append_text(f'{k}: {status}')
        if report_obj.get('gravatar'):
            self.append_text(f"Gravatar exists: {report_obj['gravatar'].get('exists')}")
        if report_obj.get('virustotal'):
            vt = report_obj['virustotal']
            if vt.get('status') == 'completed':
                stats = vt.get('stats', {})
                positives = stats.get('malicious', 0) + stats.get('suspicious', 0)
                self.append_text(f'VirusTotal positives: {positives}, stats={stats}')
            else:
                self.append_text(f"VirusTotal: {vt.get('status')} - {vt.get('error')}")
        self.append_text('================\n')

    def save_last_report(self):
        if not self.last_report:
            messagebox.showinfo('No report', 'No report available to save')
            return
        messagebox.showinfo('Saved', f'Report is saved at: {self.last_report}')

    def open_output(self):
        outdir = os.path.abspath('output')
        if not os.path.exists(outdir):
            os.makedirs(outdir)
        try:
            if sys.platform.startswith('win'):
                os.startfile(outdir)
            elif sys.platform.startswith('darwin'):
                os.system(f'open "{outdir}"')
            else:
                os.system(f'xdg-open "{outdir}"')
        except Exception as e:
            messagebox.showerror('Error', str(e))

    def disable_buttons(self):
        self.run_btn.state(['disabled'])
        self.vt_btn.state(['disabled'])
        self.save_btn.state(['disabled'])
        self.open_btn.state(['disabled'])

    def enable_buttons(self):
        self.run_btn.state(['!disabled'])
        self.vt_btn.state(['!disabled'])
        self.save_btn.state(['!disabled'])
        self.open_btn.state(['!disabled'])


def main():
    root = tk.Tk()
    app = OSINTGUI(root)
    root.mainloop()


if __name__ == '__main__':
    main()
