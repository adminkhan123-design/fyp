"""
Graphical User Interface for the
URL Threat Detection and Cybersecurity Analysis System.

Run order:
1. python train_model.py
2. python gui_app.py
"""

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from url_checker import analyze_url, clear_history, format_report, get_history, save_history

NAVY = "#12355B"
TEAL = "#0E7C7B"
LIGHT = "#EEF4F8"
RED = "#B42318"
GREEN = "#067647"


class URLThreatApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("URL Threat Detection and Cybersecurity Analysis System")
        self.geometry("980x720")
        self.minsize(860, 620)
        self.configure(bg=LIGHT)
        self.last_analysis = None
        self._build_ui()
        self.refresh_history()

    def _build_ui(self) -> None:
        header = tk.Frame(self, bg=NAVY, height=86)
        header.pack(fill="x")
        tk.Label(header, text="URL Threat Detection", font=("Segoe UI", 22, "bold"),
                 fg="white", bg=NAVY).pack(anchor="w", padx=24, pady=(12, 0))
        tk.Label(header, text="Cybersecurity Analysis System  •  Rule-based checks + Machine Learning",
                 font=("Segoe UI", 11), fg="#D6E6F2", bg=NAVY).pack(anchor="w", padx=24, pady=(0, 12))

        body = tk.Frame(self, bg=LIGHT)
        body.pack(fill="both", expand=True, padx=20, pady=16)

        tk.Label(body, text="Enter website URL", font=("Segoe UI", 11, "bold"), bg=LIGHT).pack(anchor="w")
        input_row = tk.Frame(body, bg=LIGHT)
        input_row.pack(fill="x", pady=(6, 12))

        self.url_entry = ttk.Entry(input_row, font=("Segoe UI", 12))
        self.url_entry.pack(side="left", fill="x", expand=True, ipady=7)
        self.url_entry.bind("<Return>", lambda _event: self.analyze())

        ttk.Button(input_row, text="Analyse URL", command=self.analyze).pack(side="left", padx=(10, 0), ipady=6)
        ttk.Button(input_row, text="Clear", command=self.clear_input).pack(side="left", padx=(8, 0), ipady=6)
        ttk.Button(input_row, text="Export Report", command=self.export_report).pack(side="left", padx=(8, 0), ipady=6)

        result_frame = tk.LabelFrame(body, text=" Analysis Report ", font=("Segoe UI", 11, "bold"), bg="white")
        result_frame.pack(fill="x", pady=(0, 12))

        self.result_label = tk.Label(result_frame, text="Result will appear here",
                                     font=("Segoe UI", 16, "bold"), bg="white", fg=NAVY)
        self.result_label.pack(anchor="w", padx=14, pady=(10, 2))
        self.summary_label = tk.Label(result_frame, text="", font=("Segoe UI", 11),
                                      bg="white", justify="left", wraplength=900)
        self.summary_label.pack(anchor="w", padx=14)
        self.indicators_text = tk.Text(result_frame, height=7, font=("Consolas", 10),
                                       bg="#F8FAFC", relief="flat", wrap="word")
        self.indicators_text.pack(fill="x", padx=14, pady=10)
        self.indicators_text.insert("1.0", "Detected indicators will appear here.")
        self.indicators_text.configure(state="disabled")

        history_frame = tk.LabelFrame(body, text=" Analysis History ", font=("Segoe UI", 11, "bold"), bg="white")
        history_frame.pack(fill="both", expand=True)

        columns = ("time", "url", "result", "score", "level")
        self.history_tree = ttk.Treeview(history_frame, columns=columns, show="headings", height=8)
        headings = {"time": "Date / Time", "url": "URL", "result": "Result", "score": "Risk Score", "level": "Risk Level"}
        widths = {"time": 150, "url": 430, "result": 140, "score": 95, "level": 95}
        for column in columns:
            self.history_tree.heading(column, text=headings[column])
            self.history_tree.column(column, width=widths[column], anchor="w")
        self.history_tree.pack(fill="both", expand=True, padx=10, pady=10)

        ttk.Button(history_frame, text="Clear History", command=self.clear_history_clicked).pack(anchor="e", padx=10, pady=(0, 10))

        tk.Label(body, text="Note: Normal does not guarantee safety. Suspicious does not prove a website is malicious. Never open suspicious links for testing.",
                 font=("Segoe UI", 9, "italic"), bg=LIGHT, fg="#475467", wraplength=940, justify="left").pack(anchor="w", pady=(10, 0))

    def analyze(self) -> None:
        analysis = analyze_url(self.url_entry.get())
        self.last_analysis = analysis
        if not analysis.get("valid"):
            messagebox.showerror("Invalid URL", analysis.get("error", "Please enter a valid URL."))
            return

        is_suspicious = analysis["result"] == "Suspicious URL"
        self.result_label.configure(text=analysis["result"], fg=RED if is_suspicious else GREEN)
        self.summary_label.configure(text=(
            f"Risk Score: {analysis['risk_score']}/100   •   Risk Level: {analysis['risk_level']}   •   "
            f"Rule-based Score: {analysis['rule_score']}/100\n"
            f"Machine Learning: {analysis['ml_text']}\n{analysis['warning']}"
        ))
        self.indicators_text.configure(state="normal")
        self.indicators_text.delete("1.0", "end")
        self.indicators_text.insert("1.0", "\n".join(f"• {item}" for item in analysis["indicators"]))
        self.indicators_text.configure(state="disabled")

        save_history(analysis)
        self.refresh_history()

    def clear_input(self) -> None:
        self.url_entry.delete(0, "end")
        self.url_entry.focus_set()

    def export_report(self) -> None:
        if not self.last_analysis or not self.last_analysis.get("valid"):
            messagebox.showinfo("No Report", "Analyse a URL first, then export the report.")
            return
        path = filedialog.asksaveasfilename(
            title="Save Analysis Report", defaultextension=".txt",
            filetypes=[("Text files", "*.txt")], initialfile="url_analysis_report.txt",
        )
        if path:
            with open(path, "w", encoding="utf-8") as file:
                file.write(format_report(self.last_analysis))
            messagebox.showinfo("Report Saved", "Analysis report saved successfully.")

    def refresh_history(self) -> None:
        for item in self.history_tree.get_children():
            self.history_tree.delete(item)
        for row in get_history():
            self.history_tree.insert("", "end", values=row)

    def clear_history_clicked(self) -> None:
        if messagebox.askyesno("Clear History", "Delete all saved analysis history?"):
            clear_history()
            self.refresh_history()


if __name__ == "__main__":
    app = URLThreatApp()
    app.mainloop()
