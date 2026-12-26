"""Local desktop UI: no HTTP service, telemetry or additional dependencies."""
from . import __version__
from .session import ScanSession, export_to_new_folder
from .target import ScanError

BG="#0B1424"
PANEL="#142237"
LINE="#304159"
TEXT="#EDF4F9"
MUTED="#9FB2C8"
MINT="#55D9C4"
AMBER="#F3C37D"
STATUSES={"pass":"Observed","review":"Review","info":"Information","unknown":"Unknown","not_applicable":"Not applicable"}

def main():
    try:
        import tkinter as tk
        from tkinter import ttk, filedialog, messagebox
    except ImportError:
        print("Tkinter is not installed. Install your OS Python Tk package or use the CLI.")
        return 2
    try:
        root=tk.Tk()
    except tk.TclError:
        print("A desktop display is required. Use python -m rot4_webscan instead.")
        return 2

    import webbrowser
    session=ScanSession()
    report=None
    saved=None
    root.title(f"ROT4 Web Security Scanner | {__version__}")
    root.geometry("1040x750")
    root.minsize(720,560)
    root.configure(bg=BG)
    root.columnconfigure(0,weight=1)
    root.rowconfigure(3,weight=1)
    style=ttk.Style(root)
    style.theme_use("clam")
    style.configure("TFrame",background=BG)
    style.configure("Panel.TFrame",background=PANEL)
    style.configure("TLabel",background=BG,foreground=TEXT,font=("Segoe UI",10))
    style.configure("Muted.TLabel",background=BG,foreground=MUTED,font=("Segoe UI",10))
    style.configure("Brand.TLabel",background=BG,foreground=MINT,font=("Segoe UI",22,"bold"))
    style.configure("Heading.TLabel",background=BG,foreground=TEXT,font=("Segoe UI",19,"bold"))
    style.configure("Panel.TLabel",background=PANEL,foreground=TEXT,font=("Segoe UI",10))
    style.configure("Metric.TLabel",background=PANEL,foreground=MINT,font=("Segoe UI",20,"bold"))
    style.configure("TButton",background=PANEL,foreground=TEXT,borderwidth=1,padding=(10,7),font=("Segoe UI",10))
    style.map("TButton",background=[("active",LINE),("disabled",BG)],foreground=[("disabled",MUTED)])
    style.configure("Primary.TButton",background=MINT,foreground=BG,font=("Segoe UI",10,"bold"))
    style.map("Primary.TButton",background=[("active","#86F2E2"),("disabled",LINE)],foreground=[("disabled",MUTED)])
    style.configure("TEntry",fieldbackground=BG,foreground=TEXT,insertcolor=TEXT,padding=8,bordercolor=LINE)
    style.configure("TCheckbutton",background=PANEL,foreground=TEXT,font=("Segoe UI",10))
    style.map("TCheckbutton",background=[("active",PANEL)],foreground=[("disabled",MUTED)])
    style.configure("Treeview",background=PANEL,fieldbackground=PANEL,foreground=TEXT,rowheight=29,font=("Segoe UI",10))
    style.configure("Treeview.Heading",background=LINE,foreground=TEXT,font=("Segoe UI",10,"bold"),padding=5)
    style.map("Treeview",background=[("selected","#24536B")],foreground=[("selected",TEXT)])
    style.configure("Horizontal.TProgressbar",background=MINT,troughcolor=LINE,bordercolor=LINE)

    header=ttk.Frame(root,padding=(20,14))
    header.grid(row=0,column=0,sticky="ew")
    header.columnconfigure(1,weight=1)
    ttk.Label(header,text="ROT4",style="Brand.TLabel").grid(row=0,column=0,sticky="w",padx=(0,18))
    ttk.Label(header,text="Web Security Scanner",style="Heading.TLabel").grid(row=0,column=1,sticky="w")
    ttk.Label(header,text=f"v{__version__}",style="Muted.TLabel").grid(row=0,column=2,sticky="e")

    form=ttk.Frame(root,style="Panel.TFrame",padding=15)
    form.grid(row=1,column=0,sticky="ew",padx=20,pady=(0,12))
    form.columnconfigure(0,weight=1)
    target=tk.StringVar()
    authorized=tk.BooleanVar(value=False)
    ttk.Label(form,text="Public website URL",style="Panel.TLabel").grid(row=0,column=0,columnspan=3,sticky="w")
    entry=ttk.Entry(form,textvariable=target)
    entry.grid(row=1,column=0,sticky="ew",padx=(0,8),pady=(6,8))
    target.trace_add("write",lambda *_:authorized.set(False))
    consent=ttk.Checkbutton(form,text="I own or have permission to review this website.",variable=authorized)
    consent.grid(row=2,column=0,columnspan=3,sticky="w")
    run_button=ttk.Button(form,text="Run audit",style="Primary.TButton")
    run_button.grid(row=1,column=1,padx=(0,8))
    demo_button=ttk.Button(form,text="Offline demo")
    demo_button.grid(row=1,column=2)
    status=tk.StringVar(value="Ready. Enter an authorized URL or try the offline demo.")
    ttk.Label(form,textvariable=status,style="Panel.TLabel",wraplength=670).grid(row=3,column=0,columnspan=3,sticky="w",pady=(8,0))
    progress=ttk.Progressbar(form,mode="indeterminate")
    progress.grid(row=4,column=0,columnspan=3,sticky="ew",pady=(8,0))

    metrics=ttk.Frame(root,padding=(20,0))
    metrics.grid(row=2,column=0,sticky="ew",pady=(0,12))
    values={}
    for i,(key,label) in enumerate(STATUSES.items()):
        metrics.columnconfigure(i,weight=1)
        card=ttk.Frame(metrics,style="Panel.TFrame",padding=(10,7))
        card.grid(row=0,column=i,sticky="ew",padx=(0,6) if i<4 else 0)
        ttk.Label(card,text=label,style="Panel.TLabel").pack(anchor="w")
        values[key]=tk.StringVar(value="—")
        ttk.Label(card,textvariable=values[key],style="Metric.TLabel").pack(anchor="w")
    content=ttk.Frame(root,padding=(20,0))
    content.grid(row=3,column=0,sticky="nsew")
    content.columnconfigure(0,weight=1)
    content.rowconfigure(1,weight=3)
    content.rowconfigure(3,weight=2)
    ttk.Label(content,text="Findings",style="Heading.TLabel").grid(row=0,column=0,sticky="w",pady=(0,6))
    tree=ttk.Treeview(content,columns=("status","category","title"),show="headings",selectmode="browse")
    for key,label,width in (("status","Status",120),("category","Category",130),("title","Check",430)):
        tree.heading(key,text=label)
        tree.column(key,width=width,minwidth=90,stretch=key=="title")
    tree.tag_configure("pass",foreground=MINT)
    tree.tag_configure("review",foreground=AMBER)
    tree.grid(row=1,column=0,sticky="nsew")
    scroll=ttk.Scrollbar(content,orient="vertical",command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    scroll.grid(row=1,column=1,sticky="ns")
    ttk.Label(content,text="Evidence & recommendation",style="Heading.TLabel").grid(row=2,column=0,sticky="w",pady=(9,5))
    details=tk.Text(content,height=5,wrap="word",bg=PANEL,fg=TEXT,relief="flat",padx=12,pady=8,
                    font=("Segoe UI",10),insertbackground=TEXT,state="disabled",highlightthickness=1,highlightbackground=LINE)
    details.grid(row=3,column=0,columnspan=2,sticky="nsew")
    footer=ttk.Frame(root,padding=(20,12))
    footer.grid(row=4,column=0,sticky="ew")
    footer.columnconfigure(0,weight=1)
    ttk.Label(footer,text="Configuration review only — not a security certification.",style="Muted.TLabel",wraplength=380).grid(row=0,column=0,sticky="w")
    export_button=ttk.Button(footer,text="Export HTML + JSON",state="disabled")
    export_button.grid(row=0,column=1,padx=(0,6))
    open_button=ttk.Button(footer,text="Open HTML report",state="disabled")
    open_button.grid(row=0,column=2)

    def set_details(text):
        details.configure(state="normal")
        details.delete("1.0","end")
        details.insert("1.0",text)
        details.configure(state="disabled")

    def display_result(value):
        nonlocal report,saved
        report=value
        saved=None
        for child in tree.get_children():
            tree.delete(child)
        for key,var in values.items():
            var.set(str(value["summary"].get(key,0)))
        for i,f in enumerate(value["findings"]):
            tree.insert("", "end", iid=str(i), values=(STATUSES.get(f["status"],f["status"]),f["category"],f["title"]),tags=(f["status"],))
        set_details("Select a finding to see evidence and recommendations.")
        state="Synthetic demo — no live request." if value["mode"]=="synthetic-demo" else "Review complete." if value["completed"] else "Incomplete review."
        status.set(state+(" "+value["limitation"] if value.get("limitation") else ""))
        export_button.configure(state="normal")
        open_button.configure(state="disabled")

    def selected(_event):
        if report and tree.selection():
            f=report["findings"][int(tree.selection()[0])]
            set_details(f'{f["title"]}\n\nEvidence: {f["evidence"]}\n\nRecommendation: {f["recommendation"]}')

    def start(demo=False):
        nonlocal report,saved
        if session.running:
            return
        try:
            session.start(target.get(),authorized=authorized.get(),demo=demo)
        except ScanError as exc:
            status.set(str(exc))
            return
        report=saved=None
        for child in tree.get_children():
            tree.delete(child)
        for v in values.values():v.set("—")
        set_details("")
        for w in (entry,consent,run_button,demo_button,export_button,open_button):
            w.configure(state="disabled")
        status.set("Generating offline example…" if demo else "Reviewing authorized website…")
        progress.start(12)

    def poll():
        event=session.poll()
        if event:
            progress.stop()
            for w in (entry,consent,run_button,demo_button):
                w.configure(state="normal")
            if event[0]=="report":
                display_result(event[1])
            else:
                status.set(event[1])
        root.after(100,poll)

    def export():
        nonlocal saved
        if report is None:
            return
        folder=filedialog.askdirectory(parent=root,title="Choose where to save the ROT4 reports")
        if not folder:
            return
        try:
            saved=export_to_new_folder(report,folder)
            status.set(f"Reports saved to {saved}")
            open_button.configure(state="normal")
        except OSError:
            messagebox.showerror("Export failed","Unable to write the selected output directory.",parent=root)
    def open_report():
        if saved is not None:
            webbrowser.open((saved/"report.html").resolve().as_uri())
    run_button.configure(command=start)
    demo_button.configure(command=lambda:start(True))
    export_button.configure(command=export)
    open_button.configure(command=open_report)
    entry.bind("<Return>",lambda _event:start())
    tree.bind("<<TreeviewSelect>>",selected)
    entry.focus_set()
    root.after(100,poll)
    root.mainloop()
    return 0

if __name__=="__main__":
    raise SystemExit(main())
