import os
import sys
import tkinter as tk
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
from tkinter import ttk

from python_code.biometrics import (
    ENROLLMENT_IMAGES,
    PROBE_IMAGES,
    ROOT,
    TEST_PEOPLE,
    FaceVerifier,
    validate_threshold,
)
from python_code.evaluation import (
    DEFENSE_CASES,
    REPEAT_CASES,
    representative_biometric_errors,
    summarize,
)
from python_code.results_chart import CHART_TITLES, EvaluationChart
from python_code.security import SHORT_VARIANTS, VARIANTS
from python_code.settings import load_threshold, save_threshold
from python_code.workflow import (
    SINGLE_USE_SAMPLE,
    demonstrate_single_use,
    evaluate_gui,
    verification_status,
    verify_sample,
)

TITLE = "Biometrijski API"
RESULT_FILE = "rezultati.csv"
SETTINGS_FILE = "postavke.json"
ERROR_LABELS = ("Lažno odbijanje", "Lažno prihvaćanje")


def project_root():
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return ROOT


def make_table(parent, headings, widths, height, *, scrollable=False):
    if scrollable:
        parent = ttk.Frame(parent)
        parent.pack(fill="both", expand=True)
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(0, weight=1)
    table = ttk.Treeview(parent, columns=headings, show="headings", height=height)
    for index, (heading, width) in enumerate(zip(headings, widths)):
        align = "w" if index == 0 else "center"
        table.heading(heading, text=heading, anchor=align)
        table.column(heading, width=width, minwidth=60, anchor=align)
    if scrollable:
        scrollbar = ttk.Scrollbar(parent, orient="vertical", command=table.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        scrollbar.grid_remove()
        table.grid(row=0, column=0, sticky="nsew")

        def update_scrollbar(first, last):
            scrollbar.set(first, last)
            needs_scroll = float(first) > 0.0 or float(last) < 1.0
            if needs_scroll and not scrollbar.winfo_manager():
                scrollbar.grid()
            elif not needs_scroll and scrollbar.winfo_manager():
                scrollbar.grid_remove()

        table.configure(yscrollcommand=update_scrollbar)
    else:
        table.pack(fill="x")
    return table


def make_photo_preview(parent, column, title):
    panel = ttk.LabelFrame(parent, text=title, padding=6)
    panel.grid(row=0, column=column, sticky="nsew", padx=4)
    image = ttk.Label(panel, anchor="center")
    image.pack(fill="x")
    caption = ttk.Label(panel, anchor="center")
    caption.pack(fill="x", pady=(6, 0))
    return image, caption


class PrototypeApp:
    def __init__(self, window, root):
        self.window = window
        self.image_root = root / "datasets" / "att-orl" / "images"
        self.results_path = root / RESULT_FILE
        self.settings_path = root / SETTINGS_FILE
        settings_message = ""
        try:
            self.threshold_override = load_threshold(self.settings_path)
        except (OSError, ValueError):
            self.threshold_override = None
            settings_message = "Postavke nije bilo moguće učitati. Koristi se kalibrirani prag."
        self.faces = None
        self.busy = False
        self.closing = False
        self.completed = Queue()
        self.claimed_person = tk.StringVar(value="s11")
        self.sample_person = tk.StringVar(value="s11")
        self.image_number = tk.IntVar(value=4)
        self.status = tk.StringVar(value="Priprema evaluacije…")
        self.verification_results = {variant: tk.StringVar() for variant in VARIANTS}
        self.results_context = tk.StringVar(value="Točnost i latencija četiri API varijante")
        self.single_use_audit = tk.StringVar()
        self.failure_examples = {}
        self.failure_detail = tk.StringVar(value="Čeka se završetak evaluacije.")
        self.threshold_input = tk.StringVar(
            value="" if self.threshold_override is None else str(self.threshold_override)
        )
        self.active_threshold = tk.StringVar(value="Prag se učitava…")
        self.settings_message = tk.StringVar(value=settings_message)

        window.title(TITLE)
        window.geometry("950x700")
        window.minsize(840, 590)
        window.protocol("WM_DELETE_WINDOW", self.close)
        frame = ttk.Frame(window, padding=16)
        frame.pack(fill="both", expand=True)
        tabs = ttk.Notebook(frame)
        tabs.pack(fill="both", expand=True)
        self.make_verification_tab(tabs)
        self.make_single_use_tab(tabs)
        self.make_results_tab(tabs)
        self.make_settings_tab(tabs)
        self.progress = ttk.Progressbar(frame, mode="indeterminate")
        self.status_label = ttk.Label(frame, textvariable=self.status, wraplength=640)
        self.status_label.pack(anchor="w", pady=(8, 0))
        self.update_preview()
        self.update_active_threshold()
        window.after(50, self.run_evaluation)

    def make_verification_tab(self, tabs):
        page = ttk.Frame(tabs, padding=18)
        tabs.add(page, text="Provjera lica")
        self.verification_page = page
        page.columnconfigure(0, weight=1)
        page.columnconfigure(1, weight=1)
        form = ttk.Frame(page)
        form.grid(row=0, column=0, sticky="new", padx=(0, 20))
        selections = (
            ("Prijavljeni identitet", self.claimed_person, TEST_PEOPLE),
            ("Osoba na fotografiji", self.sample_person, TEST_PEOPLE),
            ("Broj fotografije", self.image_number, tuple(PROBE_IMAGES)),
        )
        self.selectors = []
        for label, variable, values in selections:
            ttk.Label(form, text=label).pack(anchor="w", pady=(0, 4))
            field = ttk.Combobox(
                form, textvariable=variable, values=values, state="readonly", width=14,
            )
            field.pack(fill="x", pady=(0, 12))
            field.bind("<<ComboboxSelected>>", self.update_preview)
            self.selectors.append(field)
        self.verify_button = ttk.Button(form, text="Provjeri", command=self.run_verification)
        self.verify_button.pack(anchor="w")
        self.verify_button.state(["disabled"])
        photos = ttk.Frame(page)
        photos.grid(row=0, column=1, sticky="new")
        for column in (0, 1):
            photos.columnconfigure(column, weight=1, uniform="photos")
        self.enrollment_preview = make_photo_preview(photos, 0, "Prijavljeni identitet")
        self.sample_preview = make_photo_preview(photos, 1, "Fotografija za provjeru")
        ttk.Label(photos, text="Predložak iz fotografija 1–3").grid(row=1, column=0, pady=(4, 0))

        for index, (variant, result) in enumerate(self.verification_results.items()):
            row, column = divmod(index, 2)
            panel = ttk.LabelFrame(page, text=variant, padding=9)
            panel.grid(row=row + 1, column=column, sticky="nsew", padx=6, pady=(8, 0))
            ttk.Label(panel, textvariable=result, justify="left").pack(anchor="w")

    def make_single_use_tab(self, tabs):
        page = ttk.Frame(tabs, padding=18)
        tabs.add(page, text="Zaštita zahtjeva")
        ttk.Label(page, text=f"Fotografija {SINGLE_USE_SAMPLE} · kalibrirani prag").pack(anchor="w")
        self.single_use_button = ttk.Button(
            page, text="Pokreni demonstraciju", command=self.run_single_use,
        )
        self.single_use_button.pack(anchor="w", pady=(10, 14))
        self.single_use_button.state(["disabled"])
        self.single_use_table = make_table(
            page, ("Varijanta", "Prva provjera", "Ponavljanje", "Nova provjera"),
            (210, 135, 260, 135), height=4,
        )
        ttk.Label(
            page,
            text="Ponavljanje je prikazano simulacijom ili provjerom odluke servisa s već iskorištenom vrijednošću.",
            wraplength=680,
        ).pack(anchor="w", pady=(10, 0))
        ttk.Label(page, text="Sigurnosni zapis odbijanja").pack(anchor="w", pady=(14, 4))
        ttk.Label(page, textvariable=self.single_use_audit, justify="left").pack(anchor="w")

    def make_results_tab(self, tabs):
        page = ttk.Frame(tabs, padding=(12, 8))
        tabs.add(page, text="Rezultati")
        ttk.Label(page, textvariable=self.results_context).pack(anchor="w", pady=(0, 4))
        actions = ttk.Frame(page)
        actions.pack(side="bottom", fill="x", pady=(6, 0))
        self.csv_button = ttk.Button(actions, text="Otvori CSV", command=self.open_csv)
        self.csv_button.pack(side="left", padx=(0, 8))
        self.csv_button.state(["!disabled" if self.results_path.is_file() else "disabled"])
        self.evaluate_button = ttk.Button(actions, text="Ponovi evaluaciju", command=self.run_evaluation)
        self.evaluate_button.pack(side="left")

        views = ttk.Notebook(page)
        views.pack(fill="both", expand=True)
        tables = ttk.Frame(views, padding=6)
        views.add(tables, text="Tablice")
        self.metrics = make_table(
            tables, ("Metrika", *SHORT_VARIANTS.values()), (215, 100, 100, 140, 115), height=8,
        )
        ttk.Label(tables, text="Obrambene provjere").pack(anchor="w", pady=(8, 2))
        self.defenses = make_table(
            tables, ("Varijanta", "Scenarij", "Očekivani ishod", "Provjere uspjele"),
            (180, 260, 110, 110), height=5, scrollable=True,
        )

        graphs = ttk.Frame(views, padding=6)
        views.add(graphs, text="Grafovi")
        self.chart_picker = ttk.Combobox(graphs, values=CHART_TITLES, state="readonly", width=27)
        self.chart_picker.current(0)
        self.chart_picker.pack(anchor="w", pady=(0, 6))
        self.chart = EvaluationChart(graphs)
        self.chart.pack(fill="both", expand=True)
        self.chart_picker.bind("<<ComboboxSelected>>", self.select_chart)
        self.make_failure_view(views)

    def make_failure_view(self, views):
        page = ttk.Frame(views, padding=6)
        views.add(page, text="Tipični neuspjesi")
        self.failure_table = make_table(
            page, ("Slučaj", "Identitet", "Fotografija", "Udaljenost", "Prag"),
            (155, 110, 110, 94, 94), height=2,
        )
        self.failure_table.configure(selectmode="browse")
        self.failure_table.bind("<<TreeviewSelect>>", self.show_failure_detail)
        ttk.Label(page, textvariable=self.failure_detail, wraplength=500).pack(anchor="w", pady=(6, 4))
        self.open_failure_button = ttk.Button(
            page, text="Otvori u provjeri lica", command=self.open_failure_example,
        )
        self.open_failure_button.state(["disabled"])
        self.open_failure_button.pack(anchor="w", pady=(0, 8))
        ttk.Label(page, text="Odbijanja zahtjeva i odstupanja").pack(anchor="w", pady=(0, 4))
        self.defense_examples = make_table(
            page, ("Varijanta", "Provjera", "Zabilježeni odgovor", "Broj"),
            (155, 210, 245, 60), height=5, scrollable=True,
        )

    def make_settings_tab(self, tabs):
        page = ttk.Frame(tabs, padding=18)
        tabs.add(page, text="Postavke")

        match = ttk.LabelFrame(page, text="Prag podudaranja lica", padding=14)
        match.pack(fill="x")
        ttk.Label(match, textvariable=self.active_threshold).pack(anchor="w")
        ttk.Label(
            match, text="Niži prag traži veću sličnost. Unesite broj od 0 do 2.",
            wraplength=530,
        ).pack(anchor="w", pady=(6, 12))
        ttk.Label(match, text="Ručni prag").pack(anchor="w")
        self.threshold_entry = ttk.Entry(match, textvariable=self.threshold_input, width=15)
        self.threshold_entry.pack(anchor="w", pady=(4, 10))
        self.threshold_entry.bind("<Return>", self.apply_manual_threshold)

        actions = ttk.Frame(match)
        actions.pack(fill="x")
        self.apply_button = ttk.Button(
            actions, text="Primijeni prag", command=self.apply_manual_threshold,
        )
        self.apply_button.pack(side="left", padx=(0, 8))
        self.reset_button = ttk.Button(
            actions, text="Vrati kalibrirani prag", command=lambda: self.apply_threshold(None),
        )
        self.reset_button.pack(side="left")
        ttk.Label(match, textvariable=self.settings_message, wraplength=530).pack(
            anchor="w", pady=(8, 0)
        )

        dataset = ttk.LabelFrame(page, text="Skup podataka", padding=14)
        dataset.pack(fill="x", pady=(14, 0))
        ttk.Label(dataset, text="AT&T / ORL · 40 osoba · 400 fotografija").pack(anchor="w")
        ttk.Label(dataset, text="datasets/att-orl/images").pack(anchor="w", pady=(4, 0))

    def apply_manual_threshold(self, _event=None):
        try:
            value = validate_threshold(float(self.threshold_input.get().strip().replace(",", ".")))
        except ValueError:
            self.settings_message.set("Unesite broj između 0 i 2, primjerice 0,25.")
            return
        self.apply_threshold(value)

    def apply_threshold(self, value):
        if self.busy or self.closing:
            return
        try:
            save_threshold(self.settings_path, value)
        except OSError as error:
            self.settings_message.set(f"Spremanje postavki nije uspjelo — {error}")
            return
        self.threshold_override = value
        self.threshold_input.set("" if value is None else str(value))
        self.update_active_threshold()
        self.reset_verification_results()
        self.settings_message.set("Postavka je spremljena.")
        self.run_evaluation()

    def update_active_threshold(self):
        if self.threshold_override is not None:
            self.active_threshold.set(f"Odabrani ručni prag {self.threshold_override:.6g}")
        elif self.faces is not None:
            self.active_threshold.set(f"Kalibrirani prag {self.faces.calibrated_threshold:.6g}")
        else:
            self.active_threshold.set("Kalibrirani prag izračunava se pri učitavanju ORL-a.")

    def update_preview(self, _event=None):
        self.show_photo(self.enrollment_preview, self.claimed_person.get(), ENROLLMENT_IMAGES[0])
        self.show_photo(self.sample_preview, self.sample_person.get(), self.image_number.get())
        self.reset_verification_results()

    def reset_verification_results(self):
        for result in self.verification_results.values():
            result.set("Čeka provjeru")

    def show_photo(self, preview, person, number):
        image, caption = preview
        filename = f"{number}.pgm"
        caption.configure(text=f"{person}/{filename}")
        try:
            data = (self.image_root / person / filename).read_bytes()
            image.photo = tk.PhotoImage(master=self.window, data=data).zoom(2, 2)
            image.configure(image=image.photo, text="")
        except (OSError, tk.TclError):
            image.photo = None
            image.configure(image="", text="Fotografija nije dostupna.")

    def run_evaluation(self):
        self.start_task(
            "Evaluacija je u tijeku…",
            evaluate_gui,
            (self.image_root, self.results_path, self.threshold_override),
            self.show_evaluation,
        )

    def run_verification(self):
        selection = self.claimed_person.get(), self.sample_person.get(), self.image_number.get()
        self.start_task(
            "Provjera lica je u tijeku…",
            verify_sample, (self.faces, *selection), self.show_verification,
        )

    def run_single_use(self):
        self.single_use_table.delete(*self.single_use_table.get_children())
        self.single_use_audit.set("")
        self.start_task(
            "Provjera je u tijeku…",
            lambda: demonstrate_single_use(FaceVerifier(self.image_root)),
            (), self.show_single_use,
        )

    def start_task(self, status, task, args, on_success):
        if self.busy or self.closing:
            return
        self.busy = True
        self.update_controls()
        self.status.set(status)
        self.progress.pack(fill="x", pady=(8, 0), before=self.status_label)
        self.progress.start(15)

        def work():
            try:
                self.completed.put((task(*args), None))
            except Exception as error:
                self.completed.put((None, str(error)))

        Thread(target=work, daemon=True).start()
        self.window.after(50, self.finish_task, on_success)

    def finish_task(self, on_success):
        try:
            result, error = self.completed.get_nowait()
        except Empty:
            self.window.after(50, self.finish_task, on_success)
            return
        self.busy = False
        self.progress.stop()
        self.progress.configure(value=0)
        self.progress.pack_forget()
        if self.closing:
            self.window.destroy()
            return
        if error is None:
            on_success(*result)
        else:
            self.status.set(f"Greška — {error}")
        self.update_controls()

    def update_controls(self):
        state = "disabled" if self.busy else "!disabled"
        for control in (self.evaluate_button, self.threshold_entry, self.apply_button, self.reset_button):
            control.state([state])
        self.verify_button.state([state if self.faces is not None else "disabled"])
        self.single_use_button.state([state if self.faces is not None else "disabled"])
        self.csv_button.state([state if self.results_path.is_file() else "disabled"])
        self.show_failure_detail()
        for field in self.selectors:
            field.configure(state="disabled" if self.busy else "readonly")

    def show_evaluation(self, faces, rows, save_error):
        summary = summarize(rows)
        self.faces = faces
        self.update_active_threshold()
        self.results_context.set(f"Lokalni HTTP i mTLS · prag {faces.threshold:.6g}")
        self.metrics.delete(*self.metrics.get_children())
        self.defenses.delete(*self.defenses.get_children())
        labels = (
            "Prihvaćene legitimne prijave", "Uspješnost legitimnih prijava",
            "Lažna odbijanja", "Lažna prihvaćanja", "Prosječna latencija",
            "Medijan latencije", "95. percentil latencije", "Blokirano ponavljanje",
        )
        columns = []
        for variant, metrics in summary.variants.items():
            reason = REPEAT_CASES.get(variant)
            counts = summary.defenses[variant, reason] if reason else None
            columns.append((
                f"{metrics.accepted}/{metrics.genuine}",
                *(f"{value:.2f} %" for value in (metrics.gar, metrics.frr, metrics.far)),
                *(f"{value:.3f} ms" for value in metrics.times),
                f"{counts[0]}/{counts[1]}" if counts else "Simulacija",
            ))
        for row in zip(labels, *columns, strict=True):
            self.metrics.insert("", "end", values=row)
        for case, (status, label) in DEFENSE_CASES.items():
            variant, _ = case
            blocked, count = summary.defenses[case]
            self.defenses.insert("", "end", values=(
                SHORT_VARIANTS[variant], label, "TLS odbijanje" if status is None else f"HTTP {status}",
                f"{blocked}/{count}",
            ))
        self.chart.show(summary, self.chart_picker.current())
        self.show_failure_examples(rows, faces.threshold)
        self.status.set(save_error or f"Spremljeno {len(rows)} mjerenja u {self.results_path.name}.")

    def select_chart(self, _event=None):
        self.chart.show(self.chart.summary, self.chart_picker.current())

    def show_failure_examples(self, rows, threshold):
        self.failure_examples.clear()
        self.failure_table.delete(*self.failure_table.get_children())
        for label, example in zip(ERROR_LABELS, representative_biometric_errors(rows, threshold)):
            if example is None:
                self.failure_table.insert("", "end", values=(label, "Nema primjera", "—", "—", "—"))
                continue
            item = self.failure_table.insert("", "end", values=(
                label, example.claimed_person, f"{example.sample_person}/{example.image}.pgm",
                f"{example.distance:.8f}", f"{threshold:.8f}",
            ))
            self.failure_examples[item] = example
        first = next(iter(self.failure_examples), self.failure_table.get_children()[0])
        self.failure_table.selection_set(first)
        self.show_failure_detail()
        self.show_defense_examples(rows)

    def show_failure_detail(self, _event=None):
        selected = self.failure_table.selection()
        example = self.failure_examples.get(selected[0]) if selected else None
        if example is None:
            self.failure_detail.set("Nema primjera u ovoj evaluaciji." if selected else "Čeka se završetak evaluacije.")
        elif example.group == "genuine":
            self.failure_detail.set("Fotografija iste osobe odbijena je jer je udaljenost iznad praga.")
        else:
            self.failure_detail.set("Fotografija druge osobe prihvaćena je jer udaljenost ne prelazi prag.")
        enabled = example is not None and not self.busy and not self.closing
        self.open_failure_button.state(["!disabled" if enabled else "disabled"])

    def open_failure_example(self):
        selected = self.failure_table.selection()
        if self.busy or self.closing or not selected:
            return
        example = self.failure_examples.get(selected[0])
        if example is None:
            return
        self.claimed_person.set(example.claimed_person)
        self.sample_person.set(example.sample_person)
        self.image_number.set(example.image)
        self.update_preview()
        self.verification_page.master.select(self.verification_page)

    def show_defense_examples(self, rows):
        observed = {}
        for row in rows:
            if row.group != "defense":
                continue
            layer = "TLS" if row.status is None else f"HTTP {row.status}"
            outcome = f"{layer} · {row.reason}"
            if row.accepted:
                outcome += " · prihvaćeno"
            key = row.variant, row.expected_reason, outcome
            observed[key] = observed.get(key, 0) + 1
        self.defense_examples.delete(*self.defense_examples.get_children())
        for (variant, reason, outcome), count in observed.items():
            _, label = DEFENSE_CASES[variant, reason]
            self.defense_examples.insert("", "end", values=(SHORT_VARIANTS[variant], label, outcome, count))

    def show_verification(self, *replies):
        for result, reply in zip(self.verification_results.values(), replies, strict=True):
            outcome = verification_status(reply)
            distance = reply.body.get("distance")
            result.set(f"{outcome}\nHTTP 200 · udaljenost {distance:.4f}" if distance is not None else outcome)
        self.status.set(f"Provjera završena. Prag udaljenosti iznosi {self.faces.threshold:.4f}.")

    def show_single_use(self, first, duplicates, fresh, events):
        for variant, initial, new in zip(VARIANTS, first, fresh, strict=True):
            duplicate = duplicates.get(variant)
            outcome = verification_status(duplicate) if duplicate else "Prolazi do provjere lica (sim.)"
            self.single_use_table.insert("", "end", values=(
                variant, verification_status(initial), outcome, verification_status(new),
            ))
        self.single_use_audit.set("\n".join(events))
        self.status.set("Demonstracija završena.")

    def open_csv(self):
        try:
            os.startfile(str(self.results_path))
        except OSError as error:
            self.status.set(f"CSV nije moguće otvoriti — {error}")

    def close(self):
        if self.busy:
            self.closing = True
            self.status.set("Zatvaranje nakon dovršetka aktivnog postupka…")
        else:
            self.window.destroy()


def main():
    window = tk.Tk()
    PrototypeApp(window, project_root())
    window.mainloop()


if __name__ == "__main__":
    main()
