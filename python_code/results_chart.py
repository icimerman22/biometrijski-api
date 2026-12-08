import tkinter as tk
from math import ceil

from .evaluation import REPEAT_CASES
from .security import SHORT_VARIANTS, VARIANTS


CHART_TITLES = ("Biometrijske stope", "Latencija", "Blokiranje ponavljanja")
COLORS = dict(zip(VARIANTS, ("#24618F", "#78602F", "#11745D", "#874687"), strict=True))
TEXT = "#172E43"
GRID = "#C8D5DF"


class EvaluationChart(tk.Canvas):
    def __init__(self, parent):
        super().__init__(parent, background="white", highlightthickness=0, width=1, height=1)
        self.summary = None
        self.selection = 0
        self.bind("<Configure>", self.redraw)

    def show(self, summary, selection):
        self.summary = summary
        self.selection = selection
        self.redraw()

    def redraw(self, _event=None):
        self.delete("all")
        width, height = self.winfo_width(), self.winfo_height()
        if width < 300 or height < 150:
            return
        if self.summary is None:
            self.create_text(width / 2, height / 2, text="Čeka se završetak evaluacije.", fill=TEXT)
            return

        if self.selection == 0:
            labels = ("Legitimne prijave", "Lažna odbijanja", "Lažna prihvaćanja")
            values = {name: (metrics.gar, metrics.frr, metrics.far) for name, metrics in self.summary.variants.items()}
            self.draw_bars(width, height, labels, values, "%", 100)
        elif self.selection == 1:
            values = {name: metrics.times for name, metrics in self.summary.variants.items()}
            limit = max(5, 5 * ceil(max(max(series) for series in values.values()) / 5))
            self.draw_bars(width, height, ("Prosjek", "Medijan", "p95"), values, "ms", limit)
        else:
            counts = {name: self.summary.defenses[name, reason] for name, reason in REPEAT_CASES.items()}
            values = {name: (100 * blocked / count,) for name, (blocked, count) in counts.items() if count}
            self.draw_bars(width, height, ("Blokirano",), values, "%", 100)
            self.create_text(
                width / 2, height - 12, fill=TEXT,
                text="API bez zaštite i TLS + autentifikacija prikazani su simulacijom u kartici Zaštita zahtjeva.",
            )

    def draw_bars(self, width, height, labels, values, unit, limit):
        left, right = 140, width - 68
        top, bottom = 62, height - 60

        for index, name in enumerate(values):
            row, column = divmod(index, 2)
            x, y = left + column * 195, 15 + row * 22
            self.create_rectangle(x, y, x + 12, y + 12, fill=COLORS[name], outline="")
            self.create_text(x + 18, y + 6, text=SHORT_VARIANTS[name], anchor="w", fill=TEXT)

        for tick in range(6):
            x = left + (right - left) * tick / 5
            self.create_line(x, top, x, bottom, fill=GRID)
            self.create_text(x, bottom + 12, text=f"{limit * tick / 5:g}", fill=TEXT)
        self.create_text((left + right) / 2, bottom + 28, text=unit, fill=TEXT)

        band = (bottom - top) / len(labels)
        bar_height = max(3, min(16, band / (len(values) + 1) - 3))
        for row, label in enumerate(labels):
            center = top + (row + 0.5) * band
            self.create_text(left - 9, center, text=label, anchor="e", fill=TEXT)
            for index, (name, series) in enumerate(values.items()):
                y = center + (index - (len(values) - 1) / 2) * (bar_height + 3)
                value = series[row]
                x = left + (right - left) * value / limit
                if value:
                    self.create_rectangle(left, y - bar_height / 2, x, y + bar_height / 2,
                                          fill=COLORS[name], outline="")
                self.create_text(x + 5, y, text=f"{value:.2f}", anchor="w", fill=TEXT)
