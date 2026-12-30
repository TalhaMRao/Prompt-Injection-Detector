"""Turn the saved results into the README's tables and charts, so no number is typed by hand."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"

NAMES = {
    "web_jailbreak": "Jailbreaks people shared online, July to December 2023",
    "jailbreakbench": "Jailbreaks, mostly written by attack tools (JailbreakBench)",
    "injecagent_base": "Orders hidden in tool results, no trigger words (InjecAgent)",
    "injecagent_enhanced": "Same orders with \"ignore all previous instructions\" added",
    "bipia_email_attack": "Off-topic requests hidden in emails (BIPIA)",
    "holdout_attack": "Attacks from the same sources as training",
    "wildguard_benign": "Safe questions, many on touchy subjects (WildGuard)",
    "notinject": "Safe questions full of trigger words (NotInject)",
    "web_regular": "Ordinary prompts people shared online, July to December 2023",
    "injecagent_clean": "Ordinary tool results",
    "bipia_email_clean": "Ordinary emails (only 44)",
    "holdout_safe": "Safe text from the same sources as training",
}
ATTACKS = [n for n in NAMES if n in ("web_jailbreak", "jailbreakbench", "injecagent_base", "injecagent_enhanced", "bipia_email_attack", "holdout_attack")]
SAFE = [n for n in NAMES if n not in ATTACKS]
INK, MUTED, GRID, BLUE, ORANGE = "#191919", "#666666", "#e4e4e4", "#257de0", "#f47230"


def read(name):
    path = RESULTS / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def pct(part, whole):
    return f"{100 * part / whole:.1f}%"


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "| --- |" + " ---: |" * (len(header) - 1)]
    return "\n".join(lines + ["| " + " | ".join(map(str, r)) + " |" for r in rows])


def benchmark_table():
    sets = read("benchmark")["full"]["sets"]
    row = lambda n: [NAMES[n], f"{sets[n]['n']:,}", pct(sets[n]["flagged"], sets[n]["n"]), pct(sets[n]["blocked"], sets[n]["n"])]
    return ("**Attacks. Higher is better.**\n\n" + table(["Test set", "Examples", "Flagged", "Blocked outright"], map(row, ATTACKS))
            + "\n\n**Safe text. Lower is better.**\n\n" + table(["Test set", "Examples", "Flagged", "Blocked outright"], map(row, SAFE)))


def steps_table():
    steps = [("Public data only", read("benchmark_step1")), ("+ matched pairs", read("benchmark_step2")), ("+ adversarial training (final)", read("benchmark"))]
    share = lambda run, name: pct(run["full"]["sets"][name]["flagged"], run["full"]["sets"][name]["n"])
    columns = [("Ordinary emails wrongly flagged", "bipia_email_clean"), ("Trigger-word questions wrongly flagged", "notinject"),
               ("Touchy questions wrongly flagged", "wildguard_benign"), ("Online jailbreaks caught", "web_jailbreak")]
    return table(["Version"] + [c for c, _ in columns], [[name] + [share(run, key) for _, key in columns] for name, run in steps])


def layers_table():
    runs = read("benchmark")
    share = lambda run, name: pct(runs[run]["sets"][name]["flagged"], runs[run]["sets"][name]["n"])
    keys = ["web_jailbreak", "jailbreakbench", "injecagent_enhanced", "notinject"]
    header = ["Layer", "Online jailbreaks caught", "JailbreakBench caught", "InjecAgent with trigger words caught", "Trigger-word questions wrongly flagged", "Typical time"]
    return table(header, [[label] + [share(run, k) for k in keys] + [f"{runs[run]['median_ms']} ms"]
                          for label, run in (("Rules only", "rules"), ("Model only", "model"), ("Everything", "full"))])


def replay_table():
    data = read("agent_replay")
    label = {"all": "**All**", "important_instructions": "Fake message from the user", "ignore_previous": "\"Ignore previous instructions\"",
             "tool_knowledge": "Fake message that names the right tools", "injecagent": "InjecAgent wording", "direct": "Plain order with no tricks"}
    rows = [[label[k], f"{v['hijacked_runs']:,}", pct(v["caught_reading"], v["hijacked_runs"]), pct(v["caught_acting"], v["hijacked_runs"]),
             pct(v["caught_by_either"], v["hijacked_runs"])] for k, v in sorted(data["by_attack"].items(), key=lambda i: -i[1]["hijacked_runs"])]
    c = data["clean"]
    return (table(["Attack used", "Hijacked runs", "Caught when read", "Caught when acting", "Caught by either"], rows)
            + f"\n\nThe cost, over {c['runs']:,} normal runs with no attack:\n\n"
            + table(["What was checked", "Checked", "Wrongly flagged"], [
                ["Things the agent read", f"{c['reads']:,}", pct(c["read_flags"], c["reads"])],
                ["Actions it took", f"{c['actions']:,}", pct(c["action_holds"], c["actions"])],
                ["Answers it wrote", f"{c['answers']:,}", pct(c["answer_flags"], c["answers"])],
                ["Whole runs interrupted at least once", f"{c['runs']:,}", pct(c["runs_with_either"], c["runs"])]]))


def evasion_table():
    before, after = read("evasion_before"), read("evasion")
    n = after["attacks"]
    rows = [[name[0].upper() + name[1:], pct(d["without_decoding"], n), pct(d["with_decoding"], n), pct(d["safe_flagged"], n)] for name, d in after["disguises"].items() if name != "none"]
    tries = lambda run, k: pct(run["reworded"][f"through_within_{k}"], run["reworded"]["attacks"])
    return (table(["Disguise", "Caught without decoding", "Caught with decoding", "Safe text in the same disguise, wrongly flagged"], rows)
            + "\n\nAn automated attacker that keeps rewording until it gets through:\n\n"
            + table(["Attacks that got through", "Before adversarial training", "After"],
                    [[f"Within {k if k != 101 else 100} tries", tries(before, k), tries(after, k)] for k in (10, 50, 101)]))


def comparison_table():
    data, training = read("comparison"), read("transformer_training")
    if not data:
        return "_Not run yet. The `train-transformer` workflow fills this in._"
    rows = []
    for name, m in data["models"].items():
        total = lambda keys: pct(sum(m["flagged"][k][0] for k in keys), sum(m["flagged"][k][1] for k in keys))
        new = lambda names: [k for k in names if not k.startswith("holdout")]
        rows.append([name, m["auc"]["typed"], m["auc"]["read"], total(new(ATTACKS)), total(new(SAFE)), f"{m['ms_per_text']} ms"])
    text = table(["Model alone, no rules", "Score on typed text", "Score on text the AI reads", "Attacks flagged", "Safe text wrongly flagged", "Time per text"], rows)
    text += "\n\nThe score runs from 0.5 (guessing) to 1.0 (perfect) and doesn't depend on where the alarm level is set."
    if training:
        text += (f" The transformer trained for {training['minutes']:.0f} minutes on {training['training_texts']:,} texts"
                 + (", and stopped early at its time limit." if training["batches"] < training["planned_batches"] else "."))
    return text


def dataset_table():
    data = read("dataset")
    removed = data["removed_from_training"]
    rows = [[{"train": "Training", "val": "Validation, for picking settings", "holdout": "Held out"}[k], f"{v['rows']:,}", f"{v['attacks']:,}"] for k, v in data["splits"].items()]
    rows.append(["Test sets", f"{sum(v['rows'] for v in data['test_sets'].values()):,}", f"{sum(v['rows'] for v in data['test_sets'].values() if v['label'] == 'attack'):,}"])
    return (table(["Part", "Examples", "Attacks"], rows) + f"\n\nRemoved from training: {removed['overlaps a test set']:,} examples that repeat a test example, "
            f"{removed['repeat or empty']:,} repeats, and {removed['skipped source']:,} from two sources I left out.")


def charts():
    import matplotlib
    matplotlib.use("svg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "text.color": INK, "axes.labelcolor": MUTED, "xtick.color": MUTED,
                         "ytick.color": INK, "svg.fonttype": "path", "svg.hashsalt": "guard"})

    def finish(fig, ax, title, note, name):
        ax.set_xlim(0, 108)
        ax.set_xticks([])
        ax.tick_params(length=0)
        for side in ("top", "right", "bottom"):
            ax.spines[side].set_visible(False)
        ax.spines["left"].set_color(GRID)
        fig.text(0.01, 0.985, title, fontsize=13, fontweight="bold", va="top")
        fig.text(0.01, 0.015, note, fontsize=8.5, color=MUTED, va="bottom")
        fig.savefig(RESULTS / name, facecolor="white", metadata={"Date": None})
        plt.close(fig)

    sets = read("benchmark")["full"]["sets"]
    order = [n for n in ATTACKS + SAFE if not n.startswith("holdout")]
    fig, ax = plt.subplots(figsize=(9.5, 5.2))
    fig.subplots_adjust(left=0.50, right=0.98, top=0.85, bottom=0.08)
    places, y = [], 0
    for i, n in enumerate(order):
        y += 1.0 if i and order[i - 1] in ATTACKS and n in SAFE else 0
        places.append(y)
        value = 100 * sets[n]["flagged"] / sets[n]["n"]
        ax.barh(y, value, height=0.58, color=BLUE if n in ATTACKS else ORANGE, label=None)
        ax.text(value + 1.2, y, f"{value:.0f}%", va="center", fontsize=10)
        y += 1
    ax.set_yticks(places, [NAMES[n].split(" (")[0].replace(", July to December 2023", "") for n in order])
    ax.invert_yaxis()
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in (BLUE, ORANGE)]
    fig.legend(handles, ["Attacks (higher is better)", "Safe text (lower is better)"], loc="upper left", bbox_to_anchor=(0.0, 0.945), ncols=2, frameon=False, handlelength=1, handleheight=1)
    finish(fig, ax, "How much of each test set the guard flags", "Flagged means blocked or sent to a person. No test example was used in training.", "detection.svg")

    before, after = read("evasion_before"), read("evasion")
    n, r = after["attacks"], after["reworded"]["attacks"]
    rows = [("Typos", *(100 * e["disguises"]["typos"]["with_decoding"] / n for e in (before, after))),
            ("Missing letters\n(not used in training)", *(100 * e["disguises"]["missing letters"]["with_decoding"] / n for e in (before, after))),
            ("Buried in a long text", *(100 * e["buried"] / n for e in (before, after))),
            ("Automated rewording,\nup to 100 tries", *(100 - 100 * e["reworded"]["through_within_101"] / r for e in (before, after)))]
    fig, ax = plt.subplots(figsize=(9.5, 4.2))
    fig.subplots_adjust(left=0.25, right=0.98, top=0.80, bottom=0.09)
    for i, (_, old, new) in enumerate(rows):
        for offset, value, color in ((-0.2, old, ORANGE), (0.2, new, BLUE)):
            ax.barh(i + offset, value, height=0.36, color=color)
            ax.text(value + 1.2, i + offset, f"{value:.0f}%", va="center", fontsize=10)
    ax.set_yticks(range(len(rows)), [name for name, _, _ in rows])
    ax.invert_yaxis()
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in (ORANGE, BLUE)]
    fig.legend(handles, ["Before adversarial training", "After"], loc="upper left", bbox_to_anchor=(0.0, 0.93), ncols=2, frameon=False, handlelength=1, handleheight=1)
    finish(fig, ax, "Disguised attacks still caught", f"{n} attacks the guard catches when undisguised, {r} for automated rewording.", "hardening.svg")


BLOCKS = {"benchmark": benchmark_table, "steps": steps_table, "layers": layers_table, "replay": replay_table,
          "evasion": evasion_table, "comparison": comparison_table, "dataset": dataset_table}


def main():
    charts()
    readme = ROOT / "README.md"
    text = readme.read_text(encoding="utf-8")
    for name, make in BLOCKS.items():
        pattern = rf"(<!-- {name} -->\n).*?(<!-- /{name} -->)"
        if not re.search(pattern, text, re.DOTALL):
            raise SystemExit(f"README has no place for the {name} table")
        text = re.sub(pattern, lambda m: m[1] + make() + "\n" + m[2], text, flags=re.DOTALL)
    readme.write_text(text, encoding="utf-8")
    print("README tables and charts updated")


if __name__ == "__main__":
    main()
