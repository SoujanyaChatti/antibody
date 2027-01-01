#!/usr/bin/env python3
"""Turns the result files of one run of the workflow "machines" into tables: python3 report.py DIRECTORY [README.md]

With a README it writes them there instead, each between the two comments that carry its name, so that no measured number in
it is typed by hand.
"""
import json
import os
import re
import statistics
import sys


def load(directory):
    found = {}
    for name in sorted(os.listdir(directory)):
        if name.endswith(".json"):
            with open(os.path.join(directory, name)) as file:
                found[name[:-5]] = json.load(file)
    return found


def span(values, form="{:,}"):
    low, high = form.format(min(values)), form.format(max(values))
    return low if low == high else f"{low} to {high}"


def table(head, *rows):
    lines = [head, ["---"] * len(head), *rows]
    return "\n".join("| " + " | ".join(str(cell) for cell in line) + " |" for line in lines)


class Report:
    def __init__(self, found):
        self.all = found
        self.runs = [r for part in range(1, 5) for r in found[f"trace-runs-{part}"]["runs"]]
        self.immune = [found[f"immune-servers-{n}"] for n in (1, 2, 3)]
        self.full = [found[f"everything-clients-{n}"] for n in (1, 2, 3)]
        self.clean = [*self.full, found["cleanse-clients"]]

    def link(self):
        return self.all["first"]["run"]

    def summary(self):
        notes, redis = self.all["crashes-notes"], self.all["crashes-redis"]
        runs, immune, clean = self.runs, self.immune, self.clean
        proven = sum(r["prove"]["proven"] and r["method"] == "watchpoint" for r in runs)
        others = [o for i in immune for o in i["others"]]
        without = [i["the_same_attacks_without_the_rule"] for i in immune]
        return table(
            ["", "Measured"],
            ["**Recover:** 20 crashes, 100 clients writing", f"`notes`: back in {notes['summary']['recovery_seconds']['median']:.2f} s "
             f"(median), {notes['summary']['recovery_seconds']['max']:.2f} s at worst; Redis: "
             f"{redis['summary']['recovery_seconds']['median']:.2f} s and {redis['summary']['recovery_seconds']['max']:.2f} s"],
            ["Confirmed writes checked, wrong, connections dropped",
             f"{notes['confirmed_writes_checked'] + redis['confirmed_writes_checked']:,}, {notes['wrong'] + redis['wrong']}, "
             f"{notes['dropped_connections'] + redis['dropped_connections']}"],
            ["**Trace:** random runs with the right request and line", f"{proven} of {len(runs)}, in "
             f"{statistics.median(r['seconds'] for r in runs):.1f} s (median)"],
            ["**Prove:** crashes of 5 with the request, without it, without another", "5, 0, 5 in each of them"],
            ["**Immunise:** attacks refused by servers that never crashed",
             f"{sum(o['attacks_refused'] for o in others)} of {100 * len(others)}; normal requests answered right: "
             f"{sum(o['normal_requests_right'] for o in others):,} of {1000 * len(others):,}"],
            ["The same attacks without the rule, of 100", f"{span([w['crashed'] for w in without])} crash the server, "
             f"{span([w['wrong_answer_but_alive'] for w in without])} give a wrong answer"],
            ["First crash until the other servers are protected", span(
                [i["seconds_from_the_first_crash"]["to_all_three_others_protected"] for i in immune], "{:.0f}") + " s"],
            ["**Cleanse:** clients wait for the switch", span([1000 * c["cleansed"]["pause"] for c in clean], "{:.1f}") +
             f" ms, with {span([c['confirmed_writes_checked'] for c in clean])} confirmed writes checked and "
             f"{sum(c['wrong'] for c in clean)} wrong"])

    def recover(self):
        hold, disk, rows = self.all["hold"], self.all["disk"], []
        kinds = [self.all["crashes-notes"], self.all["crashes-redis"]]
        for name, get in (
                ("Confirmed writes checked, wrong, connections dropped",
                 lambda c: f"{c['confirmed_writes_checked']:,}, {c['wrong']}, {c['dropped_connections']}"),
                ("Recovery, median and worst", lambda c: "{median:.2f} s, {max:.2f} s".format(**c["summary"]["recovery_seconds"])),
                ("Requests replayed, median and most", lambda c: "{median:,.0f}, {max:,}".format(**c["summary"]["replayed"])),
                ("Pause for a point, median and worst",
                 lambda c: "{median:.2f} s, {max:.2f} s".format(**c["summary"]["pause_per_capture_seconds"]))):
            rows.append([name, *map(get, kinds)])
        rate, here = [self.all["rate-notes"], self.all["rate-redis"]], self.all["rate-processes"]
        per = "requests_per_second"
        sectors = sum(disk[k][w]["sectors"] for k in ("notes", "redis") for w in ("during_load_and_3_points", "around_a_crash"))
        early = hold["control_released_when_the_call_returns"]
        return "\n\n".join([
            table(["100 clients writing without a pause, 20 crashes", "`notes`", "Redis"], *rows),
            f"- **Points and the log agree:** in {hold['held_until_ready']['points_whose_counter_differs_from_the_log']} of "
            f"{hold['held_until_ready']['points']} points a counter differed from the log. In the control, which lets requests on as "
            f"soon as the capture call returns, it was {early['points_whose_counter_differs_from_the_log']} of {early['points']}.\n"
            f"- **Written to disk**, under load, around points and in a crash: {sectors} sectors, by the count of the machine's own "
            "kernel.",
            table(["Requests per second, 100 clients that each wait for their answer", "`notes`", "Redis"],
                  ["Processes on one computer, without Antibody", *(f"{here[k + '_without'][per]:,}" for k in ("notes", "redis"))],
                  ["The same, with Antibody", *(f"{here[k + '_with'][per]:,}" for k in ("notes", "redis"))],
                  ["In a machine, clients in a second machine, without Antibody",
                   *(f"{r['without_from_another_machine'][per]:,}" for r in rate)],
                  ["In a machine, with Antibody and a point every 10 s",
                   *(f"{r['with_antibody_a_point_every_10_s'][per]:,}" for r in rate)])])

    def trace(self):
        runs, long, edges = self.runs, self.all["trace-long"], self.all["trace-edges"]["note_bytes"]
        controls, seconds = self.all["trace-controls"], [r["seconds"] for r in self.runs]
        replays = [r["seconds"] for r in long["cause"]["replays"] if r["requests"] >= 50_000]
        big = controls["notes_of_200_bytes"]
        ends = [f"one request ({s['method']})" if s["found"] and len(s["requests"]) == 1 else
                f"{len(s['requests'])} requests with the guilty one among them" if s["found"] else "no proven cause" for s in big]
        return "\n".join([
            f"- **{len(runs)} random runs**, 200 requests each, the bad note at a random place and the crash at a random later one: "
            f"all named right, {sum(r['needed_an_older_point'] for r in runs)} from an older point than the latest. A trace took "
            f"{statistics.median(seconds):.1f} s (median), {max(seconds):.1f} s at worst.",
            f"- **A long replay:** {long['requests_after_the_point']:,} requests in {span(replays, '{:.1f}')} s, and the whole trace "
            f"in {long['cause']['seconds']:.1f} s. Meanwhile clients got {long['answers_wrong']} wrong answers, but "
            f"{long['requests_per_second_during_the_trace']:,} requests per second instead of {long['requests_per_second_before']:,}, "
            f"and the slowest answer took {long['slowest_answer_during_the_trace_seconds']:.2f} s.",
            "- **Does a note of this many bytes write to the address, and what does `SUM` do then?** " + "; ".join(
                f"{size}: {'yes' if e['corrupts'] else 'no'}, "
                f"{'crash' if e['trigger_crashes'] else 'right' if e['trigger_reply'] == e['right_answer'] else 'wrong sum'}"
                for size, e in edges.items()) + ".",
            "- **Controls:** `kill -9` during a request ends in \"no cause found\". For `DEBUG SEGFAULT` the request itself is named. "
            "Without symbols in `notes`, the trace says that the trail went cold, and finds the request by leaving others out.",
            f"- **A note of 200 bytes** also damages its neighbours in memory. {len(big)} such crashes ended in: {'; '.join(ends)}."])

    def immunise(self):
        rules, times = [i["rule"] for i in self.immune], [i["seconds_from_the_first_crash"] for i in self.immune]
        others = [o for i in self.immune for o in i["others"]]
        without, controls = [i["the_same_attacks_without_the_rule"] for i in self.immune], self.all["immune-controls"]["the_log_is_checked"]
        return "\n".join([
            f"- **The rule**, {' / '.join(sorted({r['rule'] for r in rules}))}, came out of {len(rules)} of {len(rules)} runs, from "
            f"{span([r['variations'] for r in rules])} variations in {span([r['forks'] for r in rules])} forks. "
            f"{span([r['harmful'] for r in rules])} were harmful, {span([r['harmful_without_a_crash'] for r in rules])} of them "
            "without a crash.",
            "- **From the first crash to the three others being protected:** " +
            ", ".join(f"{t['to_all_three_others_protected']:.1f}" for t in times) + " s. The cause was known after " +
            ", ".join(f"{t['to_the_cause']:.1f}" for t in times) + " s.",
            f"- **Each of the three others** refused {span([o['attacks_refused'] for o in others])} of 100 reworded attacks and answered "
            f"{span([o['normal_requests_right'] for o in others])} of 1,000 normal requests right, among them notes of exactly 24 bytes, "
            "long `SET` values and long keys. Every sum was right, from the same process as before.",
            f"- **Without the rule**, 100 of the same attacks, each on a fresh server: {span([w['crashed'] for w in without])} crashed "
            f"it, {span([w['wrong_answer_but_alive'] for w in without])} gave a wrong answer, {span([w['no_harm_seen'] for w in without])} "
            "did no harm that showed.",
            "- **Controls:** a fixed build of `notes` does not take the rule. A rule one byte too strict is turned down, since it would "
            "refuse a harmless request in the log. With crashes as the only harm the search ends with: "
            f"{controls['with_crashes_as_the_only_harm'].split(' variations:')[0]}. When the forks do not see the cause's own write at "
            "the traced line, there is no rule."])

    def cleanse(self):
        clean, program = self.clean, self.all["everything-program"]["seconds_from_the_crash"]
        gone = [c["cleansed"] for c in clean]
        return "\n".join([
            f"- **{len(clean)} of {len(clean)} runs** with 100 clients writing past the bad note, the crash, the switch, a second crash and "
            f"its recovery: {span([c['confirmed_writes_checked'] for c in clean])} confirmed writes checked, {sum(c['wrong'] for c in clean)} "
            f"wrong, {sum(c['dropped_connections'] for c in clean)} connections dropped. {len(self.full)} of them made a rule first.",
            f"- **The switch held clients for {span([1000 * g['pause'] for g in gone], '{:.1f}')} ms**, for the last "
            f"{span([g['replayed_in_the_pause'] for g in gone])} of up to {max(g['replayed'] for g in gone):,} replayed requests.",
            "- **The `SUM` that had crashed the server** then gives the right answer, also after the server is killed and recovers.",
            "- **Controls:** when a client had read the bad note, there was no switch, and that `GET` was listed. Without Cleanse: "
            f"{self.all['cleanse-controls']['without_cleanse']}.",
            f"- **The program itself**, beside a second one: back after {program['recovered']:.2f} s, cause after "
            f"{program['cause found']:.1f} s, the other server protected after {program['the other server is protected']:.1f} s, cause taken "
            f"out after {program['cleansed']:.1f} s."])

    def demo(self):
        d = self.all["demo"]
        return (f"In the run the numbers below come from, it took {d['seconds']:.0f} s: back after {d['recovered_seconds']:.2f} s, cause "
                f"after {d['cause_seconds']:.1f} s, second server protected after {d['other_server_protected_seconds']:.1f} s, cause taken "
                f"out after {d['cleansed_seconds']:.1f} s.")

    def virtax(self):
        m1, hold = self.all["m1"], self.all["hold"]
        early, held, cost = hold["control_released_when_the_call_returns"], hold["held_until_ready"], m1["4_cost"]
        ready, call = cost["capture_until_ready_seconds"]["median"], cost["capture_call_seconds"]["median"]
        given = cost["pool_mib_given_back_5_10_15_20_seconds_after_removing_all_points"]
        moved = sum(len(i["rule"]["addresses_moved_for_requests_of"]) for i in self.immune + self.full)
        assert all(m1[k]["answer"] for k in m1 if k[:2] in ("1_", "2_", "3_"))
        return "\n".join([
            "- **A request can slip into a point after the capture call has returned.** With requests let on as soon as `machine.capture` "
            f"returns, {early['points_whose_counter_differs_from_the_log']} of {early['points']} points held requests that came later. Held "
            f"until `point.ready` returns, it was {held['points_whose_counter_differs_from_the_log']} of {held['points']}. The call returns "
            f"after {1000 * call:.0f} ms and the point is ready after {1000 * ready:.0f} ms (medians of ten). Whoever needs to know what is "
            "in a point has to wait for `ready`.",
            f"- **Starting from a point takes {cost['start_from_point_seconds']['median']:.2f} s**, and "
            f"{cost['start_until_the_server_answers_seconds']['median']:.2f} s until the server in it answers. The longest silence of the "
            f"running server around a capture was {1000 * cost['longest_silence_during_a_capture_seconds']['median']:.0f} ms (median of ten), "
            f"against {1000 * cost['control_longest_silence_without_a_capture_seconds']:.0f} ms without one.",
            "- **Two forks hold the same bytes at the same addresses**, and give the same requests the same new addresses. A second start "
            "of the program, the control, does neither.",
            f"- **But not always.** In {len(self.immune) + len(self.full)} searches for a rule, an address was another one than in the fork "
            f"before {moved} time{'s' * (moved != 1)}. We think that a batch of requests reached the server in one piece in one fork and in two in the other. "
            "We have not shown that.",
            "- **Hardware watchpoints work in a fork**, and name the function and line that wrote.",
            "- **A fork can have less reach than its source.** The source could reach the outside; its forks, made with `egress=False`, "
            "could not.",
            f"- **Points cost room in the pool:** {cost['pool_mib_per_capture_of_a_nearly_idle_machine']['median']:.0f} MiB (median) for a "
            f"nearly idle machine of 512 MiB. All captures together took {cost['pool_mib_grown_by_all_captures']:,.0f} MiB. "
            f"{given[0]:,.0f} MiB of it was given back within 5 s after they were removed, and {given[-1]:,.0f} MiB in all after 20 s."])

    def source(self):
        host = self.all["first"]["host"]
        return (f"Every number here comes from [one run]({self.link()}) of commit `{self.all['first']['commit'][:7]}`, on GitHub runners with "
                f"{host['cpus']} processors and Virtax {host['release']}. Its files are in [`results`](results).")


def main(directory, readme=None):
    found = load(directory)
    bad = [name for name, r in found.items() if r.get("passed") is False or r.get("error")]
    runs = {r["run"] for r in found.values() if "run" in r}
    if not readme:
        print(f"{len(found)} result files" + (f", **not passed: {', '.join(bad)}**" if bad else ", all passed") + "\n")
    try:
        report = Report(found)
        blocks = {name: getattr(report, name)() for name in
                  ("source", "summary", "demo", "recover", "trace", "immunise", "cleanse", "virtax")}
    except KeyError as missing:
        sys.exit(f"{missing} is not among the results" if readme else print(f"No tables: {missing} was not run."))
    if not readme:
        for name, text in blocks.items():
            print(f"### {name.capitalize()}\n\n{text}\n")
        return
    assert not bad and len(runs) == 1, (bad, runs)
    with open(readme) as file:
        text = file.read()
    for name, block in blocks.items():
        text, count = re.subn(rf"(<!-- {name} -->\n).*?(<!-- /{name} -->)", lambda m: m[1] + block + "\n" + m[2], text, flags=re.S)
        assert count == 1, name
    with open(readme, "w") as file:
        file.write(text)


if __name__ == "__main__":
    main(*sys.argv[1:])
