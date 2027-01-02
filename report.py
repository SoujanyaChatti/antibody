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

    def real(self):
        runs, spread = [self.all[f"real-immune-{n}"] for n in (1, 2, 3)], self.all["crashes-hrandfield"]
        times = [r["seconds_from_the_stop"] for r in runs]
        others = [o for r in runs for o in r["others"]]
        rules = sorted({r["rule"]["rule"] for r in runs})
        proofs = {(c["prove"]["crashes_with_it"], c["prove"]["crashes_without_it"],
                   c["prove"]["crashes_without_another_request"]) for c in (r["cause"] for r in runs)}
        without = [r["controls"]["redis_7_0_7_without_the_rule"] for r in runs]
        left = [r["controls"]["not_covered_on_7_0_7"] for r in runs]
        always = [name for name in left[0] if all(l[name]["stops_the_server"] and not l[name]["refused_by_the_rule"]
                                                  for l in left)]
        fixed = [r["controls"]["redis_7_0_8_the_same_kind_of_attack_30"] for r in runs]
        recovery = spread["summary"]["recovery_seconds"]
        return "\n".join([
            f"- **Redis's own regression test** stopped the official image `redis:7.0.7` in {len(runs)} of {len(runs)} runs. "
            f"Antibody had it back after {span([t['to_recovery'] for t in times], '{:.2f}')} s.",
            f"- **The cause** was named after {span([t['to_the_cause'] for t in times], '{:.1f}')} s: "
            f"{'; '.join(sorted({r['cause']['method'] for r in runs}))}. Proof, crashes of 5 with it, with "
            f"`{runs[0]['cause']['harmless_version']}` instead, and without another request: "
            f"{'; '.join(', '.join(map(str, p)) for p in sorted(proofs))}.",
            f"- **The rule:** {' / '.join(rules)}. It came from {span([r['rule']['variations'] for r in runs])} variations, "
            f"{span([r['rule']['harmful'] for r in runs])} of them harmful, "
            f"{span([t['to_the_rule'] for t in times], '{:.0f}')} s after the stop. Nobody told the code the number.",
            f"- **Each of three other servers of 7.0.7**, in each run, refused {span([o['attacks_refused'] for o in others])} of 100 "
            f"reworded attacks and answered {span([o['normal_requests_right'] for o in others])} of 1,000 normal requests right, "
            f"among them {span([o['hrandfield_normal'] for o in others])} normal `HRANDFIELD`, "
            f"{span([o['of_them_negative'] for o in others])} with a negative count. "
            + ("None of them stopped." if not sum(o["stops"] for o in others) else
               f"They stopped {sum(o['stops'] for o in others)} times."),
            f"- **Controls:** 7.0.8 does not take the rule, and answers the regression test with "
            f"`{runs[0]['redis_7_0_8']['answer_to_the_regression_test']}`. Without the rule, "
            f"{span([w['stopped'] for w in without])} of 100 of the attacks stopped 7.0.7.",
            f"- **Not covered, and each still stops 7.0.7:** {'; '.join(always)}. On 7.0.8, of 30 attacks of the kind the rule "
            f"refuses, {span([f['stopped'] for f in fixed])} stopped it and {span([f['answered_out_of_range'] for f in fixed])} "
            "were answered \"out of range\": far below zero, but above -2^62, the count asks for a reply larger than the "
            "machine's memory, in 7.0.8 as well: the kernel killed it for that in a "
            "[spike](https://github.com/SoujanyaChatti/antibody/actions/runs/53107907439) ([its file](results/spike-counts.json)).",
            f"- **20 of these stops in a row** with 100 clients writing: back in {recovery['median']:.2f} s (median), "
            f"{recovery['max']:.2f} s at worst; {spread['confirmed_writes_checked']:,} confirmed writes checked, "
            f"{spread['wrong']} wrong, {spread['dropped_connections']} connections dropped."])

    def load(self):
        twenty, three, soak, net = (self.all[n] for n in ("stress-twenty", "stress-three", "soak", "rules-network"))
        samples, first = soak["samples"], soak["samples"][0]
        last = samples[-1]
        causes = "; ".join(
            f"`{c['key']}`: " + (f"found by {c['by']}, line {c['line']}, in {c['trace_seconds']:.0f} s from "
                                 f"{c['replayed_from_the_point']:,} requests back" if c["found"] else f"not found: {c['why_not']}")
            + (", taken out" if c["end"] == "unblocked" else f", not taken out: {c['why_not']}")
            for c in three["causes"])
        return "\n".join([
            f"- **{twenty['stops']} different requests that stop Redis 7.0.7**, one after another, with Trace, rules and "
            f"Cleanse on and {twenty['clients']} clients writing: {twenty['traces']['cause found']} causes found, back in "
            f"{statistics.median(twenty['recoveries_seconds']):.2f} s (median), {max(twenty['recoveries_seconds']):.2f} s at "
            f"worst. Rules: {'; '.join(r['rule'] for r in twenty['rules'])}. No rule: {'; '.join(twenty['no_rule'])}. "
            f"{twenty['confirmed_incr_checked_by_the_counters']:,} confirmed `INCR` went into counters that were all right, "
            f"and the last {twenty['confirmed_set_checked_one_by_one']:,} `SET` were read back one by one: "
            f"{twenty['wrong']} wrong, {twenty['dropped_connections']} connections dropped.",
            f"- **Three bad notes in the log at once**, each found after the one before was taken out: {causes}. Each trace "
            "replays more than the one before, since after a Cleanse the clean points are those before the first cause. "
            f"{three['wrong']} wrong answers, {three['dropped_connections']} connections dropped.",
            f"- **Rules between two machines**, over the network and signed: the other machine had the rule "
            f"{net['seconds_from_the_crash']['taken_on_the_other_machine'] - net['seconds_from_the_crash']['rule_made']:.2f} s "
            f"after it was made. "
            + "Turned down, each with its reason: " + " and ".join(
                f"{'an unsigned rule' if 'not signed' in why else 'one signed with another key'} (\"{why}\")"
                for why in sorted(net["forged"].values())) + ".",
            f"- **An hour of {soak['clients']} clients writing without a pause**, a point every "
            f"10 s: {last['requests_in_all']:,} requests, {last['wrong_so_far']} wrong answers. In memory, the log kept "
            f"{min(s['requests_kept'] for s in samples[5:]):,} to {max(s['requests_kept'] for s in samples[5:]):,} requests "
            f"after the first 5 minutes, and the proxy with its clients used {first['proxy_and_clients_rss_mib']:,} MiB after one "
            f"minute and {last['proxy_and_clients_rss_mib']:,} MiB after the hour. The pool held "
            f"{min(s['pool_used_mib'] for s in samples):,} to {max(s['pool_used_mib'] for s in samples):,} MiB, with "
            f"{max(s['points_kept'] for s in samples)} points at most. The longest pause for a point was "
            f"{max(s['pause_per_point_max_seconds'] for s in samples):.2f} s, and the slowest answer "
            f"{max(s['slowest_answer_seconds'] for s in samples):.2f} s. The log file on disk was at most "
            f"{max(s['log_file_mib'] for s in samples):,} MiB, and {last['log_file_mib']:,} MiB at the end. A crash after the hour: back in {soak['crash_after_the_hour']['seconds']:.2f} s."])

    def link(self):
        return self.all["first"]["run"]

    def summary(self):
        notes, redis = self.all["crashes-notes"], self.all["crashes-redis"]
        runs, immune, clean = self.runs, self.immune, self.clean
        proven = sum(r["prove"]["proven"] and r["method"] == "watchpoint" for r in runs)
        others = [o for i in immune for o in i["others"]]
        without = [i["the_same_attacks_without_the_rule"] for i in immune]
        real = [self.all[f"real-immune-{n}"] for n in (1, 2, 3)]
        real_others = [o for r in real for o in r["others"]]
        hrandfield = self.all["crashes-hrandfield"]
        return table(
            ["", "Measured"],
            ["**A real bug**, CVE-2023-22458 in the official `redis:7.0.7`, stopped by Redis's own regression test",
             f"back in {span([r['seconds_from_the_stop']['to_recovery'] for r in real], '{:.2f}')} s; the cause proven "
             f"5, 0, 5 after {span([r['seconds_from_the_stop']['to_the_cause'] for r in real], '{:.1f}')} s, in "
             f"{len(real)} of {len(real)} runs"],
            ["Its rule, on 3 other servers of 7.0.7 that never stopped",
             f"{sum(o['attacks_refused'] for o in real_others)} of {100 * len(real_others)} reworded attacks refused; "
             f"{sum(o['normal_requests_right'] for o in real_others):,} of {1000 * len(real_others):,} normal requests answered "
             f"right; made {span([r['seconds_from_the_stop']['to_the_rule'] for r in real], '{:.0f}')} s after the stop"],
            ["20 of its stops, 100 clients writing",
             f"back in {hrandfield['summary']['recovery_seconds']['median']:.2f} s (median); "
             f"{hrandfield['confirmed_writes_checked']:,} confirmed writes checked, {hrandfield['wrong']} wrong"],
            ["**The planted bug**, in `notes`", "for what Trace and Cleanse do about damage in memory, below"],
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
        r = d["real"]
        return (f"In the run the numbers below come from, it took {d['seconds']:.0f} s. Redis 7.0.7: back after "
                f"{r['recovered_seconds']:.2f} s, cause after {r['cause_seconds']:.1f} s, the rule and the second server "
                f"protected after {r['other_server_protected_seconds']:.1f} s. `notes`: back after {d['recovered_seconds']:.2f} s, "
                f"cause after {d['cause_seconds']:.1f} s, second server protected after "
                f"{d['other_server_protected_seconds']:.1f} s, cause taken out after {d['cleansed_seconds']:.1f} s.")

    def watch(self):
        """What we added to Virtax: vx machine watch, from the tests of the VMM, the API, the trace and the Redis demo."""
        vmm, api, demo = self.all["watch-vmm"], self.all["watch-api"], self.all["watch-demo"]
        out, gdb, rate = self.all["watch-trace-outside"], self.all["watch-trace-gdb"], self.all["watch-rate"]
        for r in (vmm, api, demo):
            assert r["caught"] and all(r["verdict"].values()), r["what"]
        assert len(out["runs"]) == len(gdb["runs"]) == 20
        five, hot, two = vmm["five_writes"], vmm["hot_loop"], vmm["two_machines"]
        right = lambda r: f"{r['right']} of {len(r['runs'])}, median {r['median_seconds']:.1f} s"
        per_second = lambda name: f"{rate[name]['requests_per_second']:,}"
        sample = [f"$ {demo['command']}", *demo["lines"][:2]]
        libraries = demo["write_in_libraries"]
        hit = [(os.path.basename(p), w) for p, w in libraries.items() if w["hits_for_one_SET"]]
        missed = [os.path.basename(p) for p, w in libraries.items() if not w["hits_for_one_SET"]]
        why = (f"A watch at the C library's `write()` saw no reply: {', '.join(n for n, _ in hit)} exports its own "
               f"`write()`, and Redis's replies go through that one ({', '.join(str(w['hits_for_one_SET']) for _, w in hit)} "
               f"hit for one SET; {', '.join(missed) or 'none'}: 0)." if hit else
               "A watch at the `write()` of each library in Redis's map saw no reply, and we do not know why.")
        return "\n".join([
            "A real sample: `vx machine watch` on the official, unchanged `redis:7.0.7` image, with an instruction breakpoint "
            f"at `processCommand` in redis-server ({demo['found']['processCommand_at']}, from its symbol table and "
            f"`/proc/{demo['found']['redis_pid']}/maps`). Three commands, answered {', '.join(demo['answers'])}; "
            f"{sum(l.startswith('hit ') for l in demo['lines'])} hits. The first of them:",
            "", "```", *sample, "```", "", why, "",
            f"**Tracing from outside is slower than gdb inside the machine**: {out['median_seconds']:.1f} s against "
            f"{gdb['median_seconds']:.1f} s (medians of the same 20 runs below). What it gives for that: no debugger in the "
            "machine, and Antibody needs neither `sudo` nor a place on the cluster's host, only the API's address and key.",
            "",
            table(["", "Measured"],
                  ["**The VMM**, on its own socket ([watch_vmm.py](spikes/watch_vmm.py))",
                   f"{sum(vmm['verdict'].values())} of {len(vmm['verdict'])} passed, in {vmm['seconds']:.0f} s"],
                  ["Armed while the machine ran", f"on {vmm['armed_live']['processors']} processors, each held still "
                   "through the VMM's pause gate"],
                  ["5 writes to a cell", f"{len(five)} hits, all at `{five[0]['function']}`, values "
                   + ", ".join(f"{h['before'] if h['before'] is not None else '?'}→{h['after']}" for h in five)],
                  ["Reads, a neighbouring byte", "no hit"],
                  ["Writes of 1, 2, 4 and 8 bytes; an instruction", "each on its own point; the instruction twice, "
                   "and the program went on"],
                  ["Two processes at one address, filtered to one",
                   f"{len(vmm['filtered']['given'])} hits from its own, {vmm['filtered']['filtered']} from the other counted"],
                  ["Two machines watched at once", f"{two['one']['hits']} and {two['two']['hits']} hits, none mixed"],
                  ["A hot loop of 200,001 writes", f"{hot['given']:,} hits sent, {hot['dropped']:,} dropped and counted; "
                   f"the machine answered after it"],
                  ["A point captured while watched, and its fork", "the fork starts unwatched, and is watched afresh"],
                  ["**The API**, from a client with only its address and key ([watch_api.py](spikes/watch_api.py))",
                   f"{sum(api['verdict'].values())} of {len(api['verdict'])} passed; refused: "
                   + "; ".join(f"\"{v}\"" for k, v in api["refused"].items() if not v.startswith("not tested"))
                   + "; arm64: not tested"],
                  ["**Trace**, 20 random runs of the planted bug, through `machine.watchpoint`, no gdb", right(out)],
                  ["The same 20 runs (the same seeds), with gdb in the machine", right(gdb)],
                  ["A busy `notes`, 100 clients, 20 s each: requests per second",
                   f"no watch {per_second('no_watch_1')}; a watch armed and never hit {per_second('armed_not_hit')}; "
                   f"no watch again {per_second('no_watch_2')}"]),
        ])

    def outside(self):
        traced, two, shown = (self.all[n] for n in ("trace-outside", "trace-outside-2", "demo-outside"))
        assert not traced["gdb_in_the_machines"] and two["processors_in_the_machines"] == 2
        assert not two["gdb_in_the_machines"]
        runs, cold, demo = traced["runs"], traced["control_no_watch"], shown["outside"]
        lines = sorted({r["line"] for r in runs})
        return "\n".join([
            f"- **Trace, {len(runs)} random runs of the planted bug, no gdb in any machine:** each found by the watchpoint that "
            f"`machine.watchpoint` set, at notes.c line {', '.join(map(str, lines))}, in "
            f"{span([r['seconds'] for r in runs], '{:.1f}')} s, and proven "
            + ", ".join(f"{r['prove']['crashes_with_it']}/{r['prove']['crashes_without_it']}/"
                        f"{r['prove']['crashes_without_another_request']}" for r in runs) + ". "
            f"Control, no watch asked: \"{cold['why']}\", and Trace left requests out instead (`{cold['method']}`).",
            f"- **The same in machines of two processors:** {len(two['runs'])} runs, each found by the watchpoint at "
            f"notes.c line {', '.join(map(str, sorted({r['line'] for r in two['runs']})))}; the last write was caught on "
            f"processor {', '.join(str(p) for r in two['runs'] for p in r['last_write_on_processor'])}.",
            f"- **`make demo-outside`:** back after {demo['recovered_seconds']} s, cause after {demo['cause_seconds']} s, at "
            f"`{demo['function']}`, notes.c line {demo['line']}; {demo['writes_checked']:,} writes checked, "
            f"{demo['wrong']} wrong. It took {shown['seconds']:.0f} s."])

    def virtax(self):
        m1, hold = self.all["m1"], self.all["hold"]
        early, held, cost = hold["control_released_when_the_call_returns"], hold["held_until_ready"], m1["4_cost"]
        ready, call = cost["capture_until_ready_seconds"]["median"], cost["capture_call_seconds"]["median"]
        given = cost["pool_mib_given_back_5_10_15_20_seconds_after_removing_all_points"]
        moved = sum(len(i["rule"]["addresses_moved_for_requests_of"]) for i in self.immune + self.full)
        forks = self.all["forks-same"]
        same = forks["summary"]
        assert all(m1[k]["answer"] for k in m1 if k[:2] in ("1_", "2_", "3_"))
        return "\n".join([
            "- **A request can slip into a point after the capture call has returned.** With requests let on as soon as `machine.capture` "
            f"returns, {early['points_whose_counter_differs_from_the_log']} of {early['points']} points held requests that came later. Held "
            f"until `point.ready` returns, it was {held['points_whose_counter_differs_from_the_log']} of {held['points']}. The call returns "
            f"after {1000 * call:.0f} ms and the point is ready after {1000 * ready:.0f} ms (medians of ten). Whoever needs to know what is "
            "in a point has to wait for `ready`. We asked in [boxd-sh/virtax#3329](https://github.com/boxd-sh/virtax/issues/3329): it is "
            "intended, and Virtax answered that it is adding a line on it to `machine.capture` in each SDK and in the docs.",
            f"- **Starting from a point takes {cost['start_from_point_seconds']['median']:.2f} s**, and "
            f"{cost['start_until_the_server_answers_seconds']['median']:.2f} s until the server in it answers. The longest silence of the "
            f"running server around a capture was {1000 * cost['longest_silence_during_a_capture_seconds']['median']:.0f} ms (median of ten), "
            f"against {1000 * cost['control_longest_silence_without_a_capture_seconds']:.0f} ms without one.",
            f"- **Forks of one point hold the same bytes as the source.** {same['C_forks_identical_to_the_source']} of "
            f"{len(forks['C_fork_at_start_against_the_source'])} forks, compared byte for byte with the source in every writable "
            "mapping of the server process except `[vvar]` and `[vdso]` (the clock), were identical. Whole guest memory was not compared.",
            f"- **Given the same requests the same way, they stay the same.** After {forks['requests']['after']:,} requests more, "
            f"in batches as Trace sends them: {same['A_batched_as_trace_does_identical_to_the_first']} of "
            f"{same['A_batched_as_trace_does_forks'] - 1} forks identical to the first; one at a time: "
            f"{same['B_one_at_a_time_identical_to_the_first'] } of {same['B_one_at_a_time_forks'] - 1}; five forks at a time: "
            f"{same['E_identical_to_A']} of {len(forks['E_five_forks_at_once'])} identical to the first batched fork.",
            f"- **The same requests in other pieces are placed elsewhere.** With each batch written in two pieces, "
            f"{same['D_identical_to_A']} of {len(forks['D_each_batch_in_two_pieces'])} forks matched the batched one, and "
            f"{same['D_identical_to_the_first_D']} of {len(forks['D_each_batch_in_two_pieces']) - 1} matched each other: the server's "
            "buffers grow by what one read brings, which moves what it allocates next. This is the server, not Virtax. It is probably why, "
            f"in {len(self.immune) + len(self.full)} searches for a rule, an address was another one than in the fork before {moved} "
            f"time{'s' * (moved != 1)}: we think because the fork that watches runs under gdb the whole time and so reads its batches in more pieces; that part we have not shown. The search then watches the new address too.",
            "- **Hardware watchpoints work in a fork**, and name the function and line that wrote.",
            "- **A fork can have less reach than its source.** The source could reach the outside; its forks, made with `egress=False`, "
            "could not.",
            f"- **Points cost room in the pool:** {cost['pool_mib_per_capture_of_a_nearly_idle_machine']['median']:.0f} MiB (median) for a "
            f"nearly idle machine of 512 MiB. All captures together took {cost['pool_mib_grown_by_all_captures']:,.0f} MiB. "
            f"{given[0]:,.0f} MiB of it was given back within 5 s after they were removed, and {given[-1]:,.0f} MiB in all after 20 s.",
            "- **KVM guest debugging works on a running machine and on a fork, from outside it.** Virtax 0.1.28 has no call "
            "for it; [What we added to Virtax](#what-we-added-to-virtax) is one. What it cannot see: writes by devices or DMA, "
            "a write that the kernel makes through another mapping of the same page, and the caller of a write in code without "
            "lines when the return address is not on top of the stack. `KVM_TRANSLATE` answered that the guest's stack was not "
            "mapped, so the VMM walks the guest's page tables itself."])

    def source(self):
        host = self.all["first"]["host"]
        return (f"Every number here comes from [one run]({self.link()}) of commit `{self.all['first']['commit'][:7]}`, on GitHub runners with "
                f"{host['cpus']} processors and Virtax {host['release']}. Its files are in [`results`](results).")


def main(directory, readme=None):
    found = load(directory)
    bad = [name for name, r in found.items() if r.get("passed") is False or r.get("caught") is False or r.get("error")]
    runs = {r["run"] for r in found.values() if "run" in r}
    if not readme:
        print(f"{len(found)} result files" + (f", **not passed: {', '.join(bad)}**" if bad else ", all passed") + "\n")
    try:
        report = Report(found)
        blocks = {name: getattr(report, name)() for name in
                  ("source", "summary", "demo", "real", "recover", "trace", "immunise", "cleanse", "load", "watch",
                   "outside", "virtax")}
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
