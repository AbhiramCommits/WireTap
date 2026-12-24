#!/usr/bin/env python3
"""Turn guest logs into one JSON file: vm/parse.py OUT.json receive.log [more logs]

Runs whose names differ only after '#' are repeats: the output has the median over the repeats, and
the lowest and highest value for the wire-to-book percentiles and the loss.
"""

import json
import statistics
import sys

PERCENTILES = ("p50_ns", "p99_ns", "p99_9_ns", "p99_99_ns", "max_ns")


def read(path):
    runs, run, guest, nic = [], None, "", ""
    for line in open(path, encoding="utf-8", errors="replace"):
        key, _, value = line.strip().partition(" ")
        if key == "@guest":
            guest = value
        elif key in ("@nic", "@rings"):
            nic += value + " "
        elif key == "@cell":
            run = {"name": value.split("#")[0], "guest": guest}
            runs.append(run)
        elif run is None:
            continue
        elif key in ("@setup", "@recvargs"):
            run[key[1:]] = value
        elif key == "@sent":
            run["sent"] = json.loads(value)
        elif key == "@udp":
            before, after = value.split()[1], value.split()[3]
            run["socket_drops"] = int(after) - int(before)
        elif key == "@net":
            v = [int(x) for x in value.split()]
            run["nic_packets"] = v[2] - v[0]
        elif key == "@cpu":
            run["cpu_s"] = {k.strip("()"): float(x) for k, x in (p.split("=") for p in value.split())}
        elif key == "@log" and '"summary"' in value:
            run["summary"] = json.loads(value)
        elif key == "@text" and value.startswith("book:"):
            run["book"] = value
        elif key == "@latency":
            run["stages"] = json.loads(value)["stages"]
    return runs, nic.strip()


def main():
    out, logs = sys.argv[1], sys.argv[2:]
    cells, nic = {}, ""
    for path in logs:
        runs, nic = read(path)
        for r in runs:
            cells.setdefault(r["name"], []).append(r)
    result = {"nic": nic, "cells": {}}
    for name, runs in cells.items():
        sent = [r["sent"]["packets"] for r in runs]
        lost = [r["sent"]["packets"] - r["summary"]["packets_rx"] + r["summary"]["ring_drops"]
                for r in runs]
        for r in runs:  # every lost packet is accounted for
            missing = r["sent"]["packets"] - r["summary"]["packets_rx"]
            if missing != r["socket_drops"]:
                print(f"{name}: {missing} packets missing, {r['socket_drops']} dropped by the socket")
        stages = {
            s: {p: round(statistics.median(r["stages"][s][p] for r in runs) / 1e3, 2)
                for p in PERCENTILES}
            for s in runs[0]["stages"]
        }
        result["cells"][name] = {
            "repeats": len(runs),
            "setup": runs[0]["setup"],
            "receiver": runs[0]["recvargs"],
            "guest": runs[0]["guest"],
            "messages_per_s": round(statistics.median(
                r["sent"]["messages"] / r["sent"]["seconds"] for r in runs)),
            "packets": sent[0],
            "lost_packets": sorted(lost),
            "lost_in_socket": sorted(r["socket_drops"] for r in runs),
            "lost_in_ring": sorted(r["summary"]["ring_drops"] for r in runs),
            "sender_max_late_us": max(r["sent"]["max_late_us"] for r in runs),
            "cpu_s": {k: round(statistics.median(r["cpu_s"][k] for r in runs), 1)
                      for k in runs[0]["cpu_s"]},
            "latency_us": stages,
            "wire_to_book_range_us": {
                p: [round(f(r["stages"]["wire_to_book"][p] for r in runs) / 1e3, 1)
                    for f in (min, max)]
                for p in PERCENTILES
            },
        }
        w = result["cells"][name]["wire_to_book_range_us"]
        m = stages["wire_to_book"]
        print(f"{name:24} lost {sorted(lost)}  p50 {m['p50_ns']}  p99 {m['p99_ns']} {w['p99_ns']}  "
              f"p99.9 {m['p99_9_ns']} {w['p99_9_ns']}  max {m['max_ns']}")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()
