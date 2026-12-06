import statistics, collections, os
D = "/home/vboxuser/CN_Project/"
ev = []
for f in ("events_before_fix.csv", "events.csv"):
    if os.path.exists(D + f):
        for l in open(D + f):
            p = l.strip().split(",")
            if len(p) >= 3:
                try: ev.append((float(p[0]), p[1], p[2]))
                except ValueError: pass
ev.sort()
groups = collections.defaultdict(list)
print("run,detect_s,block_s")
for l in open(D + "starts.csv"):
    p = l.strip().split(",")
    if len(p) < 2: continue
    try: s = float(p[1])
    except ValueError: continue
    kind = "scan_alert" if p[0].startswith("scan") else "flood_alert"
    a = next((e[0] for e in ev if s < e[0] < s + 30 and e[1] == kind), None)
    b = next((e[0] for e in ev if s < e[0] < s + 30 and e[1] == "blocked"), None)
    da = round(a - s, 2) if a else None
    db = round(b - s, 2) if b else None
    print("%s,%s,%s" % (p[0], da, db))
    g = p[0].rstrip("0123456789-_")
    if da is not None and db is not None:
        groups[g].append((da, db))
print()
print("group,runs,detect_mean,detect_std,block_mean,block_std")
for g, v in sorted(groups.items()):
    d = [x[0] for x in v]; b = [x[1] for x in v]
    sd = lambda z: round(statistics.stdev(z), 2) if len(z) > 1 else 0.0
    print("%s,%d,%.2f,%s,%.2f,%s" % (g, len(v), statistics.mean(d), sd(d), statistics.mean(b), sd(b)))
