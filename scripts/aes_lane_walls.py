#!/usr/bin/env python3
# AES-lane decode walls, 7zz vs a 7zippy binary, census spec (-m0=lzma2 -md=1m -mmt=1 -mx=5 -p7zippy-census).
# usage: aes_lane_walls.py <7zippy-bin> <archive-dir> <reps> <member>...   (writes <archive-dir>/<member>.7z once, with 7zz)
import subprocess, sys, time, os, statistics, json
ZZ = "7zz"; US = sys.argv[1]; arcdir = sys.argv[2]; reps = int(sys.argv[3]); members = sys.argv[4:]
PW = "-p7zippy-census"
def wall(cmd):
    ts = []
    for _ in range(reps):
        t = time.perf_counter(); r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ts.append(time.perf_counter() - t)
        if r.returncode: raise SystemExit(f"FAIL {cmd}")
    return statistics.median(ts) * 1e3
rows = []
for m in members:
    arc = os.path.join(arcdir, os.path.basename(m) + ".7z")
    if not os.path.exists(arc):
        subprocess.run([ZZ, "a", "-t7z", "-m0=lzma2", "-md=1m", "-mmt=1", "-mx=5", PW, arc, m], check=True, stdout=subprocess.DEVNULL)
    a = wall([ZZ, "t", "-mmt=1", PW, arc]); b = wall([US, "t", PW, arc])
    rows.append((os.path.basename(m), a, b)); print(f"{os.path.basename(m):16s} 7zz={a:8.1f}ms us={b:8.1f}ms ratio={b/a:5.2f}", flush=True)
g = statistics.geometric_mean([b / a for _, a, b in rows]); print(f"geomean ratio {g:.3f}")
