#!/usr/bin/env python3
"""Deepest stack path through a firmware image, from its disassembly.

    llvm-objdump -d --no-show-raw-insn -C target/thumbv7em-none-eabihf/release/catcard-fw > fw.dis
    python3 tools/stackdepth.py fw.dis catcard_fw::menu::run [substring]
    EXCLUDE=hsm::run python3 tools/stackdepth.py fw.dis catcard_fw::menu::run together_as

Each function's frame is its `push`/`vpush` and `sub sp` amounts. Direct `bl`/`b` calls
are followed by address, including calls to generic functions and trait methods. With a
substring, the path is the deepest one that passes through a function whose name contains
it. This is an estimate. Indirect calls are missed and a tail branch can reuse a frame.

The menu runs as a kernel task with an 8192-word (32 KiB) stack and a switch guard. A TSS
signing session reached about 37.8 KB from Sign -> message and froze the Q1 at the
address screen (2026-10-06). EXCLUDE drops calls to names containing any of its
comma-separated parts, to measure a route that avoids one.
"""
import os
import re
import sys

sys.setrecursionlimit(100000)
path = sys.argv[1]
through = sys.argv[3] if len(sys.argv) > 3 else None
EXCLUDE = [x for x in os.environ.get('EXCLUDE', '').split(',') if x]
with open(path) as source:
    d = source.read().splitlines()
cur = None
frames = {}
calls = {}
names = {}
for l in d:
    m = re.match(r'^([0-9a-f]+) <(.*)>:$', l)
    if m:
        cur = int(m[1], 16)
        names[cur] = m[2]
        frames[cur] = 0
        calls[cur] = set()
        continue
    if cur is None: continue
    for pat in [r'\bsub(?:\.w)?\s+sp,\s*(?:sp,\s*)?#(0x[0-9a-f]+|\d+)', r'\bsubw\s+sp,\s*sp,\s*#(0x[0-9a-f]+|\d+)']:
        m=re.search(pat,l)
        if m: frames[cur]+=int(m.group(1),0)
    m=re.search(r'\bpush(?:\.w)?\s+\{([^}]*)\}',l)
    if m: frames[cur]+=4*len(m.group(1).split(','))
    m=re.search(r'\bvpush\s+\{([^}]*)\}',l)
    if m:
        regs=m.group(1).split(',')
        n=0
        for r in regs:
            r=r.strip()
            if '-' in r:
                a,b=r.split('-'); n+=int(b[1:])-int(a[1:])+1
            else: n+=1
        frames[cur]+=8*n
    # Rust names contain nested angle brackets, and different functions can
    # demangle to the same name. Resolve <name+0xN> to its start address.
    m = re.search(r'\bb(?:l|\.w)?\s+0x([0-9a-f]+)\s+<(.*)>', l)
    if m:
        offset = re.search(r'\+0x([0-9a-f]+)$', m[2])
        callee = int(m[1], 16) - (int(offset[1], 16) if offset else 0)
        if callee != cur:
            calls[cur].add(callee)

for caller, targets in calls.items():
    calls[caller] = {t for t in targets if t in names and not any(x in names[t] for x in EXCLUDE)}

memo={}
onstack=set()
def depth(f):
    if f in memo: return memo[f]
    if f in onstack: return (0,[])
    onstack.add(f)
    best=(0,[])
    for c in calls.get(f,()):
        dd=depth(c)
        if dd[0]>best[0]: best=dd
    onstack.discard(f)
    r=(frames.get(f,0)+best[0],[f]+best[1])
    memo[f]=r; return r
def depth_through(f, target, seen=None):
    # deepest path from f that passes through a node containing target
    memo2={}
    stk=set()
    def go(g):
        if g in memo2: return memo2[g]
        if g in stk: return None
        stk.add(g)
        if target in names[g]:
            r=depth(g)
        else:
            best=None
            for c in calls.get(g,()):
                dd=go(c)
                if dd and (best is None or dd[0]>best[0]): best=dd
            r=(frames.get(g,0)+best[0],[g]+best[1]) if best else None
        stk.discard(g); memo2[g]=r; return r
    return go(f)
# A full generic name may itself contain commas. Keep the existing comma
# list and prefix search for short names.
addresses = {}
for addr, name in names.items():
    addresses.setdefault(name, []).append(addr)
roots = [sys.argv[2]] if sys.argv[2] in addresses else sys.argv[2].split(',')
for root in roots:
    if root not in addresses:
        root = next((name for name in addresses if name.startswith(root)), None)
        if root is None:
            continue
    # If several addresses have this name, report the deepest matching path.
    results = (depth_through(addr, through) if through else depth(addr) for addr in addresses[root])
    res = max(filter(None, results), key=lambda result: result[0], default=None)
    if not res:
        print(root, 'no path')
        continue
    tot, p = res
    print(f"ROOT {root[:80]}  total {tot} bytes")
    acc = 0
    for f in p:
        acc += frames[f]
        if frames[f] >= 300:
            print(f"  {frames[f]:6d} {acc:6d} {names[f][:120]}")
