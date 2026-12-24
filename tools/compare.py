#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare the Rust port with the original flawfinder.py.

  compare.py FLAWFINDER_PY RUST_BINARY DIR...          real code, many options
  compare.py --fuzz N FLAWFINDER_PY RUST_BINARY DIR    N batches of mangled code
"""
import os, random, re, subprocess, sys, tempfile

MODES = ["", "-c -C", "-S -C -m 0", "-F -m 0", "-I", "-n -Q", "-H -c", "--csv -m 0",
         "--sarif", "--sonar", "-i -S -D", "-e CWE-120", "--error-level 4 -Q",
         "--followdotdir", "--allowlink -Q", "--exclude */src/* --exclude *test*"]

# The advice shown for a file that isn't UTF-8 is deliberately different.
PY_HELP = re.compile(rb"\nPython3 requires input.*?see the documentation\.\n", re.S)
RS_HELP = re.compile(rb"\nThis file isn't valid UTF-8.*?-t UTF-8\n", re.S)

# --jobs is new in the Rust version.
RS_USAGE = (b"  Added in the Rust version:\n"
            b"  --jobs=N    Scan N files at a time (default: one per CPU core).\n\n")

def run(cmd, args, cwd=None):
    p = subprocess.run(cmd + args, capture_output=True, cwd=cwd)
    out = RS_HELP.sub(b"\n", PY_HELP.sub(b"\n", p.stdout))
    out = out.replace(RS_USAGE, b'')
    return p.returncode, out, p.stderr

def check(py, rs, args, label):
    a, b = run(py, args), run(rs, args)
    if a == b:
        return True
    print("DIFFERENT:", label)
    for name, x, y in zip(("status", "stdout", "stderr"), a, b):
        if x != y:
            if name == "status":
                print("  status", x, y)
                continue
            xl, yl = x.split(b"\n"), y.split(b"\n")
            for i, (p, q) in enumerate(zip(xl + [b"<end>"], yl + [b"<end>"])):
                if p != q:
                    print("  %s line %d\n   py %r\n   rs %r" % (name, i + 1, p[:300], q[:300]))
                    break
    return False

def main():
    argv = sys.argv[1:]
    fuzz = 0
    if argv[0] == "--fuzz":
        fuzz, argv = int(argv[1]), argv[2:]
    py, rs, dirs = [sys.executable, os.path.abspath(argv[0])], [os.path.abspath(argv[1])], argv[2:]
    good = bad = 0
    if not fuzz:
        for d in dirs:
            for m in MODES:
                ok = check(py, rs, ["--omittime"] + m.split() + [d], "%s %s" % (m, d))
                good, bad = good + ok, bad + (not ok)
    else:
        sys.path.insert(0, os.path.dirname(py[1]))
        import flawfinder
        names = [n for k in flawfinder.c_ruleset for n in k.split("|")]
        frags = ["/*", "*/", "//", "\"", "'", "\\", "\n", "\r\n", "\r", "\t", "\x0b", "\x0c", "(", ")",
                 "((", ",", ";", "{", "}", "#include <a>\n", "\n#include \"b\"", "\n # include  <c", "é", "日本",
                 "\u00a0", "\x1c", "\x85", "😀", "_(\"%s\")", "gettext(\"x\")", "sizeof(a)", "sizeof a - 1",
                 "sizeof(b)/sizeof(b[0])", "0x1p-3", "0b1", "1'000", "1.e+5", ".5", "NULL", "0", "\"%s\"",
                 "\"%10s\"", "\"\\n\"", "\"a\"", "L\"x\"", "u8\"%d\"", "\\\n", "\\\"", "->", ".", "::", "std::ranges::",
                 "/* Flawfinder: ignore */", "// RATS: ignore\n", "/* its4:x", "__attribute__((", " = ", "+", "-", "$",
                 "MAX_LEN", "&buf", "char b[10];", "TCHAR x[", "&", "[", "]", " ", "  ", "%", "\"x\\"]
        corpus = [os.path.join(r, f) for d in dirs for r, _, fs in os.walk(d) for f in fs
                  if f.endswith((".c", ".h", ".cpp")) and not os.path.islink(os.path.join(r, f))]
        for seed in range(fuzz):
            rnd = random.Random(seed)
            with tempfile.TemporaryDirectory() as td:
                for k in range(60):
                    if rnd.random() < .5:
                        data = open(rnd.choice(corpus), encoding="utf-8", errors="replace", newline="").read()
                        at = rnd.randrange(len(data) + 1)
                        data = list(data[at:at + rnd.randrange(50, 4000)])
                        for _ in range(rnd.randrange(1, 25)):
                            p = rnd.randrange(len(data) + 1)
                            r = rnd.random()
                            if r < .3: del data[p:p + rnd.randrange(1, 8)]
                            elif r < .7: data.insert(p, rnd.choice(frags))
                            else: data.insert(p, " " + rnd.choice(names) + rnd.choice(["(", " (", "", "\n("]))
                        data = "".join(data)
                    else:
                        data = "".join(rnd.choice(names) + rnd.choice(["(", "(", " ("]) if rnd.random() < .35
                                       else rnd.choice(frags) for _ in range(rnd.randrange(1, 120)))
                    raw = data.encode("utf-8")
                    if rnd.random() < .04:
                        p = rnd.randrange(len(raw) + 1)
                        raw = raw[:p] + bytes(rnd.choices(range(128, 256), k=rnd.randrange(1, 4))) + raw[p:]
                    open(os.path.join(td, "f%02d.c" % k), "wb").write(raw)
                extra = [td] + ([os.path.join(td, "f00.c")] * 2 + [os.path.join(td, "f01.c")] if seed % 5 == 0 else [])
                m = MODES[seed % len(MODES)]
                ok = check(py, rs, ["--omittime"] + m.split() + extra, "seed %d %s" % (seed, m))
                good, bad = good + ok, bad + (not ok)
    print("%d identical, %d different" % (good, bad))
    return bad > 0

if __name__ == "__main__":
    sys.exit(main())
