# flawfinder-rs

[![CI](https://github.com/mdemichele/flawfinder-rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mdemichele/flawfinder-rs/actions/workflows/ci.yml)

A fast security scanner for C and C++ code. This is a Rust port of
[**flawfinder**](https://github.com/david-a-wheeler/flawfinder) by
[David A. Wheeler](https://dwheeler.com/), with the same options and the same results.

It scans the whole Linux kernel (38.7 million lines) in 2.4 seconds on two cores. The original
takes 176 seconds.

> **Credit:** flawfinder was created by David A. Wheeler. The rules, warning text and scanning logic
> here are his work and that of flawfinder's contributors, translated to Rust. This is an
> independent port and isn't affiliated with or endorsed by the original project. Please report
> problems with this port here, not to him.

## Install

You need [Rust](https://rustup.rs/).

```sh
cargo install --git https://github.com/mdemichele/flawfinder-rs
```

Or build it from a copy of the source:

```sh
git clone https://github.com/mdemichele/flawfinder-rs
cd flawfinder-rs
cargo build --release
./target/release/flawfinder --version
```

The command is called `flawfinder`, the same as the original. If you have both installed, whichever
comes first in your `PATH` will run. `--version` prints the flawfinder version this port is based on.

It is tested on Linux, macOS and Windows.

## Quick start

Scan a file or a whole folder:

```sh
flawfinder hello.c
flawfinder src/
```

For example, given this `hello.c`:

```c
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char name[16];
    strcpy(name, argv[1]);
    printf("Hello, %s\n", name);
    return 0;
}
```

`flawfinder -Q -D -c hello.c` prints:

```text
hello.c:6:  [4] (buffer) strcpy:
  Does not check for buffer overflows when copying to destination [MS-banned]
  (CWE-120). Consider using snprintf, strcpy_s, or strlcpy (warning: strncpy
  easily misused).
    strcpy(name, argv[1]);
hello.c:5:  [2] (buffer) char:
  Statically-sized arrays can be improperly restricted, leading to potential
  overflows or other issues (CWE-119!/CWE-120). Perform bounds checking, use
  functions that limit length, or ensure that the size is larger than the
  maximum possible length.
    char name[16];
```

Each result shows the file, line, risk level in `[brackets]`, category and function name. Risk runs
from 0 (very little) to 5 (high), and the riskiest results come first.

Flawfinder looks for function names that are often misused. It doesn't compile the code or follow
how data moves through it, so **a result is a place to look, not proof of a bug**, and a clean scan
doesn't prove that code is safe.

## Common tasks

| To do this | Run |
|---|---|
| Show only higher-risk results | `flawfinder -m 4 src/` |
| Show the source line for each result | `flawfinder -c src/` |
| Show only the results, one per line | `flawfinder -Q -D -S src/` |
| Skip some paths | `flawfinder --exclude '*/third_party/*' src/` |
| Cut down on false positives (may miss real ones) | `flawfinder -F src/` |
| Show only code that reads outside input | `flawfinder -I src/` |
| Show only certain weaknesses | `flawfinder -e 'CWE-120' src/` |
| Show only results on lines a patch changed | `flawfinder -P changes.diff src/` |
| Scan code from standard input | `flawfinder - < hello.c` |
| List all the rules | `flawfinder --listrules` |

Options must come before file names. `flawfinder --help` lists them all, and the
[original project](https://github.com/david-a-wheeler/flawfinder) has more documentation.

### Save a report

```sh
flawfinder --html -c src/ > report.html
flawfinder --csv src/ > report.csv
flawfinder --sarif src/ > report.sarif   # for GitHub code scanning and similar tools
flawfinder --sonar src/ > report.xml     # for SonarQube
```

### Ignore a result

Once you've checked that a result is safe, add a comment on the same line or the line before:

```c
strcpy(name, "fixed");  /* flawfinder: ignore */
```

Use `--neverignore` to show ignored results again.

### Fail a CI build

`--error-level` makes the command exit with status 1 if anything at that level or higher is found:

```sh
flawfinder -Q --error-level=4 src/
```

It has no effect together with `--sarif` or `--sonar`, so run those separately. The exit status is
15 if any files were skipped because they aren't valid UTF-8.

### Show only new results

Save today's results, then compare against them later:

```sh
flawfinder --savehitlist=baseline.json src/
flawfinder --diffhitlist=baseline.json src/
```

Results are matched by file and line number, so moved code shows up as new.

## Speed

| Codebase | Lines | Original (Python) | Rust, 1 thread | Rust, 2 threads | Speedup |
|---|---|---|---|---|---|
| Linux kernel | 38,742,476 | 176 s | 4.1 s | 2.4 s | 73x |
| Redis | 432,288 | 2.76 s | 0.070 s | 0.039 s | 71x |
| Git | 448,191 | 2.36 s | 0.081 s | 0.045 s | 53x |

Measured on a 2-core Linux machine with files already cached. The kernel times are single runs with
`--omittime -C -c`; the others are medians of 7 runs with `-Q`. The last column compares the original
with two threads.

By default it uses one thread per CPU core. `--jobs=N` changes that, and results come out in the same
order whatever the number.

## Differences from the original

This port is based on flawfinder 2.0.20, commit
[`c4216b7`](https://github.com/david-a-wheeler/flawfinder/commit/c4216b74cf2639ffa98503768bd6e4299b5440c9).

- Saved hitlists are JSON instead of Python's pickle format, so files saved by one version can't be
  read by the other.
- `--jobs` is new.
- Files that aren't valid UTF-8 are skipped with a warning, as in the original, but the advice shown
  is shorter.
- Unreadable folders, bad numbers and missing hitlists give a short message where Python would stop
  with a traceback.
- `--regex` uses the [`fancy-regex`](https://crates.io/crates/fancy-regex) crate, which covers most
  but not all of Python's syntax.

Two quirks are kept so that the output matches: a `CreateProcess` call with a NULL first argument is
reported twice, and `--falsepositives` (plural) is accepted but does nothing. Use `-F` or
`--falsepositive`.

## Development

```sh
cargo test --release
```

This runs the original project's expected-output tests, apart from the one for its Python packaging.

`tools/compare.py` runs the original and this port side by side and checks that their output is
identical, apart from the advice and `--jobs` help mentioned above. It needs Python 3 and a copy of
the original:

```sh
git clone https://github.com/david-a-wheeler/flawfinder ../flawfinder

# Real code, with 16 combinations of options
python3 tools/compare.py ../flawfinder/flawfinder.py target/release/flawfinder path/to/c/code

# 500 batches of randomly mangled code
python3 tools/compare.py --fuzz 500 ../flawfinder/flawfinder.py target/release/flawfinder path/to/c/code
```

GitHub Actions runs the tests on Linux, macOS and Windows for every push and pull request, and compares
this port with the original on Linux.

The rules in `src/rules.rs` are generated from the original. To pick up new ones:

```sh
python3 tools/gen_rules.py ../flawfinder/flawfinder.py
```

Changes to the original's scanning logic have to be ported by hand.

| File | What it does |
|---|---|
| `src/scan.rs` | Reads C/C++ code and finds function names outside comments and strings |
| `src/hooks.rs` | Checks each match and sets its risk level |
| `src/rules.rs` | The rules (generated) |
| `src/walk.rs`, `src/patch.rs` | Choose which files and lines to scan |
| `src/output.rs` | Text, HTML, CSV, SARIF and SonarQube output |
| `src/pyfmt.rs` | Matches Python's text handling where the output depends on it |

## License

[GPL-2.0-or-later](COPYING), the same license as the original flawfinder.

- Original flawfinder: Copyright (C) 2001-2026 David A. Wheeler.
- Translated from Python to Rust in December 2026.

`tests/golden/` contains test files copied from the original project.

This program is free software: you can redistribute it and modify it under the terms of the GNU
General Public License, version 2 or (at your option) any later version. It comes with ABSOLUTELY NO
WARRANTY; see [COPYING](COPYING) for details.
