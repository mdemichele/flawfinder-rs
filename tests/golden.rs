// SPDX-License-Identifier: GPL-2.0-or-later

//! Upstream flawfinder's own expected-output tests, run against this binary.

use std::path::Path;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_flawfinder"))
        .args(args)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden"))
        .output()
        .unwrap()
}

fn stdout(args: &str) -> String {
    let args: Vec<&str> = args.split_whitespace().collect();
    String::from_utf8(run(&args).stdout).unwrap()
}

fn expect(name: &str, got: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden").join(name);
    let want = std::fs::read(path).unwrap();
    assert!(got.as_bytes() == want, "{name} differs; got:\n{got}");
}

#[test]
fn t001_text() {
    let mut got = stdout("--omittime test.c test2.c");
    got.push_str("\nTesting for no ending newline:\n");
    let tail = stdout("--omittime no-ending-newline.c");
    for l in tail.lines().filter(|l| l.contains("Lines analyzed")) {
        got.push_str(l);
        got.push('\n');
    }
    expect("correct-results.txt", &got);
}

#[test]
fn t002_html() {
    expect("correct-results.html", &stdout("--omittime --html --context test.c test2.c"));
}

#[test]
fn t003_csv() {
    expect("correct-results.csv", &stdout("--csv test.c test2.c"));
}

#[test]
fn t004_single_line() {
    expect("correct-results-004.txt", &stdout("-m 5 -S -DC --quiet test.c"));
}

#[test]
fn t005_patch() {
    expect("correct-results-005.txt", &stdout("-SQDC -P test-diff-005.patch test-patched.c"));
}

#[test]
fn t006_save_and_load() {
    let file = std::env::temp_dir().join(format!("ffrs-006-{}", std::process::id()));
    let f = file.to_str().unwrap();
    stdout(&format!("-S -DC --quiet --savehitlist {f} test.c"));
    let got = stdout(&format!("-SQDC -m 5 --loadhitlist {f}"));
    let _ = std::fs::remove_file(&file);
    expect("correct-results-006.txt", &got);
}

#[test]
fn t008_diff() {
    // The expected output names the hitlist file, so use the same name.
    let dir = std::env::temp_dir().join(format!("ffrs-008-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/test.c");
    std::fs::copy(golden, dir.join("test.c")).unwrap();
    let go = |args: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_flawfinder"))
            .args(args.split_whitespace())
            .current_dir(&dir)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    go("-S -DC --quiet --savehitlist test-saved-hitlist-008.txt test.c");
    let got = go("-S -C --quiet --omittime --diffhitlist test-saved-hitlist-008.txt test.c");
    let _ = std::fs::remove_dir_all(&dir);
    expect("correct-results-008.txt", &got);
}

#[test]
fn t009_digit_separators() {
    for f in ["test-cpp-digit-separator.cpp", "test-cpp-digit-separator.c"] {
        let out = run(&[f]);
        assert!(out.status.success());
        assert!(out.stderr.is_empty(), "{f}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

#[test]
fn t010_boost_system() {
    assert!(run(&["--error-level", "2", "test-boost-system.hpp"]).status.success());
}

#[test]
fn t011_to_014_cpp() {
    for (n, m, f) in [
        ("011", "1", "test-cxx-stl.cpp"),
        ("012", "1", "test-modern-cpp.cpp"),
        ("013", "1", "test-member-calls.cpp"),
        ("014", "0", "test-attribute.c"),
    ] {
        let got = stdout(&format!("--omittime -m {m} -DC --quiet {f}"));
        expect(&format!("correct-results-{n}.txt"), &got);
    }
}

#[test]
fn rejects_python_pickles() {
    let file = std::env::temp_dir().join(format!("ffrs-pickle-{}", std::process::id()));
    std::fs::write(&file, b"\x80\x04]\x94.").unwrap();
    let out = run(&["--loadhitlist", file.to_str().unwrap()]);
    let _ = std::fs::remove_file(&file);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Python pickle"));
}

#[test]
fn folder_scan_does_not_depend_on_thread_count() {
    let one = run(&["--omittime", "--jobs=1", "-C", "."]);
    let many = run(&["--omittime", "--jobs=8", "-C", "."]);
    assert!(one.status.success());
    let text = String::from_utf8(one.stdout).unwrap();
    assert!(text.contains("Examining ./test.c\n") && text.contains("\n./test.c:"), "{text}");
    assert_eq!(text, String::from_utf8(many.stdout).unwrap());
}
