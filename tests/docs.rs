//! Documentation lint: the docs must stay honest and complete as the code changes.

use std::fs;
use std::process::Command;

fn read(path: &str) -> String {
    fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/").to_string() + path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn help_flags(command: &str) -> Vec<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_fleet"))
        .args([command, "--help"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let re = regex::Regex::new(r"--[a-z][a-z-]+").unwrap();
    let mut flags: Vec<String> = re
        .find_iter(&text)
        .map(|m| m.as_str().to_string())
        .filter(|f| f != "--help" && f != "--version")
        .collect();
    flags.sort();
    flags.dedup();
    flags
}

#[test]
fn readme_documents_every_flag() {
    let reference = read("docs/REFERENCE.md");
    let mut flags = help_flags("run");
    assert!(flags.len() >= 10, "{flags:?}");
    for command in ["status", "show", "health"] {
        flags.extend(help_flags(command));
    }
    for f in flags {
        assert!(
            reference.contains(&format!("`{f}")),
            "docs/REFERENCE.md does not document {f}"
        );
    }
}

#[test]
fn readme_has_the_required_sections() {
    let readme = read("README.md");
    for needle in [
        "# rex-fleet",
        "## Install",
        "## Try it",
        "## Known limits",
        "## License",
    ] {
        assert!(readme.contains(needle), "README is missing {needle:?}");
    }
    assert!(readme.contains("mise"), "install via mise");

    let reference = read("docs/REFERENCE.md");
    for needle in [
        "## Commands and flags",
        "### Exit codes",
        "## Configuration",
    ] {
        assert!(
            reference.contains(needle),
            "docs/REFERENCE.md is missing {needle:?}"
        );
    }
    for code in ["| 0 |", "| 1 |", "| 2 |", "| 64 |", "| 70 |", "| 130 |"] {
        assert!(reference.contains(code), "exit code row {code} missing");
    }

    let limitations = read("docs/LIMITATIONS.md");
    for needle in [
        "## How it works",
        "## Limitations and what is untested",
        "### Manual one-host trial",
    ] {
        assert!(
            limitations.contains(needle),
            "docs/LIMITATIONS.md is missing {needle:?}"
        );
    }
    assert!(
        limitations.contains("MANUAL"),
        "the manual trial must be marked"
    );
}

#[test]
fn readme_amber_install_steps_are_ordered_correctly() {
    let readme = read("README.md");
    let amber_start = readme
        .find("### With Amber")
        .expect("README is missing ### With Amber section");
    let amber = &readme[amber_start..];
    let spec_idx = amber
        .find("```lua")
        .expect("README ### With Amber is missing Lua plugin spec");
    let reload_idx = amber
        .find("rex config reload")
        .expect("README ### With Amber is missing `rex config reload`");
    let install_idx = amber
        .find("amber install andrew-bierman/rex-fleet")
        .expect("README ### With Amber is missing `amber install andrew-bierman/rex-fleet`");
    let check_idx = amber
        .find("rex config check")
        .expect("README ### With Amber is missing `rex config check`");
    assert!(
        spec_idx < reload_idx && reload_idx < install_idx && install_idx < check_idx,
        "README ### With Amber steps must be ordered: init.lua spec ({spec_idx}) -> rex config reload ({reload_idx}) -> amber install ({install_idx}) -> rex config check ({check_idx})"
    );
}

#[test]
fn design_has_prior_art_and_cites_the_rex_docs_for_every_rex_command() {
    let design = read("docs/DESIGN.md");
    assert!(design.contains("## Prior art and libraries"));
    for name in [
        "rexboard",
        "rex-agents",
        "universe",
        "pyinfra",
        "ClusterShell",
        "GNU parallel",
    ] {
        assert!(
            design.contains(name),
            "prior art section must discuss {name}"
        );
    }
    let cmd = regex::Regex::new(r"`(?:-S \S+ )?rex (?:-S \S+ )?(new|wait|capture|kill|hosts list|hosts check|whoami|events|split|do)\b").unwrap();
    let cite = regex::Regex::new(r"docs l\.\d+").unwrap();
    let mut checked = 0;
    for (i, line) in design.lines().enumerate() {
        if cmd.is_match(line) {
            checked += 1;
            assert!(
                cite.is_match(line),
                "DESIGN.md line {} names a rex command without a `docs l.N` cite: {line}",
                i + 1
            );
        }
    }
    assert!(
        checked >= 8,
        "expected many cited rex commands, found {checked}"
    );
}

#[test]
fn design_cites_point_at_real_lines_of_the_cached_rex_docs() {
    // The cache is the author's local copy; skip when it is not there.
    let Ok(docs) =
        fs::read_to_string(std::env::var("HOME").unwrap() + "/.cache/rex-docs/llms-full.txt")
    else {
        eprintln!("SKIPPED: ~/.cache/rex-docs/llms-full.txt not present");
        return;
    };
    let lines: Vec<&str> = docs.lines().collect();
    let cite = regex::Regex::new(r"docs l\.(\d+)").unwrap();
    let mut seen = 0;
    for file in [
        "README.md",
        "docs/REFERENCE.md",
        "docs/LIMITATIONS.md",
        "docs/DESIGN.md",
    ] {
        for c in cite.captures_iter(&read(file)) {
            let n: usize = c[1].parse().unwrap();
            assert!(
                n >= 1 && n <= lines.len(),
                "{file}: cite l.{n} is outside the docs"
            );
            seen += 1;
        }
    }
    assert!(seen > 0);
    // Spot-check the anchors the code comments rely on.
    for (n, needle) in [
        (5882, "rex new"),
        (6070, "rex capture"),
        (6096, "rex kill"),
        (6763, "rex wait"),
        (7277, "rex hosts list"),
        (7333, "rex hosts check"),
        (7351, "rex whoami"),
        (5895, "rex ls"),
    ] {
        assert!(
            lines[n - 1].contains(needle),
            "docs l.{n} should be `{needle}`, is: {}",
            lines[n - 1]
        );
    }
}

#[test]
fn cites_for_the_30_second_limit_land_on_text_that_says_so() {
    let Ok(docs) =
        fs::read_to_string(std::env::var("HOME").unwrap() + "/.cache/rex-docs/llms-full.txt")
    else {
        eprintln!("SKIPPED: ~/.cache/rex-docs/llms-full.txt not present");
        return;
    };
    let lines: Vec<&str> = docs.lines().collect();
    let cite = regex::Regex::new(r"\bl\.(\d+)").unwrap();
    let mut checked = 0;
    for file in [
        "README.md",
        "docs/REFERENCE.md",
        "docs/LIMITATIONS.md",
        "docs/DESIGN.md",
    ] {
        for line in read(file).lines().filter(|l| l.contains("30 seconds")) {
            for c in cite.captures_iter(line) {
                let n: usize = c[1].parse().unwrap();
                let near = &lines[n.saturating_sub(2)..(n + 1).min(lines.len())];
                assert!(
                    near.iter().any(|l| l.contains("30 seconds")),
                    "{file}: `docs l.{n}` is cited for the 30 second limit but the lines there do not say it: {near:?}"
                );
                checked += 1;
            }
        }
    }
    assert!(checked >= 4, "expected several cites, found {checked}");
}

/// Learning: a cite whose line number exists is not a cite that says what is claimed
/// (the 30 second limit was first cited at the start of the `rex.exec` section, not the
/// sentence). Any README/DESIGN line that names exactly one `rex <command>` and exactly one
/// `docs l.N` must land on a docs line that names that command.
#[test]
fn a_cite_beside_a_single_rex_command_lands_on_that_command() {
    let Ok(docs) =
        fs::read_to_string(std::env::var("HOME").unwrap() + "/.cache/rex-docs/llms-full.txt")
    else {
        eprintln!("SKIPPED: ~/.cache/rex-docs/llms-full.txt not present");
        return;
    };
    let lines: Vec<&str> = docs.lines().collect();
    let cmd = regex::Regex::new(
        r"`(?:-S \S+ )?rex (?:-S \S+ )?(new|wait|capture|kill|ls|hosts list|hosts check|whoami)\b",
    )
    .unwrap();
    let cite = regex::Regex::new(r"docs l\.(\d+)").unwrap();
    let mut checked = 0;
    for file in [
        "README.md",
        "docs/REFERENCE.md",
        "docs/LIMITATIONS.md",
        "docs/DESIGN.md",
    ] {
        for line in read(file).lines() {
            let cmds: Vec<_> = cmd.captures_iter(line).collect();
            let cites: Vec<_> = cite.captures_iter(line).collect();
            if cmds.len() != 1 || cites.len() != 1 {
                continue;
            }
            let n: usize = cites[0][1].parse().unwrap();
            let want = format!("rex {}", &cmds[0][1]);
            assert!(
                lines[n - 1].contains(&want),
                "{file}: `docs l.{n}` is cited for `{want}` but that line is: {}",
                lines[n - 1]
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 6,
        "expected several single-command cites, found {checked}"
    );
}
