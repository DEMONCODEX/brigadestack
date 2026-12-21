//! Drives the built `brigade` binary.

use std::process::{Command, Output};

use brigade_cli::{Command as Verb, EXIT_NOT_PORTED, VERSION};

fn brigade(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brigade"))
        .args(args)
        .output()
        .expect("run brigade")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[test]
fn help_lists_every_verb() {
    let output = brigade(&["--help"]);
    assert!(output.status.success());
    let help = stdout(&output);
    for verb in Verb::NAMES {
        assert!(
            help.lines()
                .any(|line| line.trim_start().starts_with(&format!("{verb} "))),
            "{verb} missing from --help:\n{help}"
        );
    }
}

#[test]
fn version_flag_and_verb_agree() {
    let expected = format!("brigade {VERSION}\n");
    for args in [&["--version"][..], &["-V"], &["version"]] {
        let output = brigade(args);
        assert!(output.status.success(), "{args:?}");
        assert_eq!(stdout(&output), expected, "{args:?}");
    }
}

#[test]
fn unported_verbs_fail_and_say_so() {
    for verb in Verb::UNPORTED_NAMES {
        for args in [
            vec![verb],
            vec![verb, "sub", "--flag", "value"],
            vec![verb, "--version"],
            vec![verb, "-V"],
        ] {
            let output = brigade(&args);
            assert_eq!(
                output.status.code(),
                Some(i32::from(EXIT_NOT_PORTED)),
                "{args:?}"
            );
            assert!(stdout(&output).is_empty(), "{args:?}");
            assert_eq!(
                stderr(&output),
                format!(
                    "brigade: `brigade {verb}` is not ported yet: the Rust CLI has no implementation for this verb\n"
                ),
                "{args:?}"
            );
        }
    }
}

#[test]
fn unported_subcommands_under_partially_ported_verbs_exit_3() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["work", "verify", "plan", "--target", "."],
            "work verify plan",
        ),
        (&["work", "closeout", "--target", "."], "work closeout"),
        (&["work", "done", "t1"], "work done"),
        (&["outcome", "score"], "outcome score"),
        (&["memory", "doctor"], "memory doctor"),
        (&["handoff", "ingest"], "handoff ingest"),
        (&["fleet", "up"], "fleet up"),
        (&["fleet", "nodes", "revoke", "n1"], "fleet nodes revoke"),
    ];
    for (args, expected_label) in cases {
        let output = brigade(args);
        assert_eq!(
            output.status.code(),
            Some(i32::from(EXIT_NOT_PORTED)),
            "{args:?} stderr={}",
            stderr(&output)
        );
        assert!(stdout(&output).is_empty(), "{args:?}");
        assert_eq!(
            stderr(&output),
            format!(
                "brigade: `brigade {expected_label}` is not ported yet: the Rust CLI has no implementation for this verb\n"
            ),
            "{args:?}"
        );
    }
}

#[test]
fn no_arguments_and_unknown_verbs_are_usage_errors() {
    for args in [&[][..], &["quickstart"]] {
        let output = brigade(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
}
