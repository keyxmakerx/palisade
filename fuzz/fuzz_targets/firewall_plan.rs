//! The firewall plan: whatever rules an admin (or a hostile request) submits, a plan
//! that passes `check` must be written only in the line shapes the root apply script
//! accepts, with none of the words it refuses and balanced braces.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use palisade::firewall::{Proto, Rule, body, check};

#[derive(Arbitrary, Debug)]
struct In {
    port: u16,
    udp: bool,
    docker: bool,
    allow: Vec<String>,
}

const SCRIPT: &str = include_str!("../../examples/host-checks/firewall-apply");
const REFUSED: [&str; 16] = [
    "table", "ruleset", "include", "define", "flush", "reset", "destroy", "delete", "insert",
    "replace", "add", "create", "rename", "export", "import", "monitor",
];

fn allowed() -> regex::Regex {
    let pat = SCRIPT
        .lines()
        .find_map(|l| l.strip_prefix("allowed='"))
        .and_then(|l| l.strip_suffix('\''))
        .expect("allowed pattern in firewall-apply");
    regex::Regex::new(pat).expect("regex")
}

fuzz_target!(|rules: Vec<In>| {
    let rules: Vec<Rule> = rules
        .into_iter()
        .map(|r| Rule {
            port: r.port,
            proto: if r.udp { Proto::Udp } else { Proto::Tcp },
            allow: r.allow,
            docker: r.docker,
        })
        .collect();
    let Ok(rules) = check(rules) else {
        return;
    };
    let b = body(&rules);
    let re = allowed();
    let mut depth = 0i32;
    for line in b.lines() {
        assert!(re.is_match(line), "apply script would refuse {line:?}");
        let words = line.split(|c: char| !(c.is_ascii_alphabetic() || c == '_' || c == '-'));
        for w in words {
            assert!(
                !REFUSED.contains(&w.to_ascii_lowercase().as_str()),
                "refused word in {line:?}"
            );
        }
        depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
        assert!(depth >= 0, "a brace closes the table: {line:?}");
    }
    assert_eq!(depth, 0, "unbalanced braces");
});
