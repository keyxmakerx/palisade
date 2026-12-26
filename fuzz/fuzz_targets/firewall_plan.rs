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

/// The pattern the script keeps in `name`, read from the script itself.
fn pattern(name: &str) -> regex::Regex {
    let pat = SCRIPT
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix("='")?.strip_suffix('\''))
        .expect("pattern in firewall-apply");
    regex::RegexBuilder::new(pat)
        .case_insensitive(name == "words")
        .build()
        .expect("regex")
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
    let (re, words) = (pattern("allowed"), pattern("words"));
    let mut depth = 0i32;
    for line in b.lines() {
        assert!(re.is_match(line), "apply script would refuse {line:?}");
        assert!(!words.is_match(line), "refused word in {line:?}");
        depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
        assert!(depth >= 0, "a brace closes the table: {line:?}");
    }
    assert_eq!(depth, 0, "unbalanced braces");
});
