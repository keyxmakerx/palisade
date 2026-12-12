//! Signature file types Palisade accepts, and the checks every file passes before
//! it is stored or handed to clamd.
//!
//! Only types that add detections are accepted. Allow lists and ignore files from a
//! third party (`.fp`, `.sfp`, `.ign`, `.ign2`), trusted certificates (`.crb`), file
//! type magic (`.ftm`), signed containers (`.cvd`, `.cld`, `.cud`) and anything else
//! are refused, so an extra set can never switch off a detection or change how clamd
//! reads files. A file is refused as a whole when one line is wrong: a half-checked
//! set is never installed.

use std::sync::LazyLock;

use sha2::{Digest, Sha256};

/// Prefix of names Palisade itself uses (the load marker); no set may define one.
pub const RESERVED_PREFIX: &str = "Palisade.";

/// Longest line in a signature file.
const MAX_LINE: usize = 256 * 1024;
/// Most signatures in one file.
const MAX_RULES: u64 = 5_000_000;
/// Longest signature name (the detections table keeps 255 characters, with `.UNOFFICIAL`).
const MAX_NAME: usize = 200;

/// (type, what it holds) for every accepted type, in the order the UI lists them.
pub const KINDS: [(&str, &str); 8] = [
    ("ndb", "Body patterns (.ndb)"),
    ("hdb", "MD5 file hashes (.hdb)"),
    ("hsb", "SHA-1 or SHA-256 file hashes (.hsb)"),
    ("mdb", "MD5 hashes of PE sections (.mdb)"),
    ("msb", "SHA hashes of PE sections (.msb)"),
    ("ldb", "Logical signatures (.ldb)"),
    ("cdb", "Container metadata (.cdb)"),
    ("yara", "YARA rules (.yar, .yara)"),
];

/// The type for a file or URL name, by its extension; None when it is not accepted.
pub fn kind_from_name(name: &str) -> Option<&'static str> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let base = base.split(['?', '#']).next().unwrap_or(base);
    let ext = base.rsplit_once('.')?.1.to_ascii_lowercase();
    match ext.as_str() {
        "yar" | "yara" => Some("yara"),
        e => KINDS.iter().map(|(k, _)| *k).find(|k| *k == e),
    }
}

/// The type `k`, when it is an accepted one.
pub fn known_kind(k: &str) -> Option<&'static str> {
    KINDS.iter().map(|(x, _)| *x).find(|x| *x == k)
}

/// The file extension clamd needs for a type.
pub fn extension(kind: &str) -> &'static str {
    known_kind(kind).unwrap_or("ndb")
}

/// A file that passed [`validate`], normalised (LF line ends; no blank or comment lines
/// in line-based types).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validated {
    pub content: Vec<u8>,
    pub rules: u64,
    pub sha256: String,
}

pub fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A SHA-256 as 64 hex digits, any case; returned in lower case.
pub fn parse_sha256(s: &str) -> Option<String> {
    let s = s.trim();
    (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase())
}

/// What a file starts with when it is clearly not a text signature file.
fn binary_kind(raw: &[u8]) -> Option<&'static str> {
    let starts = |m: &[u8]| raw.starts_with(m);
    if starts(b"\x1f\x8b") || starts(b"PK\x03\x04") || starts(b"BZh") || starts(b"\xfd7zXZ") {
        Some("a compressed archive; give the uncompressed signature file")
    } else if starts(b"ClamAV-VDB") {
        Some("a signed ClamAV database (.cvd/.cld); those come from freshclam, not from here")
    } else if starts(b"MZ") || starts(b"\x7fELF") || starts(b"%PDF") {
        Some("a program or document, not a signature file")
    } else {
        None
    }
}

/// A signature name clamd will report (before `.UNOFFICIAL`).
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_NAME
        && n.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(b, b':' | b';' | b'"' | b'\'' | b'\\' | b'<' | b'>' | b'`')
        })
}

fn is_hex(s: &str, lens: &[usize]) -> bool {
    lens.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn size_field(s: &str) -> bool {
    s == "*" || (!s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit()))
}

fn flevel(s: Option<&&str>) -> bool {
    s.is_none_or(|v| v.len() <= 6 && v.bytes().all(|b| b.is_ascii_digit()))
}

/// Characters an .ndb body pattern may use: hex digits and ClamAV's wildcards.
fn pattern(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() || b"?*{}()|!-[],;~BLWE".contains(&b))
}

/// The signature name on one line of a line-based type, after the line's own checks.
fn line_name<'a>(kind: &str, line: &'a str) -> Result<&'a str, &'static str> {
    match kind {
        "ndb" => {
            let f: Vec<&str> = line.split(':').collect();
            if !(4..=6).contains(&f.len()) {
                return Err("expected Name:TargetType:Offset:HexSignature");
            }
            let target_ok = f[1].len() <= 2 && f[1].bytes().all(|b| b.is_ascii_digit());
            if !target_ok
                || f[2].is_empty()
                || !pattern(f[3])
                || !flevel(f.get(4))
                || !flevel(f.get(5))
            {
                return Err("not a valid body pattern line");
            }
            Ok(f[0])
        }
        "hdb" | "hsb" => {
            let f: Vec<&str> = line.split(':').collect();
            let lens: &[usize] = if kind == "hdb" { &[32] } else { &[40, 64] };
            if !(3..=4).contains(&f.len())
                || !is_hex(f[0], lens)
                || !size_field(f[1])
                || !flevel(f.get(3))
            {
                return Err("expected Hash:FileSize:Name");
            }
            Ok(f[2])
        }
        "mdb" | "msb" => {
            let f: Vec<&str> = line.split(':').collect();
            let lens: &[usize] = if kind == "mdb" { &[32] } else { &[40, 64] };
            if !(3..=4).contains(&f.len())
                || !size_field(f[0])
                || !is_hex(f[1], lens)
                || !flevel(f.get(3))
            {
                return Err("expected SectionSize:Hash:Name");
            }
            Ok(f[2])
        }
        "ldb" => {
            let f: Vec<&str> = line.split(';').collect();
            if f.len() < 4 || f[1].is_empty() || f[2].is_empty() || f[3].is_empty() {
                return Err("expected Name;TargetDescription;LogicalExpression;Subsignature");
            }
            if !f[1].contains("Target:") {
                return Err("the target description has no Target:");
            }
            Ok(f[0])
        }
        "cdb" => {
            let f: Vec<&str> = line.split(':').collect();
            if !(10..=12).contains(&f.len()) {
                return Err("expected the ten container metadata fields");
            }
            Ok(f[0])
        }
        _ => Err("unknown type"),
    }
}

static YARA_RULE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\b")
        .expect("static regex")
});
static YARA_DIRECTIVE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^\s*(?:import|include)\b").expect("static regex"));

/// Check `raw` as a file of type `kind` and return it normalised. `max` caps its size.
pub fn validate(kind: &str, raw: &[u8], max: u64) -> Result<Validated, String> {
    let Some(kind) = known_kind(kind) else {
        return Err("This file type is not accepted.".into());
    };
    if raw.len() as u64 > max {
        return Err(format!(
            "The file is larger than {} MiB.",
            max / (1024 * 1024)
        ));
    }
    if let Some(what) = binary_kind(raw) {
        return Err(format!("This is {what}."));
    }
    let text = std::str::from_utf8(raw).map_err(|_| "The file is not text.".to_owned())?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // Control characters other than tab and line ends mean it is not a signature file.
    if text
        .chars()
        .any(|c| (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) || is_bidi(c))
    {
        return Err("The file holds control characters, so it is not a signature file.".into());
    }
    if kind != "yara" && !text.is_ascii() {
        return Err("Signature files of this type are plain ASCII.".into());
    }
    let mut out = String::with_capacity(text.len());
    let mut rules: u64 = 0;
    for (i, line) in text.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let n = i + 1;
        if line.len() > MAX_LINE {
            return Err(format!("Line {n} is longer than {} KiB.", MAX_LINE / 1024));
        }
        if kind == "yara" {
            if YARA_DIRECTIVE.is_match(line) {
                return Err(format!(
                    "Line {n}: import and include are not accepted (clamd has no YARA modules, and include could read other files)."
                ));
            }
            if let Some(c) = YARA_RULE.captures(line) {
                let name = &c[1];
                if format!("YARA.{name}").starts_with(RESERVED_PREFIX)
                    || name.starts_with("Palisade")
                {
                    return Err(format!(
                        "Line {n}: names starting with Palisade are reserved."
                    ));
                }
                if name.len() > MAX_NAME - 5 {
                    return Err(format!("Line {n}: the rule name is too long."));
                }
                rules += 1;
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let name = line_name(kind, t).map_err(|e| format!("Line {n}: {e}."))?;
        if !valid_name(name) {
            return Err(format!(
                "Line {n}: the signature name is empty, too long or has characters clamd does not allow."
            ));
        }
        if name.starts_with(RESERVED_PREFIX) {
            return Err(format!(
                "Line {n}: names starting with {RESERVED_PREFIX} are reserved."
            ));
        }
        rules += 1;
        if rules > MAX_RULES {
            return Err(format!("More than {MAX_RULES} signatures in one file."));
        }
        out.push_str(t);
        out.push('\n');
    }
    if rules == 0 {
        return Err("The file holds no signatures of this type.".into());
    }
    let content = out.into_bytes();
    Ok(Validated {
        sha256: sha256_hex(&content),
        content,
        rules,
    })
}

fn is_bidi(c: char) -> bool {
    crate::webhook::is_bidi_control(c)
}

/// The names clamd reports for the signatures in one line of a stored (validated)
/// file, without `.UNOFFICIAL`: a YARA rule reports as `YARA.<rule>`.
pub fn names_in_line(kind: &str, line: &str) -> Option<String> {
    if kind == "yara" {
        return YARA_RULE.captures(line).map(|c| format!("YARA.{}", &c[1]));
    }
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    line_name(kind, t).ok().map(str::to_owned)
}

/// A detection name as written in a signature file: without clamd's `.UNOFFICIAL`.
pub fn base_name(reported: &str) -> &str {
    reported.strip_suffix(".UNOFFICIAL").unwrap_or(reported)
}

/// Whether a detection name can come from an extra set (third-party or YARA).
pub fn is_extra(reported: &str) -> bool {
    reported.ends_with(".UNOFFICIAL") || reported.starts_with("YARA.")
}

/// The `.ign2` file for the switched-off rules: one name per line, as clamd checks
/// them while loading. A YARA rule is listed with and without `YARA.`.
pub fn ign2(names: &[String]) -> Vec<u8> {
    let mut lines: Vec<String> = Vec::new();
    for n in names {
        let b = base_name(n);
        if !valid_name(b) || b.starts_with(RESERVED_PREFIX) {
            continue;
        }
        lines.push(b.to_owned());
        if let Some(rule) = b.strip_prefix("YARA.") {
            lines.push(rule.to_owned());
        }
    }
    lines.sort();
    lines.dedup();
    let mut s = lines.join("\n");
    if !s.is_empty() {
        s.push('\n');
    }
    s.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: u64 = 1024 * 1024;

    #[test]
    fn types_come_from_the_extension_and_unsafe_ones_are_refused() {
        assert_eq!(
            kind_from_name("https://m.example/sanesecurity/phish.ndb"),
            Some("ndb")
        );
        assert_eq!(kind_from_name("rules.YAR"), Some("yara"));
        assert_eq!(kind_from_name("x/rules.yara?x=1"), Some("yara"));
        assert_eq!(kind_from_name("foxhole_generic.cdb"), Some("cdb"));
        for bad in [
            "sigwhitelist.ign2",
            "local.fp",
            "local.sfp",
            "trusted.crb",
            "magic.ftm",
            "daily.cvd",
            "main.cld",
            "readme.txt",
            "noext",
        ] {
            assert_eq!(kind_from_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn line_types_are_checked_and_normalised() {
        let v = validate(
            "ndb",
            b"# comment\r\nSanesecurity.Test.1:0:*:414243\r\n\r\nSanesecurity.Test.2:3:EOF-10:4142??43*44:51\n",
            MB,
        )
        .expect("valid");
        assert_eq!(v.rules, 2);
        assert_eq!(
            v.content,
            b"Sanesecurity.Test.1:0:*:414243\nSanesecurity.Test.2:3:EOF-10:4142??43*44:51\n"
        );
        assert_eq!(v.sha256, sha256_hex(&v.content));
        let md5 = "44d88612fea8a8f36de82e1278abb02f";
        let sha = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        assert!(validate("hdb", format!("{md5}:68:Local.Eicar\n").as_bytes(), MB).is_ok());
        assert!(
            validate(
                "hsb",
                format!("{sha}:68:Local.Eicar\n{sha}:*:Local.Eicar2:73\n").as_bytes(),
                MB
            )
            .is_ok()
        );
        assert!(
            validate("hdb", format!("{sha}:68:Local.Eicar\n").as_bytes(), MB).is_err(),
            "sha256 in .hdb"
        );
        assert!(validate("mdb", format!("1024:{md5}:Local.Section\n").as_bytes(), MB).is_ok());
        assert!(
            validate(
                "ldb",
                b"Local.Logic;Engine:51-255,Target:1;0&1;414243;444546\n",
                MB
            )
            .is_ok()
        );
        assert!(validate("ldb", b"Local.Logic;Engine:51-255;0;414243\n", MB).is_err());
        assert!(validate("cdb", b"Local.Zip:ZIP:*:.*\\.exe$:*:*:*:*:*:*\n", MB).is_ok());
        assert!(validate("cdb", b"Local.Zip:ZIP:*\n", MB).is_err());
    }

    #[test]
    fn anything_that_is_not_a_signature_file_is_refused() {
        // An HTML error page served instead of the file.
        let e = validate(
            "ndb",
            b"<!DOCTYPE html>\n<html><body>Not found</body></html>\n",
            MB,
        )
        .expect_err("refused");
        assert!(e.starts_with("Line 1:"), "{e}");
        assert!(
            validate("ndb", b"\x1f\x8b\x08\x00rest", MB)
                .expect_err("refused")
                .contains("compressed")
        );
        assert!(
            validate("ndb", b"ClamAV-VDB:14 Nov 2026", MB)
                .expect_err("refused")
                .contains("freshclam")
        );
        assert!(
            validate("ndb", b"MZ\x90\x00", MB)
                .expect_err("refused")
                .contains("program")
        );
        assert!(
            validate("ndb", b"Local.A:0:*:41\x00\n", MB)
                .expect_err("refused")
                .contains("control")
        );
        assert!(
            validate("ndb", b"# only comments\n\n", MB)
                .expect_err("refused")
                .contains("no signatures")
        );
        assert!(
            validate("ndb", b"Local.\xc3\xa9:0:*:41\n", MB)
                .expect_err("refused")
                .contains("ASCII")
        );
        // One bad line refuses the whole file.
        assert!(
            validate("ndb", b"Local.A:0:*:4142\nLocal.B:0:*:zz\n", MB)
                .expect_err("refused")
                .starts_with("Line 2")
        );
        // Names clamd would choke on, or that Palisade keeps for itself.
        assert!(validate("ndb", b"Bad Name:0:*:4142\n", MB).is_err());
        assert!(
            validate(
                "hsb",
                format!("{}:5:Palisade.Marker.x\n", "a".repeat(64)).as_bytes(),
                MB
            )
            .expect_err("refused")
            .contains("reserved")
        );
        // Types that could switch detections off are never accepted.
        assert!(validate("ign2", b"Eicar-Test-Signature\n", MB).is_err());
        assert!(validate("fp", b"x\n", MB).is_err());
        // The size cap.
        let big = "Local.A:0:*:4142\n".repeat(70_000);
        assert!(
            validate("ndb", big.as_bytes(), MB)
                .expect_err("refused")
                .contains("larger than 1 MiB")
        );
    }

    #[test]
    fn yara_rules_are_counted_and_imports_refused() {
        let ok = "// Ünïcode comment\nrule Suspicious_PowerShell : tag {\n  strings: $a = \"IEX\"\n  condition: $a\n}\nprivate rule helper { condition: true }\n";
        let v = validate("yara", ok.as_bytes(), MB).expect("valid");
        assert_eq!(v.rules, 2);
        let names: Vec<String> = ok
            .lines()
            .filter_map(|l| names_in_line("yara", l))
            .collect();
        assert_eq!(names, ["YARA.Suspicious_PowerShell", "YARA.helper"]);
        assert!(
            validate(
                "yara",
                b"import \"pe\"\nrule a { condition: pe.is_dll() }\n",
                MB
            )
            .expect_err("refused")
            .contains("import")
        );
        assert!(
            validate("yara", b"include \"/etc/shadow\"\n", MB)
                .expect_err("refused")
                .contains("include")
        );
        assert!(
            validate("yara", b"just some text\n", MB)
                .expect_err("refused")
                .contains("no signatures")
        );
        assert!(validate("yara", b"rule Palisade_x { condition: true }\n", MB).is_err());
    }

    #[test]
    fn ign2_lists_base_names_once() {
        let out = ign2(&[
            "Sanesecurity.Junk.1.UNOFFICIAL".into(),
            "Sanesecurity.Junk.1".into(),
            "YARA.Rule_a.UNOFFICIAL".into(),
            "Palisade.Marker.x".into(),
            "bad name".into(),
        ]);
        assert_eq!(out, b"Rule_a\nSanesecurity.Junk.1\nYARA.Rule_a\n");
        assert!(ign2(&[]).is_empty());
        assert_eq!(base_name("A.B.UNOFFICIAL"), "A.B");
        assert!(
            is_extra("A.B.UNOFFICIAL") && is_extra("YARA.x") && !is_extra("Win.Trojan.Agent-1")
        );
    }
}
