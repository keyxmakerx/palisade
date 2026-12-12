//! Signature explainer: a ClamAV detection name in plain words.
//!
//! Offline and name-only: the name is split into platform, category and family
//! (`Win.Trojan.Agent-6340548-0`, `PUA.Win.Packer.Upx-1`, `Heuristics.Encrypted.Zip`,
//! `Sanesecurity.Phishing.Bank.1234.UNOFFICIAL`, `YARA.rule_name.UNOFFICIAL`), and
//! the category picks one of a fixed set of explanations (`kind`), which the
//! templates translate. Nothing is looked up anywhere.

/// What a detection name says about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Explained {
    /// The platform part as written (`Win`, `Doc`), or empty.
    pub platform: String,
    /// The platform as one of a fixed set of keys (see [`platform_key`]), or empty.
    pub platform_key: &'static str,
    /// The category part as written (`Trojan`, `Packer`), or empty.
    pub category: String,
    /// The explanation to show (see [`KINDS`]).
    pub kind: &'static str,
    /// The malware family or rule name (`Agent`, `Emotet`), or empty.
    pub family: String,
    /// Signature id and revision (`6340548-0`), or empty.
    pub sig_id: String,
    /// Who wrote it, for third-party sets (`Sanesecurity`, `SecuriteInfo`, `YARA`); empty for official.
    pub vendor: String,
    /// Not from the official ClamAV database (`.UNOFFICIAL`, a third-party prefix or a YARA rule).
    pub unofficial: bool,
    /// Potentially unwanted application (`PUA.` prefix).
    pub pua: bool,
}

/// Every `kind` the explainer gives; the templates have a sentence for each.
pub const KINDS: [&str; 21] = [
    "test",
    "pua",
    "heuristic",
    "phishing",
    "spam",
    "ransomware",
    "trojan",
    "virus",
    "backdoor",
    "webshell",
    "downloader",
    "macro",
    "exploit",
    "coinminer",
    "spyware",
    "adware",
    "packed",
    "tool",
    "malware",
    "yara",
    "unknown",
];

/// Known third-party signature sets, by the first part of their names (lower case).
const VENDORS: [(&str, &str); 16] = [
    ("sanesecurity", "Sanesecurity"),
    ("securiteinfo", "SecuriteInfo"),
    ("miscreantpunch", "MiscreantPunch"),
    ("porcupine", "Porcupine"),
    ("phishtank", "PhishTank"),
    ("foxhole", "Sanesecurity Foxhole"),
    ("winnow", "Winnow"),
    ("bofhland", "Bofhland"),
    ("crdf", "CRDF"),
    ("malwarepatrol", "MalwarePatrol"),
    ("urlhaus", "URLhaus"),
    ("interserver", "InterServer"),
    ("rfxn", "R-fx Networks (LMD)"),
    ("scamnailer", "ScamNailer"),
    ("doppelstern", "Doppelstern"),
    ("lmd", "R-fx Networks (LMD)"),
];

/// The platform key for a platform part, any case; None if it is not one.
pub fn platform_key(p: &str) -> Option<&'static str> {
    Some(match p.to_ascii_lowercase().as_str() {
        "win" | "win32" | "win64" | "w32" | "w64" | "windows" | "pe" => "windows",
        "unix" | "linux" | "elf" | "freebsd" => "unix",
        "osx" | "macos" | "macho" | "mac" => "macos",
        "andr" | "android" | "apk" | "dex" => "android",
        "ios" => "ios",
        "doc" | "docx" | "xls" | "xlsx" | "xlsm" | "ppt" | "pptx" | "office" | "ole2" | "rtf"
        | "hwp" | "ooxml" | "vba" | "one" => "office",
        "pdf" => "pdf",
        "html" | "htm" | "svg" | "xml" | "url" => "web",
        "email" | "mail" | "eml" | "msg" => "email",
        "js" | "javascript" => "javascript",
        "php" | "asp" | "aspx" | "jsp" | "cgi" => "server_script",
        "java" | "jar" | "class" => "java",
        "swf" | "flash" => "flash",
        "vbs" | "ps1" | "powershell" | "bat" | "cmd" | "py" | "python" | "perl" | "pl" | "ruby"
        | "sh" | "shell" | "lnk" | "hta" | "autoit" => "script",
        "img" | "jpeg" | "jpg" | "png" | "gif" | "tiff" | "graphics" => "image",
        "txt" | "text" => "text",
        "multios" | "multi" => "multi",
        "zip" | "rar" | "7z" | "archive" | "iso" | "cab" => "archive",
        _ => return None,
    })
}

/// The explanation for a category part, any case; None if the word is no category.
fn category_kind(c: &str) -> Option<&'static str> {
    let c = c.to_ascii_lowercase();
    Some(match c.as_str() {
        "test" => "test",
        "trojan" | "infostealer" | "stealer" | "banker" => "trojan",
        "ransomware" | "ransom" | "cryptolocker" => "ransomware",
        "virus" | "worm" | "infector" | "fileinfector" => "virus",
        "backdoor" | "rat" | "rootkit" | "ircbot" | "botnet" | "bot" => "backdoor",
        "webshell" | "shell" | "phpshell" => "webshell",
        "downloader" | "dropper" | "loader" | "injector" => "downloader",
        "macro" | "macros" => "macro",
        "exploit" | "overflow" | "cve" => "exploit",
        "phishing" | "phish" => "phishing",
        "spam" | "scam" | "junk" | "hdr" | "spear" | "fraud" | "jurlbl" | "blurl" => "spam",
        "coinminer" | "miner" | "cryptominer" => "coinminer",
        "spyware" | "keylogger" | "spy" => "spyware",
        "adware" => "adware",
        "packed" | "packer" | "crypted" | "crypter" | "obfuscated" | "obfuscation" => "packed",
        "tool" | "hacktool" | "proxy" | "joke" | "remoteadmin" | "riskware" => "tool",
        "malware" | "generic" | "agent" | "file" | "filetype" | "countermeasure" | "revoked"
        | "badmacro" => "malware",
        _ => return None,
    })
}

/// `Name-123-4` into (`Name`, `123-4`); a name without a numeric tail is kept whole.
fn split_id(s: &str) -> (String, String) {
    let parts: Vec<&str> = s.split('-').collect();
    let numeric = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let mut cut = parts.len();
    while cut > 1 && parts.len() - cut < 2 && numeric(parts[cut - 1]) {
        cut -= 1;
    }
    if cut == parts.len() {
        return (s.to_owned(), String::new());
    }
    (parts[..cut].join("-"), parts[cut..].join("-"))
}

/// Keep names short and printable for display.
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// Explain one detection name.
pub fn explain(name: &str) -> Explained {
    let mut x = Explained {
        kind: "unknown",
        ..Explained::default()
    };
    let mut s = clean(name.trim());
    // clamd may add the matching hash and size of a hash signature: `Name(hash:size)`.
    if let Some(i) = s.find('(')
        && s.ends_with(')')
    {
        s.truncate(i);
    }
    for suffix in [".UNOFFICIAL", ".unofficial"] {
        if let Some(rest) = s.strip_suffix(suffix) {
            x.unofficial = true;
            s = rest.to_owned();
        }
    }
    let lower = s.to_ascii_lowercase();
    // The EICAR test file under any of its names.
    if lower.contains("eicar") || lower.starts_with("clamav.test") {
        x.kind = "test";
        x.family = "EICAR".into();
        if let Some(rest) = s.strip_prefix("Win.Test.") {
            x.platform = "Win".into();
            x.platform_key = "windows";
            x.category = "Test".into();
            x.sig_id = split_id(rest).1;
        }
        return x;
    }
    let mut parts: Vec<&str> = s.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return x;
    }
    // YARA rules loaded into clamd report as `YARA.<rule>`.
    if parts[0].eq_ignore_ascii_case("yara") {
        x.kind = "yara";
        x.vendor = "YARA".into();
        x.unofficial = true;
        x.family = parts[1..].join(".");
        return x;
    }
    // A third-party set: drop its prefix (`SecuriteInfo.com.` has two parts), then read the rest.
    let first = parts[0].to_ascii_lowercase();
    if let Some((_, v)) = VENDORS.iter().find(|(p, _)| first == *p) {
        x.vendor = (*v).to_owned();
        x.unofficial = true;
        parts.remove(0);
        if first == "securiteinfo" && parts.first().is_some_and(|p| p.eq_ignore_ascii_case("com")) {
            parts.remove(0);
        }
        if first == "foxhole" {
            x.category = "Foxhole".into();
            x.kind = "heuristic";
            x.family = parts.join(".");
            return x;
        }
        if parts.is_empty() {
            return x;
        }
    } else if x.unofficial {
        // `.UNOFFICIAL` without a known set: a local or other third-party signature.
        x.vendor = parts[0].to_owned();
    }
    if parts
        .first()
        .is_some_and(|p| p.eq_ignore_ascii_case("pua") || p.eq_ignore_ascii_case("pup"))
    {
        x.pua = true;
        parts.remove(0);
    }
    if parts.first().is_some_and(|p| {
        let p = p.to_ascii_lowercase();
        p == "heuristics" || p == "heuristic" || p == "heur"
    }) {
        x.category = "Heuristics".into();
        x.kind = "heuristic";
        x.family = parts[1..].join(".");
        if x.pua {
            x.kind = "pua";
        }
        return x;
    }
    // Sanesecurity's Foxhole sets sit one level down: `Sanesecurity.Foxhole.Zip_fs177`.
    if parts
        .first()
        .is_some_and(|p| p.eq_ignore_ascii_case("foxhole"))
    {
        x.category = "Foxhole".into();
        x.kind = "heuristic";
        x.family = parts[1..].join(".");
        return x;
    }
    // Platform.Category.Name, Category.Platform.Name (old names), Category.Name,
    // or a platform with a category no one has listed (`Win.Keylogger2.X`).
    let (plat, cat, tail): (Option<&str>, Option<&str>, &[&str]) = match parts.as_slice() {
        [p, c, r @ ..] if platform_key(p).is_some() && category_kind(c).is_some() => {
            (Some(p), Some(c), r)
        }
        [c, p, r @ ..] if category_kind(c).is_some() && platform_key(p).is_some() => {
            (Some(p), Some(c), r)
        }
        [c, r @ ..] if category_kind(c).is_some() => (None, Some(c), r),
        [p, c, r @ ..] if platform_key(p).is_some() && !r.is_empty() => (Some(p), Some(c), r),
        [p, r @ ..] if platform_key(p).is_some() => (Some(p), None, r),
        r => (None, None, r),
    };
    if let Some(p) = plat {
        x.platform = (*p).to_owned();
        x.platform_key = platform_key(p).unwrap_or("");
    }
    if let Some(c) = cat {
        x.category = (*c).to_owned();
        x.kind = category_kind(c).unwrap_or("unknown");
    }
    let (family, id) = split_id(&tail.join("."));
    x.family = family;
    x.sig_id = id;
    // Keywords in the family say more than an unlisted category (`Win.Malware.Ransom_xyz`).
    let fam = x.family.to_ascii_lowercase();
    if matches!(x.kind, "unknown" | "malware") {
        for (word, kind) in [
            ("ransom", "ransomware"),
            ("phish", "phishing"),
            ("webshell", "webshell"),
            ("coinminer", "coinminer"),
            ("miner", "coinminer"),
            ("cve_", "exploit"),
            ("cve-", "exploit"),
            ("exploit", "exploit"),
            ("spam", "spam"),
            ("scam", "spam"),
        ] {
            if fam.contains(word) {
                x.kind = kind;
                break;
            }
        }
    }
    if x.unofficial && x.kind == "unknown" {
        // Third-party sets mostly flag spam, scams and phishing in mail.
        if lower.contains("phish") {
            x.kind = "phishing";
        } else if ["spam", "junk", "scam", "hdr", "spear", "fraud"]
            .iter()
            .any(|w| lower.contains(w))
        {
            x.kind = "spam";
        } else if lower.contains("macro") {
            x.kind = "macro";
        } else if lower.contains("malware") || lower.contains("trojan") {
            x.kind = "malware";
        }
    }
    if x.pua && x.kind != "test" {
        x.kind = "pua";
    }
    x
}

/// True for a lowercase hex SHA-256: only such a value goes into a VirusTotal link.
pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The VirusTotal page for a file hash. Only a link: Palisade never sends it anywhere itself.
pub fn virustotal_url(sha256: &str) -> Option<String> {
    is_sha256(sha256).then(|| format!("https://www.virustotal.com/gui/file/{sha256}"))
}

/// A detection as the pages show it: the name, its explanation and the file's hash, if known.
#[derive(Debug, Clone)]
pub struct SigView {
    pub name: String,
    pub x: Explained,
    /// Lowercase hex, or empty when Palisade never saw the file's bytes.
    pub sha256: String,
    /// The VirusTotal link, or empty when hidden or there is no hash.
    pub vt: String,
}

impl SigView {
    pub fn new(name: &str, sha256: Option<&str>, links: bool) -> Self {
        let sha = sha256.filter(|s| is_sha256(s)).unwrap_or("").to_owned();
        let vt = if links {
            virustotal_url(&sha).unwrap_or_default()
        } else {
            String::new()
        };
        Self {
            name: name.to_owned(),
            x: explain(name),
            sha256: sha,
            vt,
        }
    }

    /// Badge class: harmless test, a likely false positive or guess, or malware.
    pub fn tone(&self) -> &'static str {
        match self.x.kind {
            "test" => "badge-info",
            "pua" | "heuristic" | "spam" | "adware" | "packed" | "tool" | "yara" | "unknown" => {
                "badge-warn"
            }
            _ => "badge-danger",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (name, platform key, category, kind, family, id, vendor, unofficial, pua)
    type Case = (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        bool,
        bool,
    );

    const CASES: &[Case] = &[
        (
            "Win.Trojan.Agent-6340548-0",
            "windows",
            "Trojan",
            "trojan",
            "Agent",
            "6340548-0",
            "",
            false,
            false,
        ),
        (
            "Win.Trojan.Agent-123",
            "windows",
            "Trojan",
            "trojan",
            "Agent",
            "123",
            "",
            false,
            false,
        ),
        (
            "Win.Malware.Zusy-9876543-0",
            "windows",
            "Malware",
            "malware",
            "Zusy",
            "9876543-0",
            "",
            false,
            false,
        ),
        (
            "Win.Ransomware.WannaCry-6313787-0",
            "windows",
            "Ransomware",
            "ransomware",
            "WannaCry",
            "6313787-0",
            "",
            false,
            false,
        ),
        (
            "Win.Virus.Sality-1234",
            "windows",
            "Virus",
            "virus",
            "Sality",
            "1234",
            "",
            false,
            false,
        ),
        (
            "Win.Worm.Conficker-1",
            "windows",
            "Worm",
            "virus",
            "Conficker",
            "1",
            "",
            false,
            false,
        ),
        (
            "Win.Coinminer.Generic-7151250-0",
            "windows",
            "Coinminer",
            "coinminer",
            "Generic",
            "7151250-0",
            "",
            false,
            false,
        ),
        (
            "Win.Packed.Generic-9795615-0",
            "windows",
            "Packed",
            "packed",
            "Generic",
            "9795615-0",
            "",
            false,
            false,
        ),
        (
            "Win.Keylogger.Ardamax-1",
            "windows",
            "Keylogger",
            "spyware",
            "Ardamax",
            "1",
            "",
            false,
            false,
        ),
        (
            "Win.Infostealer.Lokibot-1",
            "windows",
            "Infostealer",
            "trojan",
            "Lokibot",
            "1",
            "",
            false,
            false,
        ),
        (
            "Win.Backdoor.Remcos-9971587-0",
            "windows",
            "Backdoor",
            "backdoor",
            "Remcos",
            "9971587-0",
            "",
            false,
            false,
        ),
        (
            "Win.Downloader.Upatre-1",
            "windows",
            "Downloader",
            "downloader",
            "Upatre",
            "1",
            "",
            false,
            false,
        ),
        (
            "Win.Dropper.Gh0stRAT-1",
            "windows",
            "Dropper",
            "downloader",
            "Gh0stRAT",
            "1",
            "",
            false,
            false,
        ),
        (
            "Win.Exploit.CVE_2017_11882-1",
            "windows",
            "Exploit",
            "exploit",
            "CVE_2017_11882",
            "1",
            "",
            false,
            false,
        ),
        (
            "Win.Adware.Mplug-1",
            "windows",
            "Adware",
            "adware",
            "Mplug",
            "1",
            "",
            false,
            false,
        ),
        (
            "Win.Tool.Mimikatz-6994593-0",
            "windows",
            "Tool",
            "tool",
            "Mimikatz",
            "6994593-0",
            "",
            false,
            false,
        ),
        (
            "Unix.Trojan.Mirai-7100807-0",
            "unix",
            "Trojan",
            "trojan",
            "Mirai",
            "7100807-0",
            "",
            false,
            false,
        ),
        (
            "Unix.Malware.Kaiji-1",
            "unix",
            "Malware",
            "malware",
            "Kaiji",
            "1",
            "",
            false,
            false,
        ),
        (
            "Unix.Coinminer.Xmrig-1",
            "unix",
            "Coinminer",
            "coinminer",
            "Xmrig",
            "1",
            "",
            false,
            false,
        ),
        (
            "Osx.Trojan.Generic-1",
            "macos",
            "Trojan",
            "trojan",
            "Generic",
            "1",
            "",
            false,
            false,
        ),
        (
            "Andr.Trojan.Joker-1",
            "android",
            "Trojan",
            "trojan",
            "Joker",
            "1",
            "",
            false,
            false,
        ),
        (
            "Andr.Malware.Agent-1",
            "android",
            "Malware",
            "malware",
            "Agent",
            "1",
            "",
            false,
            false,
        ),
        (
            "Doc.Downloader.Emotet-6967446-0",
            "office",
            "Downloader",
            "downloader",
            "Emotet",
            "6967446-0",
            "",
            false,
            false,
        ),
        (
            "Doc.Macro.Obfuscation-6338436-0",
            "office",
            "Macro",
            "macro",
            "Obfuscation",
            "6338436-0",
            "",
            false,
            false,
        ),
        (
            "Doc.Dropper.Agent-6340213-0",
            "office",
            "Dropper",
            "downloader",
            "Agent",
            "6340213-0",
            "",
            false,
            false,
        ),
        (
            "Xls.Downloader.Agent-1",
            "office",
            "Downloader",
            "downloader",
            "Agent",
            "1",
            "",
            false,
            false,
        ),
        (
            "Rtf.Exploit.CVE_2017_0199-1",
            "office",
            "Exploit",
            "exploit",
            "CVE_2017_0199",
            "1",
            "",
            false,
            false,
        ),
        (
            "Pdf.Exploit.CVE_2018_4993-6514345-0",
            "pdf",
            "Exploit",
            "exploit",
            "CVE_2018_4993",
            "6514345-0",
            "",
            false,
            false,
        ),
        (
            "Pdf.Phishing.Generic-1",
            "pdf",
            "Phishing",
            "phishing",
            "Generic",
            "1",
            "",
            false,
            false,
        ),
        (
            "Html.Phishing.Bank-1",
            "web",
            "Phishing",
            "phishing",
            "Bank",
            "1",
            "",
            false,
            false,
        ),
        (
            "Html.Trojan.Iframe-1",
            "web",
            "Trojan",
            "trojan",
            "Iframe",
            "1",
            "",
            false,
            false,
        ),
        (
            "Email.Phishing.Paypal-1",
            "email",
            "Phishing",
            "phishing",
            "Paypal",
            "1",
            "",
            false,
            false,
        ),
        (
            "Js.Trojan.Agent-1",
            "javascript",
            "Trojan",
            "trojan",
            "Agent",
            "1",
            "",
            false,
            false,
        ),
        (
            "Js.Coinminer.Generic-6648003-0",
            "javascript",
            "Coinminer",
            "coinminer",
            "Generic",
            "6648003-0",
            "",
            false,
            false,
        ),
        (
            "Php.Malware.Webshell-1",
            "server_script",
            "Malware",
            "webshell",
            "Webshell",
            "1",
            "",
            false,
            false,
        ),
        (
            "Php.Webshell.Generic-1",
            "server_script",
            "Webshell",
            "webshell",
            "Generic",
            "1",
            "",
            false,
            false,
        ),
        (
            "Php.Trojan.Shell-1",
            "server_script",
            "Trojan",
            "trojan",
            "Shell",
            "1",
            "",
            false,
            false,
        ),
        (
            "Asp.Webshell.Agent-1",
            "server_script",
            "Webshell",
            "webshell",
            "Agent",
            "1",
            "",
            false,
            false,
        ),
        (
            "Java.Exploit.CVE_2012_1723-1",
            "java",
            "Exploit",
            "exploit",
            "CVE_2012_1723",
            "1",
            "",
            false,
            false,
        ),
        (
            "Swf.Exploit.Generic-1",
            "flash",
            "Exploit",
            "exploit",
            "Generic",
            "1",
            "",
            false,
            false,
        ),
        (
            "Vbs.Downloader.Agent-1",
            "script",
            "Downloader",
            "downloader",
            "Agent",
            "1",
            "",
            false,
            false,
        ),
        (
            "Ps1.Downloader.Agent-1",
            "script",
            "Downloader",
            "downloader",
            "Agent",
            "1",
            "",
            false,
            false,
        ),
        (
            "Txt.Malware.Agent-1",
            "text",
            "Malware",
            "malware",
            "Agent",
            "1",
            "",
            false,
            false,
        ),
        (
            "Img.Exploit.Agent-1",
            "image",
            "Exploit",
            "exploit",
            "Agent",
            "1",
            "",
            false,
            false,
        ),
        (
            "Multios.Backdoor.Phpshell-1",
            "multi",
            "Backdoor",
            "backdoor",
            "Phpshell",
            "1",
            "",
            false,
            false,
        ),
        (
            "Win.Malware.Ransom_xyz-1",
            "windows",
            "Malware",
            "ransomware",
            "Ransom_xyz",
            "1",
            "",
            false,
            false,
        ),
        // Potentially unwanted.
        (
            "PUA.Win.Packer.Upx-1",
            "windows",
            "Packer",
            "pua",
            "Upx",
            "1",
            "",
            false,
            true,
        ),
        (
            "PUA.Win.Tool.Mimikatz-1",
            "windows",
            "Tool",
            "pua",
            "Mimikatz",
            "1",
            "",
            false,
            true,
        ),
        (
            "PUA.Andr.Adware.Airpush-1",
            "android",
            "Adware",
            "pua",
            "Airpush",
            "1",
            "",
            false,
            true,
        ),
        (
            "PUA.Doc.Tool.LibreOfficeMacro-1",
            "office",
            "Tool",
            "pua",
            "LibreOfficeMacro",
            "1",
            "",
            false,
            true,
        ),
        (
            "PUA.Win.Trojan.Generic-1",
            "windows",
            "Trojan",
            "pua",
            "Generic",
            "1",
            "",
            false,
            true,
        ),
        // Heuristics: rule-based guesses.
        (
            "Heuristics.Encrypted.Zip",
            "",
            "Heuristics",
            "heuristic",
            "Encrypted.Zip",
            "",
            "",
            false,
            false,
        ),
        (
            "Heuristics.Phishing.Email.SpoofedDomain",
            "",
            "Heuristics",
            "heuristic",
            "Phishing.Email.SpoofedDomain",
            "",
            "",
            false,
            false,
        ),
        (
            "Heuristics.OLE2.ContainsMacros",
            "",
            "Heuristics",
            "heuristic",
            "OLE2.ContainsMacros",
            "",
            "",
            false,
            false,
        ),
        (
            "Heuristics.Broken.Executable",
            "",
            "Heuristics",
            "heuristic",
            "Broken.Executable",
            "",
            "",
            false,
            false,
        ),
        (
            "Heuristics.PDF.ObfuscatedNameObject",
            "",
            "Heuristics",
            "heuristic",
            "PDF.ObfuscatedNameObject",
            "",
            "",
            false,
            false,
        ),
        (
            "Heuristics.Structured.CreditCardNumber",
            "",
            "Heuristics",
            "heuristic",
            "Structured.CreditCardNumber",
            "",
            "",
            false,
            false,
        ),
        // EICAR under its names.
        (
            "Eicar-Test-Signature",
            "",
            "",
            "test",
            "EICAR",
            "",
            "",
            false,
            false,
        ),
        (
            "Eicar-Signature",
            "",
            "",
            "test",
            "EICAR",
            "",
            "",
            false,
            false,
        ),
        (
            "Win.Test.EICAR_HDB-1",
            "windows",
            "Test",
            "test",
            "EICAR",
            "1",
            "",
            false,
            false,
        ),
        (
            "Clamav.Test.File-6",
            "",
            "",
            "test",
            "EICAR",
            "",
            "",
            false,
            false,
        ),
        // Third-party sets.
        (
            "Sanesecurity.Phishing.Bank.1234.UNOFFICIAL",
            "",
            "Phishing",
            "phishing",
            "Bank.1234",
            "",
            "Sanesecurity",
            true,
            false,
        ),
        (
            "Sanesecurity.Spam.8899.UNOFFICIAL",
            "",
            "Spam",
            "spam",
            "8899",
            "",
            "Sanesecurity",
            true,
            false,
        ),
        (
            "Sanesecurity.Junk.57033.UNOFFICIAL",
            "",
            "Junk",
            "spam",
            "57033",
            "",
            "Sanesecurity",
            true,
            false,
        ),
        (
            "Sanesecurity.Malware.25993.UNOFFICIAL",
            "",
            "Malware",
            "malware",
            "25993",
            "",
            "Sanesecurity",
            true,
            false,
        ),
        (
            "Sanesecurity.Foxhole.Zip_fs177.UNOFFICIAL",
            "",
            "Foxhole",
            "heuristic",
            "Zip_fs177",
            "",
            "Sanesecurity",
            true,
            false,
        ),
        (
            "Sanesecurity.Jurlbl.4c7a3b.UNOFFICIAL",
            "",
            "Jurlbl",
            "spam",
            "4c7a3b",
            "",
            "Sanesecurity",
            true,
            false,
        ),
        (
            "SecuriteInfo.com.Trojan.Agent-12345.UNOFFICIAL",
            "",
            "Trojan",
            "trojan",
            "Agent",
            "12345",
            "SecuriteInfo",
            true,
            false,
        ),
        (
            "SecuriteInfo.com.PUA.Win32.Packer.Upx-1.UNOFFICIAL",
            "windows",
            "Packer",
            "pua",
            "Upx",
            "1",
            "SecuriteInfo",
            true,
            true,
        ),
        (
            "SecuriteInfo.com.Heuristic.HEUR.AGEN.1300034.UNOFFICIAL",
            "",
            "Heuristics",
            "heuristic",
            "HEUR.AGEN.1300034",
            "",
            "SecuriteInfo",
            true,
            false,
        ),
        (
            "MiscreantPunch.EvilMacro.UNOFFICIAL",
            "",
            "",
            "macro",
            "EvilMacro",
            "",
            "MiscreantPunch",
            true,
            false,
        ),
        (
            "Porcupine.Junk.1234.UNOFFICIAL",
            "",
            "Junk",
            "spam",
            "1234",
            "",
            "Porcupine",
            true,
            false,
        ),
        (
            "PhishTank.Phishing.6117523.UNOFFICIAL",
            "",
            "Phishing",
            "phishing",
            "6117523",
            "",
            "PhishTank",
            true,
            false,
        ),
        (
            "winnow.malware.40kb.UNOFFICIAL",
            "",
            "malware",
            "malware",
            "40kb",
            "",
            "Winnow",
            true,
            false,
        ),
        (
            "Urlhaus.Malware.1234.UNOFFICIAL",
            "",
            "Malware",
            "malware",
            "1234",
            "",
            "URLhaus",
            true,
            false,
        ),
        (
            "BadMacro.Doc.Agent.UNOFFICIAL",
            "office",
            "BadMacro",
            "malware",
            "Agent",
            "",
            "BadMacro",
            true,
            false,
        ),
        // YARA rules and local names.
        (
            "YARA.Suspicious_PowerShell.UNOFFICIAL",
            "",
            "",
            "yara",
            "Suspicious_PowerShell",
            "",
            "YARA",
            true,
            false,
        ),
        (
            "YARA.webshell_php_generic",
            "",
            "",
            "yara",
            "webshell_php_generic",
            "",
            "YARA",
            true,
            false,
        ),
        (
            "MyCompany.Custom.Thing.UNOFFICIAL",
            "",
            "",
            "unknown",
            "MyCompany.Custom.Thing",
            "",
            "MyCompany",
            true,
            false,
        ),
        // Names that follow no scheme.
        (
            "Something",
            "",
            "",
            "unknown",
            "Something",
            "",
            "",
            false,
            false,
        ),
        (
            "Trojan.Downloader.Small-123",
            "",
            "Trojan",
            "trojan",
            "Downloader.Small",
            "123",
            "",
            false,
            false,
        ),
        (
            "Exploit.HTML.IFrame-6",
            "web",
            "Exploit",
            "exploit",
            "IFrame",
            "6",
            "",
            false,
            false,
        ),
        (
            "Worm.Mydoom.M",
            "",
            "Worm",
            "virus",
            "Mydoom.M",
            "",
            "",
            false,
            false,
        ),
    ];

    #[test]
    fn real_world_names_are_explained() {
        let mut bad = Vec::new();
        for c in CASES {
            let x = explain(c.0);
            let got = (
                x.platform_key,
                x.category.as_str(),
                x.kind,
                x.family.as_str(),
                x.sig_id.as_str(),
                x.vendor.as_str(),
                x.unofficial,
                x.pua,
            );
            let want = (c.1, c.2, c.3, c.4, c.5, c.6, c.7, c.8);
            if got != want {
                bad.push(format!("{}: got {got:?}, want {want:?}", c.0));
            }
            assert!(
                KINDS.contains(&x.kind),
                "{}: kind {} not listed",
                c.0,
                x.kind
            );
        }
        assert!(bad.is_empty(), "{}", bad.join("\n"));
    }

    #[test]
    fn odd_input_never_panics_and_stays_short() {
        for s in [
            "",
            ".",
            "...",
            "-",
            "--1",
            "PUA",
            "PUA.",
            "Heuristics",
            "YARA",
            "SecuriteInfo.com",
            "SecuriteInfo.com.UNOFFICIAL",
            ".UNOFFICIAL",
            "Win..Trojan",
            "Win.Trojan.",
            "a(b",
            "Win.Trojan.Agent-1(5d41402abc4b2a76b9719d911017c592:5)",
            "\u{1b}[31mWin.Trojan.X",
        ] {
            let x = explain(s);
            assert!(KINDS.contains(&x.kind), "{s:?}");
        }
        let long = "A.".repeat(500);
        assert!(explain(&long).family.len() <= 200);
        // A hash-signature suffix is not part of the family.
        let x = explain("Win.Trojan.Agent-1(5d41402abc4b2a76b9719d911017c592:5)");
        assert_eq!((x.family.as_str(), x.sig_id.as_str()), ("Agent", "1"));
    }

    #[test]
    fn only_real_hashes_make_links() {
        let h = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        assert_eq!(
            virustotal_url(h).as_deref(),
            Some(
                "https://www.virustotal.com/gui/file/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
            )
        );
        assert!(virustotal_url(&h.to_uppercase()).is_none());
        assert!(virustotal_url(&h[1..]).is_none());
        assert!(virustotal_url("x\" onclick=\"a").is_none());
        let v = SigView::new("Eicar-Test-Signature", Some(h), true);
        assert!(v.vt.ends_with(h));
        assert!(
            SigView::new("Eicar-Test-Signature", Some(h), false)
                .vt
                .is_empty()
        );
        let none = SigView::new("Eicar-Test-Signature", Some("nope"), true);
        assert!(none.sha256.is_empty() && none.vt.is_empty());
    }
}
