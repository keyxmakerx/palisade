//! Release supply chain: `scripts/get-palisade.sh` keeps a binary only when it
//! matches the release's SHA256SUMS (and, with cosign, only when SHA256SUMS was
//! signed by the release workflow), and every workflow action is pinned by SHA.
//!
//! The script runs under each POSIX shell found here (sh, dash, bash, busybox)
//! with stub `curl`, `uname` and `cosign` and only the tools it may use on PATH.
#![cfg(unix)]

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sha2::{Digest, Sha256};

const IDENTITY_PREFIX: &str =
    r"^https://github\.com/keyxmakerx/palisade/\.github/workflows/rust\.yml@refs/tags/";
const ISSUER: &str = "https://token.actions.githubusercontent.com";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn script() -> PathBuf {
    repo().join("scripts/get-palisade.sh")
}

fn which(name: &str) -> Option<PathBuf> {
    ["/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}

/// The shells to run the script with: `sh` always, the others when installed.
fn shells() -> Vec<Vec<String>> {
    let mut v = vec![vec!["/bin/sh".to_owned()]];
    for s in ["dash", "bash"] {
        if let Some(p) = which(s) {
            v.push(vec![p.to_string_lossy().into_owned()]);
        }
    }
    if let Some(p) = which("busybox") {
        v.push(vec![p.to_string_lossy().into_owned(), "sh".to_owned()]);
    }
    v
}

fn hex(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}

/// Tools the script needs besides a hash tool and the stubs.
const BASE_TOOLS: &[&str] = &[
    "awk", "cat", "chmod", "cut", "mktemp", "mv", "rm", "sed", "tr",
];

struct Rig {
    root: PathBuf,
    rel: PathBuf,
    bin: PathBuf,
    work: PathBuf,
}

impl Rig {
    /// A release folder, a PATH folder with `BASE_TOOLS` plus `hash_tools`, and a working folder.
    fn new(hash_tools: &[&str]) -> Self {
        let root = std::env::temp_dir().join(format!("palisade-rel-{}", palisade::db::new_id()));
        let r = Rig {
            rel: root.join("release"),
            bin: root.join("bin"),
            work: root.join("work"),
            root,
        };
        for d in [&r.rel, &r.bin, &r.work, &r.root.join("tmp")] {
            std::fs::create_dir_all(d).expect("dir");
        }
        for t in BASE_TOOLS.iter().chain(hash_tools) {
            let p = which(t).unwrap_or_else(|| panic!("{t} is not installed"));
            symlink(p, r.bin.join(t)).expect("link");
        }
        r.stub(
            "curl",
            r#"out= url=
while [ $# -gt 0 ]; do
  case "$1" in -o) out=$2; shift 2 ;; *) url=$1; shift ;; esac
done
printf '%s\n' "$url" >> "$RIG_LOG"
f="$RIG_REL/${url##*/}"
[ -f "$f" ] || exit 22
cat "$f" > "$out""#,
        );
        r.stub("uname", r#"printf '%s\n' "${RIG_ARCH:-x86_64}""#);
        r
    }

    fn stub(&self, name: &str, body: &str) {
        let p = self.bin.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).expect("stub");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// A cosign that records its arguments and exits with `code`.
    fn cosign(&self, code: i32) {
        self.stub(
            "cosign",
            &format!(r#"printf '%s\n' "$@" > "$RIG_COSIGN"; exit {code}"#),
        );
    }

    fn put(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.rel.join(name), bytes).expect("put");
    }

    /// Three binaries and a SHA256SUMS that lists them, as the release job writes it.
    fn good_release(&self) -> Vec<u8> {
        let mut sums = String::new();
        for a in ["aarch64", "armv7l", "x86_64"] {
            let b = format!("\x7fELF fake palisade for {a}\n").into_bytes();
            sums.push_str(&format!("{}  palisade-{a}\n", hex(&b)));
            self.put(&format!("palisade-{a}"), &b);
        }
        self.put("SHA256SUMS", sums.as_bytes());
        self.put("SHA256SUMS.sigstore.json", b"{}");
        std::fs::read(self.rel.join("palisade-x86_64")).expect("bin")
    }

    fn run_with(&self, shell: &[String], args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut c = Command::new(&shell[0]);
        c.args(&shell[1..])
            .arg(script())
            .args(args)
            .current_dir(&self.work)
            .env_clear()
            .env("PATH", &self.bin)
            .env("HOME", &self.root)
            .env("TMPDIR", self.root.join("tmp"))
            .env("RIG_REL", &self.rel)
            .env("RIG_LOG", self.root.join("curl.log"))
            .env("RIG_COSIGN", self.root.join("cosign.args"));
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().expect("run the script")
    }

    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        self.run_with(&shells()[0], args, env)
    }

    fn fetched(&self) -> String {
        std::fs::read_to_string(self.root.join("curl.log")).unwrap_or_default()
    }

    fn kept(&self, name: &str) -> Option<Vec<u8>> {
        std::fs::read(self.work.join(name)).ok()
    }

    /// The temporary folder holds nothing once the script ends.
    fn assert_clean_tmp(&self) {
        let left: Vec<_> = std::fs::read_dir(self.root.join("tmp"))
            .expect("tmp")
            .collect();
        assert!(left.is_empty(), "the script left {left:?} behind");
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn text(o: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn keeps_a_matching_binary_under_every_shell() {
    for sh in shells() {
        let r = Rig::new(&["sha256sum"]);
        let want = r.good_release();
        let o = r.run_with(&sh, &[], &[]);
        let (out, err) = text(&o);
        assert!(o.status.success(), "{sh:?}: {out}{err}");
        assert_eq!(
            r.kept("palisade-x86_64").as_deref(),
            Some(&want[..]),
            "{sh:?}"
        );
        let mode = std::fs::metadata(r.work.join("palisade-x86_64"))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755, "{sh:?}");
        assert!(
            out.contains("palisade-x86_64: SHA-256 matches SHA256SUMS"),
            "{out}"
        );
        // Without cosign: one line on how to check it, and no bundle fetched.
        assert!(
            out.contains("note: cosign is not installed")
                && out.contains("gh attestation verify palisade-x86_64 --repo keyxmakerx/palisade"),
            "{out}"
        );
        let log = r.fetched();
        assert!(
            log.contains(
                "https://github.com/keyxmakerx/palisade/releases/latest/download/SHA256SUMS\n"
            ),
            "{log}"
        );
        assert!(!log.contains("sigstore"), "{log}");
        r.assert_clean_tmp();
    }
}

#[test]
fn a_mismatch_keeps_nothing_and_leaves_an_old_file_alone() {
    for sh in shells() {
        let r = Rig::new(&["sha256sum"]);
        r.good_release();
        r.put("palisade-x86_64", b"tampered\n");
        std::fs::write(r.work.join("palisade-x86_64"), b"old").expect("old");
        let o = r.run_with(&sh, &[], &[]);
        let (out, err) = text(&o);
        assert!(!o.status.success(), "{sh:?}: {out}");
        assert!(err.contains("does not match SHA256SUMS"), "{sh:?}: {err}");
        assert_eq!(r.kept("palisade-x86_64").as_deref(), Some(&b"old"[..]));
        r.assert_clean_tmp();
    }
}

#[test]
fn sums_must_name_the_binary_once_with_a_real_hash() {
    let r = Rig::new(&["sha256sum"]);
    let bin = r.good_release();
    let h = hex(&bin);
    for (sums, why) in [
        (format!("{h}  palisade-aarch64\n"), "no line"),
        (
            format!("{h}  palisade-x86_64\n{h}  palisade-x86_64\n"),
            "two lines",
        ),
        (format!("{h}  palisade-x86_64.sha256\n"), "another name"),
        ("abc  palisade-x86_64\n".to_owned(), "short hash"),
        (
            format!("{}  palisade-x86_64\n", h.to_uppercase()),
            "not lowercase hex",
        ),
        (String::new(), "empty"),
    ] {
        r.put("SHA256SUMS", sums.as_bytes());
        let o = r.run(&[], &[]);
        let (out, err) = text(&o);
        assert!(!o.status.success(), "{why}: {out}");
        assert!(err.contains("SHA256SUMS"), "{why}: {err}");
        assert!(r.kept("palisade-x86_64").is_none(), "{why}");
    }
    // sha256sum's binary-mode marker is read too.
    r.put("SHA256SUMS", format!("{h} *palisade-x86_64\n").as_bytes());
    assert!(r.run(&[], &[]).status.success());
}

#[test]
fn falls_back_to_shasum_then_openssl_and_needs_one() {
    for tool in ["shasum", "openssl"] {
        if which(tool).is_none() {
            continue;
        }
        let r = Rig::new(&[tool]);
        if tool == "shasum" {
            // shasum is a Perl script.
            symlink(which("perl").expect("perl"), r.bin.join("perl")).expect("perl");
        }
        let want = r.good_release();
        let o = r.run(&[], &[]);
        let (out, err) = text(&o);
        assert!(o.status.success(), "{tool}: {out}{err}");
        assert_eq!(r.kept("palisade-x86_64").as_deref(), Some(&want[..]));
        r.put("palisade-x86_64", b"tampered\n");
        std::fs::remove_file(r.work.join("palisade-x86_64")).expect("rm");
        assert!(
            !r.run(&[], &[]).status.success(),
            "{tool} must catch a mismatch"
        );
        assert!(r.kept("palisade-x86_64").is_none());
    }
    let r = Rig::new(&[]);
    r.good_release();
    let o = r.run(&[], &[]);
    assert!(!o.status.success());
    assert!(text(&o).1.contains("needs sha256sum, shasum or openssl"));
    assert!(r.kept("palisade-x86_64").is_none());
}

#[test]
fn cosign_checks_sums_with_the_pinned_identity_before_the_download() {
    let r = Rig::new(&["sha256sum"]);
    let want = r.good_release();
    r.cosign(0);
    let o = r.run(&["v1.2.3"], &[]);
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}{err}");
    assert!(out.contains("signature verified with cosign"), "{out}");
    assert!(!out.contains("note:"), "{out}");
    assert_eq!(r.kept("palisade-x86_64").as_deref(), Some(&want[..]));
    let args = std::fs::read_to_string(r.root.join("cosign.args")).expect("cosign ran");
    let args: Vec<&str> = args.lines().collect();
    let tmp_sums = args.last().copied().unwrap_or_default();
    assert!(tmp_sums.ends_with("/SHA256SUMS"), "{args:?}");
    let want_args = [
        "verify-blob".to_owned(),
        "--bundle".to_owned(),
        format!("{tmp_sums}.sigstore.json"),
        "--certificate-identity-regexp".to_owned(),
        format!(r"{IDENTITY_PREFIX}v1\.2\.3$"),
        "--certificate-oidc-issuer".to_owned(),
        ISSUER.to_owned(),
        tmp_sums.to_owned(),
    ];
    assert_eq!(
        args,
        want_args.iter().map(String::as_str).collect::<Vec<_>>()
    );
    let base = "https://github.com/keyxmakerx/palisade/releases/download/v1.2.3/";
    assert_eq!(
        r.fetched(),
        format!("{base}SHA256SUMS\n{base}SHA256SUMS.sigstore.json\n{base}palisade-x86_64\n")
    );

    // latest: any release tag of this repository's workflow.
    std::fs::remove_file(r.work.join("palisade-x86_64")).expect("rm");
    assert!(r.run(&[], &[]).status.success());
    let args = std::fs::read_to_string(r.root.join("cosign.args")).expect("cosign ran");
    assert!(
        args.lines()
            .any(|l| l == format!(r"{IDENTITY_PREFIX}v[0-9][0-9A-Za-z.+-]*$")),
        "{args}"
    );
}

#[test]
fn a_bad_signature_stops_before_the_binary_is_fetched() {
    let r = Rig::new(&["sha256sum"]);
    r.good_release();
    r.cosign(1);
    let o = r.run(&[], &[]);
    let (out, err) = text(&o);
    assert!(!o.status.success(), "{out}");
    assert!(
        err.contains("signature on SHA256SUMS does not check out"),
        "{err}"
    );
    assert!(r.kept("palisade-x86_64").is_none());
    assert!(!r.fetched().contains("/palisade-x86_64"), "{}", r.fetched());
    r.assert_clean_tmp();

    // A missing bundle is a failure too, not a skipped check.
    std::fs::remove_file(r.rel.join("SHA256SUMS.sigstore.json")).expect("rm");
    r.cosign(0);
    let o = r.run(&[], &[]);
    assert!(!o.status.success());
    assert!(r.kept("palisade-x86_64").is_none());
}

#[test]
fn require_signature_refuses_without_cosign() {
    let r = Rig::new(&["sha256sum"]);
    r.good_release();
    let o = r.run(&[], &[("PALISADE_REQUIRE_SIGNATURE", "1")]);
    assert!(!o.status.success());
    assert!(text(&o).1.contains("cosign is not installed"));
    assert!(r.kept("palisade-x86_64").is_none());
    assert!(!r.fetched().contains("/palisade-x86_64"));
}

#[test]
fn picks_the_binary_for_this_cpu_and_refuses_others() {
    let r = Rig::new(&["sha256sum"]);
    r.good_release();
    let o = r.run(&[], &[("RIG_ARCH", "armv7l")]);
    assert!(o.status.success(), "{:?}", text(&o));
    assert!(r.kept("palisade-armv7l").is_some());
    assert!(r.kept("palisade-x86_64").is_none());
    for arch in ["mips", "armv6l", "i686", "x86_64;id"] {
        let o = r.run(&[], &[("RIG_ARCH", arch)]);
        assert!(!o.status.success(), "{arch}");
        assert!(text(&o).1.contains("there is no palisade binary"), "{arch}");
    }
}

#[test]
fn refuses_odd_versions_and_mirrors() {
    let r = Rig::new(&["sha256sum"]);
    r.good_release();
    for v in ["1.2.3", "v1.2.3;id", "v1.2.3/../x", "v$(id)", "-x"] {
        let o = r.run(&[v], &[]);
        assert!(!o.status.success(), "{v}");
    }
    for url in [
        "http://mirror.lan/x",
        "file:///tmp",
        "https://m.lan/$(id)",
        "https://m.lan/ x",
    ] {
        let o = r.run(&[], &[("PALISADE_RELEASE_URL", url)]);
        assert!(!o.status.success(), "{url}");
    }
    assert_eq!(r.fetched(), "", "nothing is fetched for a refused input");
    // An https mirror is used for every file.
    let o = r.run(
        &[],
        &[("PALISADE_RELEASE_URL", "https://mirror.lan/palisade/v1/")],
    );
    assert!(o.status.success(), "{:?}", text(&o));
    assert!(
        r.fetched()
            .lines()
            .all(|l| l.starts_with("https://mirror.lan/palisade/v1/") && !l.contains("v1//")),
        "{}",
        r.fetched()
    );
}

#[test]
fn uses_wget_without_curl_and_refuses_busybox_without_a_signature() {
    let wget = |r: &Rig, help: &str| {
        r.stub(
            "wget",
            &format!(
                r#"[ "$1" = --help ] && {{ echo "{help}"; exit 0; }}
out= url=
while [ $# -gt 0 ]; do
  case "$1" in -O) out=$2; shift 2 ;; -q) shift ;; --https-only) echo https-only >> "$RIG_LOG"; shift ;; -*) exit 2 ;; *) url=$1; shift ;; esac
done
printf '%s\n' "$url" >> "$RIG_LOG"
cat "$RIG_REL/${{url##*/}}" > "$out""#
            ),
        );
    };
    // GNU wget checks certificates and is told to stay on https.
    let r = Rig::new(&["sha256sum"]);
    let want = r.good_release();
    std::fs::remove_file(r.bin.join("curl")).expect("rm curl");
    wget(&r, "GNU Wget 1.21");
    let o = r.run(&[], &[]);
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}{err}");
    assert_eq!(r.kept("palisade-x86_64").as_deref(), Some(&want[..]));
    assert!(r.fetched().contains("/SHA256SUMS\n"));
    assert_eq!(
        r.fetched().matches("https-only").count(),
        2,
        "{}",
        r.fetched()
    );

    // BusyBox wget may not check certificates: refused before any download.
    let r = Rig::new(&["sha256sum"]);
    r.good_release();
    std::fs::remove_file(r.bin.join("curl")).expect("rm curl");
    wget(&r, "BusyBox v1.36.1 multi-call binary");
    let o = r.run(&[], &[]);
    let err = text(&o).1;
    assert!(!o.status.success());
    assert!(err.contains("PALISADE_INSECURE_OK=1"), "{err}");
    assert!(r.fetched().is_empty(), "{}", r.fetched());
    assert_eq!(r.kept("palisade-x86_64"), None);
    r.assert_clean_tmp();
    // Accepted on request, with a warning.
    let o = r.run(&[], &[("PALISADE_INSECURE_OK", "1")]);
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}{err}");
    assert!(err.contains("may not check TLS certificates"), "{err}");
    assert_eq!(r.kept("palisade-x86_64").as_deref(), Some(&want[..]));
    // With cosign the signature covers it: no refusal, no warning.
    r.cosign(0);
    std::fs::remove_file(r.work.join("palisade-x86_64")).expect("rm");
    let o = r.run(&[], &[]);
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}{err}");
    assert!(!err.contains("TLS certificates"), "{err}");
    assert!(out.contains("signature verified with cosign"), "{out}");

    let r = Rig::new(&["sha256sum"]);
    r.good_release();
    std::fs::remove_file(r.bin.join("curl")).expect("rm curl");
    let o = r.run(&[], &[]);
    assert!(!o.status.success());
    assert!(text(&o).1.contains("needs curl or wget"));
}

/// The docs, the script and the release job name the same signer.
#[test]
fn identity_is_the_same_everywhere() {
    let read = |p: &str| std::fs::read_to_string(repo().join(p)).expect(p);
    let script = read("scripts/get-palisade.sh");
    assert!(script.contains(&format!("IDENTITY_PREFIX='{IDENTITY_PREFIX}'")));
    assert!(script.contains(&format!("ISSUER={ISSUER}")));
    let release_re = format!(r"{IDENTITY_PREFIX}v[0-9][0-9A-Za-z.+-]*$");
    let verify = read("docs/VERIFY.md");
    let workflow = read(".github/workflows/rust.yml");
    for (name, body) in [("docs/VERIFY.md", &verify), ("rust.yml", &workflow)] {
        assert!(body.contains(&release_re), "{name} lacks {release_re}");
        assert!(body.contains(ISSUER), "{name} lacks the issuer");
    }
}

/// Every action is pinned to a full commit SHA with the version it stands for.
#[test]
fn workflow_actions_are_pinned_by_sha() {
    let pin = regex::Regex::new(
        r"^-?\s*uses:\s+[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40} # [A-Za-z0-9_.-]+$",
    )
    .expect("regex");
    let dir = repo().join(".github/workflows");
    let mut seen = 0;
    for e in std::fs::read_dir(&dir).expect("workflows") {
        let p = e.expect("entry").path();
        let body = std::fs::read_to_string(&p).expect("read");
        for (i, line) in body.lines().enumerate() {
            let l = line.trim();
            if l.starts_with("uses:") || l.starts_with("- uses:") {
                seen += 1;
                assert!(
                    pin.is_match(l),
                    "{}:{}: not pinned by SHA with a version comment: {l}",
                    p.display(),
                    i + 1
                );
            }
        }
    }
    assert!(seen > 20, "found only {seen} actions");
}

/// No checkout leaves the job's token in `.git/config` for later steps to pick up.
#[test]
fn checkouts_do_not_keep_credentials() {
    let dir = repo().join(".github/workflows");
    let mut seen = 0;
    for e in std::fs::read_dir(&dir).expect("workflows") {
        let p = e.expect("entry").path();
        let body = std::fs::read_to_string(&p).expect("read");
        let lines: Vec<&str> = body.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if !line.contains("uses: actions/checkout@") {
                continue;
            }
            seen += 1;
            let indent = line.len() - line.trim_start().len();
            // The step's own lines: deeper than its `- uses:`.
            let step: Vec<&str> = lines[i + 1..]
                .iter()
                .take_while(|l| l.len() - l.trim_start().len() > indent)
                .copied()
                .collect();
            assert!(
                step.iter()
                    .any(|l| l.trim() == "persist-credentials: false"),
                "{}:{}: actions/checkout without persist-credentials: false",
                p.display(),
                i + 1
            );
        }
    }
    assert!(seen >= 10, "found only {seen} checkouts");
}
