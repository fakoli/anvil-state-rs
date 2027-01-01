//! Identify a single assertion from the runner's own diagnostics. A summary
//! counts tests but does not identify which one failed or later passed.
use super::{CountedFailure, ParsedCountedTestCommand, TestRunnerKind, read_test_source};
use TestRunnerKind::{CargoNextest, CargoTest, GoTest, NodeTest, Pytest, Vitest};
use anvil_core::sha256_hex;
use std::collections::BTreeMap;
use std::path::Path;

pub(super) const PREFIX: &str = "Test assertion v1 SHA-256 ";

/// Retain only hashes, never test names, file paths or assertion messages.
#[derive(PartialEq, Eq)]
pub(super) struct Proof {
    pub test: String,
    source: String,
    site: String,
}

fn source_key(path: &str, digest: &str) -> String {
    sha256_hex(format!("{path}\0{digest}").as_bytes())
}

impl CountedFailure {
    pub(super) fn proof(&self) -> Proof {
        Proof {
            test: self.test.clone(),
            source: source_key(&self.path, &self.source_digest),
            site: sha256_hex(format!("{}:{}", self.line, self.column).as_bytes()),
        }
    }
}

impl Proof {
    pub(super) fn encode(&self) -> String {
        format!("{PREFIX}{} {} {}", self.test, self.source, self.site)
    }

    pub(super) fn decode(text: &str) -> Option<Self> {
        let mut fields = text.strip_prefix(PREFIX)?.split(' ');
        let mut digest = || {
            fields
                .next()
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(str::to_owned)
        };
        let proof = Self {
            test: digest()?,
            source: digest()?,
            site: digest()?,
        };
        fields.next().is_none().then_some(proof)
    }

    pub(super) fn source_unchanged(&self, root: &Path, before: &BTreeMap<String, String>) -> bool {
        before.iter().any(|(path, digest)| {
            self.source == source_key(path, digest)
                && read_test_source(root, path).is_some_and(|bytes| sha256_hex(&bytes) == *digest)
        })
    }
}

// Request named passes on both sides of a comparison and during repair.
// Leave the selected tests, command recorded in history and runner settings intact.
pub(super) fn named_results(parsed: &ParsedCountedTestCommand) -> ParsedCountedTestCommand {
    let mut command = parsed.clone();
    let args = &mut command.args;
    let before_end = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    match parsed.runner {
        Pytest => args.insert(before_end, "-rfp".into()),
        Vitest if !args.iter().any(|arg| arg.starts_with("--reporter")) => {
            args.insert(before_end, "--reporter=verbose".into())
        }
        GoTest => {
            if !args.iter().any(|arg| arg == "-v") {
                args.insert(1, "-v".into());
            }
            // Cached package output is not a fresh execution.
            if !args
                .iter()
                .any(|arg| arg.trim_start_matches('-').split('=').next() == Some("count"))
            {
                args.insert(1, "-count=1".into());
            }
        }
        CargoNextest if !args.iter().any(|arg| arg.starts_with("--status-level")) => {
            args.insert(2, "--status-level=pass".into())
        }
        _ => {}
    }
    command
}

pub(super) fn failure_exit(runner: TestRunnerKind) -> i32 {
    if runner == CargoNextest { 100 } else { 1 }
}

fn single<T>(mut values: impl Iterator<Item = T>) -> Option<T> {
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn without_duration(value: &str) -> &str {
    match value.rsplit_once(' ') {
        Some((name, timing))
            if timing
                .trim_matches(['(', ')'])
                .strip_suffix("ms")
                .is_some_and(|duration| duration.parse::<f64>().is_ok()) =>
        {
            name
        }
        _ => value,
    }
}

fn node_label(line: &str, failed: bool) -> Option<&str> {
    let (spec, tap) = if failed {
        ("✖ ", "not ok ")
    } else {
        ("✔ ", "ok ")
    };
    let name = if let Some(value) = line.strip_prefix(spec) {
        without_duration(value)
    } else {
        let (index, name) = line.strip_prefix(tap)?.split_once(" - ")?;
        index.parse::<u64>().ok()?;
        name
    };
    (!name.is_empty() && !name.contains(" # SKIP") && !name.contains(" # TODO")).then_some(name)
}

fn nextest_label<'a>(line: &'a str, status: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(status)?.trim_start().strip_prefix('[')?;
    let (_, name) = rest.split_once(']')?;
    Some(name.trim())
}

// Node and Go can report a skip and a pass with the same unqualified name.
// Keep those outcomes distinct and decline ambiguous names.
fn result_name(runner: TestRunnerKind, line: &str) -> Option<(&str, bool)> {
    let passed = match runner {
        NodeTest => {
            if let Some(skip) = line
                .strip_prefix("﹣ ")
                .or_else(|| line.strip_prefix("✎ "))
                .or_else(|| line.strip_prefix("⚠ "))
            {
                let label = skip.rsplit_once(" # ").map_or(skip, |(name, _)| name);
                return Some((without_duration(label), false));
            }
            if let Some((label, directive)) = line.split_once(" # ")
                && (directive.starts_with("SKIP") || directive.starts_with("TODO"))
            {
                let name = node_label(label, false).or_else(|| node_label(label, true))?;
                return Some((name, false));
            }
            node_label(line, false)?
        }
        Pytest => line.strip_prefix("PASSED ").or_else(|| {
            let (name, progress) = line.rsplit_once(" PASSED")?;
            (progress.is_empty() || progress.starts_with(" [")).then_some(name)
        })?,
        Vitest => {
            if let Some(skip) = line.strip_prefix("↓ ") {
                return Some((skip, false));
            }
            without_duration(line.strip_prefix("✓ ")?)
        }
        GoTest => {
            if let Some(skip) = line.strip_prefix("--- SKIP: ") {
                return Some((skip.split_whitespace().next()?, false));
            }
            line.strip_prefix("--- PASS: ")?.split_whitespace().next()?
        }
        CargoNextest => nextest_label(line, "PASS")?,
        CargoTest => return None,
    };
    Some((passed, true))
}

// The Go package must follow its result lines. A second or incomplete package
// cannot borrow the first one's summary, even if its tests have the same names.
fn go_package(output: &str) -> Option<&str> {
    let mut package = None;
    for line in output.lines() {
        if let Some((status, summary)) = line.split_once('\t')
            && matches!(status.trim_end(), "ok" | "FAIL")
        {
            if package.is_some() {
                return None;
            }
            package = Some(summary.split_whitespace().next()?);
        } else if package.is_some() && line.trim_start().starts_with("--- ") {
            return None;
        }
    }
    package
}

fn test_hasher(runner: TestRunnerKind, output: &str) -> Option<impl Fn(&str) -> String + '_> {
    let package = match runner {
        GoTest => Some(go_package(output)?),
        NodeTest
            if output.lines().any(|line| {
                line.trim_start().starts_with("▶ ")
                    || line.starts_with("    # Subtest: ")
                    || line
                        .strip_prefix("ℹ suites ")
                        .or_else(|| line.strip_prefix("# suites "))
                        .is_some_and(|count| count != "0")
            }) =>
        {
            return None;
        }
        _ => None,
    };
    Some(move |name: &str| match package {
        Some(package) => sha256_hex(format!("{package}\0{name}").as_bytes()),
        None => sha256_hex(name.as_bytes()),
    })
}

pub(super) fn named_pass(parsed: &ParsedCountedTestCommand, output: &str, test: &str) -> bool {
    let runner = parsed.runner;
    // Node spec/TAP pass records lack a file. The same name can be reported by
    // a different file in the command when the original test no longer runs.
    if runner == NodeTest && parsed.args.len() != 2 {
        return false;
    }
    let Some(digest) = test_hasher(runner, output) else {
        return false;
    };
    let mut results = output.lines().filter_map(|line| {
        let (name, passed) = result_name(runner, line.trim())?;
        (digest(name) == test).then_some(passed)
    });
    // pytest -v may also print a summary entry for the same fully qualified id.
    results.next() == Some(true) && (runner == Pytest || results.next().is_none())
}

fn location(value: &str) -> Option<(&str, usize, usize)> {
    let (file_line, col) = value.rsplit_once(':')?;
    let (path, line) = file_line.rsplit_once(':')?;
    Some((path, line.parse().ok()?, col.parse().ok()?))
}

fn node_assertion(output: &str) -> Option<(&str, &str, usize, usize)> {
    let (name, details) = if let Some((summary, details)) = output.split_once("✖ failing tests:")
    {
        let name = single(
            details
                .lines()
                .filter_map(|line| node_label(line.trim(), true)),
        )?;
        if !summary
            .lines()
            .any(|line| node_label(line.trim(), true) == Some(name))
            || !details
                .lines()
                .any(|line| line.trim().starts_with("AssertionError [ERR_ASSERTION]"))
        {
            return None;
        }
        (name, details)
    } else {
        let name = single(
            output
                .lines()
                .filter_map(|line| node_label(line.trim(), true)),
        )?;
        if !output
            .lines()
            .any(|line| line.trim() == "code: 'ERR_ASSERTION'")
        {
            return None;
        }
        (name, output.split_once("stack:")?.1)
    };
    if !details.lines().any(|frame| frame.contains("TestContext.")) {
        return None;
    }
    // Use the first user frame, even if a test calls a shared assertion helper.
    let (file, line, col) = details.lines().find_map(|frame| {
        let frame = frame.trim();
        let site = match frame.rsplit_once(" (") {
            Some((_, site)) => site.strip_suffix(')')?,
            None if frame.starts_with("file://") || Path::new(frame).is_absolute() => frame,
            None => frame.strip_prefix("at ")?,
        };
        location(site)
    })?;
    Some((name, file, line, col))
}

// Node prints a file URL for ES modules and a filesystem path for CommonJS.
// Accept only local absolute URLs and preserve the original segment boundaries.
fn node_file_url_path(encoded: &str) -> Option<String> {
    if !encoded.starts_with('/') || encoded.contains(['?', '#', ' ']) {
        return None;
    }
    // percent_decode_str leaves malformed escapes intact. They must not match
    // a directory whose name happens to contain the same literal percent sign.
    for escape in encoded.split('%').skip(1) {
        let hex = escape.get(..2)?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) || hex.eq_ignore_ascii_case("2f") {
            return None;
        }
    }
    let path = percent_encoding::percent_decode_str(encoded)
        .decode_utf8()
        .ok()?;
    if path.contains('\\')
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .skip(1)
            .any(|segment| matches!(segment, "" | "." | ".."))
    {
        return None;
    }
    Some(path.into_owned())
}

fn pytest_assertion(output: &str) -> Option<(&str, &str, usize, usize)> {
    let summary = single(
        output
            .lines()
            .filter_map(|line| line.strip_prefix("FAILED ")),
    )?;
    let (name, detail) = summary.split_once(" - ")?;
    let (file, case) = name.split_once("::")?;
    if case.is_empty() || !detail.starts_with("assert ") && !detail.starts_with("AssertionError") {
        return None;
    }
    let line = single(output.lines().filter_map(|line| {
        let (path, number) = line.strip_suffix(": AssertionError")?.rsplit_once(':')?;
        (path == file).then_some(number)
    }))?;
    Some((name, file, line.parse().ok()?, 1))
}

fn vitest_assertion(output: &str) -> Option<(&str, &str, usize, usize)> {
    let name = single(
        output
            .lines()
            .filter_map(|line| line.trim().strip_prefix("FAIL ")),
    )?
    .trim();
    let (file, case) = name.split_once(" > ")?;
    if case.is_empty() {
        return None;
    }
    // A named helper frame precedes the caller when the matcher lives in a helper.
    // Never fall through to a shared caller if the actual assertion is elsewhere.
    let mut diagnostics = output.lines().map(str::trim);
    diagnostics.find(|line| line.starts_with("AssertionError:"))?;
    let frame = diagnostics.find_map(|line| line.strip_prefix("❯ "))?;
    let (site, line, col) = location(frame)?;
    let prefix = site.strip_suffix(file)?;
    if !prefix.is_empty() && !prefix.ends_with(' ') {
        return None;
    }
    Some((name, file, line, col))
}

fn go_assertion(output: &str) -> Option<(&str, &str, usize, usize)> {
    let name = single(
        output
            .lines()
            .filter_map(|line| line.trim().strip_prefix("--- FAIL: ")),
    )?
    .split_whitespace()
    .next()?;
    let (path, number) = single(output.lines().filter_map(|line| {
        let (site, _) = line.trim().split_once(": ")?;
        let (file, line) = site.rsplit_once(':')?;
        file.ends_with("_test.go").then_some((file, line))
    }))?;
    Some((name, path, number.parse().ok()?, 1))
}

fn nextest_assertion(output: &str) -> Option<(&str, &str, usize, usize)> {
    let name = output
        .lines()
        .find_map(|line| nextest_label(line.trim(), "FAIL"))?;
    let thread = single(
        output
            .lines()
            .filter_map(|line| line.trim().strip_prefix("thread '")),
    )?;
    let (case, diagnostic) = thread.split_once('\'')?;
    if name.split_whitespace().next_back()? != case {
        return None;
    }
    let (_, site) = diagnostic.split_once("panicked at ")?;
    let (file, line, col) = location(site.strip_suffix(':')?)?;
    Some((name, file, line, col))
}

pub(super) fn assertion(
    root: &Path,
    runner: TestRunnerKind,
    output: &str,
    sources: &BTreeMap<String, String>,
) -> Option<CountedFailure> {
    let (name, raw, line, column) = match runner {
        NodeTest => node_assertion(output),
        Pytest => pytest_assertion(output),
        Vitest => vitest_assertion(output),
        GoTest => go_assertion(output),
        CargoNextest => nextest_assertion(output),
        CargoTest => None,
    }?;
    if name.trim().is_empty()
        || name.contains(anvil_core::REDACTED)
        || output
            .lines()
            .any(|line| result_name(runner, line.trim()).is_some_and(|(other, _)| name == other))
    {
        return None;
    }
    let normalized = match (runner, raw.strip_prefix("file://")) {
        (NodeTest, Some(encoded)) => node_file_url_path(encoded)?,
        _ => raw.replace('\\', "/"),
    };
    let file = normalized.as_str();
    #[cfg(windows)]
    let file = file
        .strip_prefix('/')
        .filter(|path| Path::new(path).is_absolute())
        .unwrap_or(file);
    let path = match runner {
        GoTest => single(
            sources
                .keys()
                .filter(|path| Path::new(path).ends_with(file)),
        )?
        .as_str(),
        NodeTest if Path::new(file).is_absolute() => {
            Path::new(file).strip_prefix(root).ok()?.to_str()?
        }
        _ => file,
    };
    // A diagnostic cannot nominate a file outside the inputs pinned before execution.
    sources.get(path)?;
    let bytes = read_test_source(root, path)?;
    let row = std::str::from_utf8(&bytes)
        .ok()?
        .lines()
        .nth(line.checked_sub(1)?)?;
    let (offset, _) = row.char_indices().nth(column.checked_sub(1)?)?;
    let assertion = &row[offset..];
    // Go and pytest report no column, so reject lines with multiple possible sites.
    let identifiable = match runner {
        CargoNextest => ["assert!", "assert_eq!", "assert_ne!"]
            .iter()
            .any(|prefix| assertion.starts_with(prefix)),
        GoTest => single(assertion.split('.').skip(1).filter(|call| {
            call.trim_start()
                .split_once('(')
                .is_some_and(|(method, _)| {
                    matches!(method.trim_end(), "Error" | "Errorf" | "Fatal" | "Fatalf")
                })
        }))
        .is_some(),
        Pytest => single(
            assertion
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .filter(|word| matches!(*word, "assert" | "AssertionError")),
        )
        .is_some(),
        _ => true,
    };
    if !identifiable {
        return None;
    }
    let digest = test_hasher(runner, output)?;
    Some(CountedFailure {
        test: digest(name),
        path: path.to_owned(),
        line,
        column,
        source_digest: sha256_hex(&bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tap_uses_the_assertion_site_even_in_a_helper() {
        let report = "not ok 1 - original\n  code: 'ERR_ASSERTION'\n  stack: |-\n    check (file:///tests/a.mjs:4:9)\n    TestContext.<anonymous> (file:///tests/a.mjs:6:3)";
        assert_eq!(
            node_assertion(report),
            Some(("original", "file:///tests/a.mjs", 4, 9))
        );
        for bare in ["file:///tests/a.mjs:5:3", "at file:///tests/a.mjs:5:3"] {
            let callback = report.replace("check (file:///tests/a.mjs:4:9)", bare);
            assert_eq!(
                node_assertion(&callback),
                Some(("original", "file:///tests/a.mjs", 5, 3))
            );
        }
        assert!(node_assertion(&report.replace("ERR_ASSERTION", "ERR_SETUP")).is_none());
    }

    #[test]
    fn node_file_urls_match_only_the_selected_source_after_one_decode() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("café + #literal%20");
        let selected = "left/probe.mjs";
        let source = "assert.ok(ready())";
        for folder in ["left", "right"] {
            std::fs::create_dir_all(root.join(folder))?;
            std::fs::write(root.join(folder).join("probe.mjs"), source)?;
        }
        let sources = BTreeMap::from([(selected.into(), sha256_hex(source.as_bytes()))]);
        let identify = |site: &str| {
            let report = format!(
                "not ok 1 - rows\n  code: 'ERR_ASSERTION'\n  stack: |-\n    TestContext.<anonymous> ({site}:1:1)"
            );
            assertion(&root, NodeTest, &report, &sources).map(|failure| failure.path)
        };
        let plain = root.join(selected).to_string_lossy().replace('\\', "/");
        const ESCAPES: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
            .add(b' ')
            .add(b'%')
            .add(b'#')
            .add(b'?');
        let encoded = percent_encoding::utf8_percent_encode(&plain, ESCAPES).to_string();
        let url = format!("file:///{}", encoded.trim_start_matches('/'));
        for frame in [selected, &plain, &url] {
            assert_eq!(identify(frame).as_deref(), Some(selected), "{frame}");
        }
        for frame in [
            encoded,
            url.replace("%2520", "%20"),
            url.replace("/left/", "/right/"),
            url.replace("/left/", "/left%2f"),
            url.replace("/left/", "/%2E/left/"),
            url.replace("file://", "file://example.test"),
            "file://left/probe.mjs".into(),
            "probe.mjs".into(),
        ] {
            assert_eq!(identify(&frame), None, "{frame}");
        }
        Ok(())
    }

    #[test]
    fn node_file_urls_reject_malformed_or_ambiguous_paths() {
        for path in [
            "host/probe.mjs",
            "//host/probe.mjs",
            "/a//probe.mjs",
            "/%/probe.mjs",
            "/%2/probe.mjs",
            "/%zz/probe.mjs",
            "/%FF/probe.mjs",
            "/%00/probe.mjs",
            "/%0A/probe.mjs",
            "/a%5Cprobe.mjs",
            "/a%2Fprobe.mjs",
            "/a/../probe.mjs",
            "/a probe.mjs",
            "/probe.mjs?query",
            "/probe.mjs#fragment",
        ] {
            assert_eq!(node_file_url_path(path), None, "{path}");
        }
    }

    #[test]
    fn vitest_must_identify_the_matcher_not_its_shared_caller() {
        let report = "FAIL tests/a.test.js > probe\nAssertionError: expected\n ❯ helper tests/a.test.js:4:9\n ❯ tests/a.test.js:8:5";
        assert_eq!(
            vitest_assertion(report),
            Some(("tests/a.test.js > probe", "tests/a.test.js", 4, 9))
        );
        assert!(vitest_assertion(&report.replace("helper tests/", "helper elsewhere/")).is_none());
    }

    #[test]
    fn compound_lines_without_columns_are_ambiguous() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("test_history.py");
        let report =
            "test_history.py:2: AssertionError\nFAILED test_history.py::probe - assert False";
        let parse = |source: &str| -> std::io::Result<_> {
            std::fs::write(&file, source)?;
            let sources =
                BTreeMap::from([("test_history.py".into(), sha256_hex(source.as_bytes()))]);
            Ok(assertion(dir.path(), Pytest, report, &sources))
        };
        assert!(parse("def probe():\n    assert\tx\n")?.is_some());
        assert!(parse("def probe():\n    assert x; assert\ty\n")?.is_none());
        Ok(())
    }

    #[test]
    fn go_pass_must_come_from_the_original_package() -> Result<(), String> {
        let command = super::super::parse_counted_test_command("go test ./...")?;
        let failure = "--- FAIL: TestRows (0.00s)\nFAIL\nFAIL\texample.test/left\t0.001s\nFAIL";
        let expected = test_hasher(GoTest, failure).ok_or("missing package")?("TestRows");
        let pass = "--- PASS: TestRows (0.00s)";
        let original = format!("{pass}\nPASS\nok  \texample.test/left\t0.002s");
        assert!(named_pass(&command, &original, &expected));
        for output in [
            pass.to_owned(),
            format!("ok  \texample.test/left\t0.001s\n{pass}\n=== RUN TestLogs"),
            original.replace("/left", "/right"),
            format!("ok  \texample.test/right\t0.001s\n{original}"),
            format!("--- SKIP: TestRows (0.00s)\n{original}"),
            format!("{pass}\n{original}"),
        ] {
            assert!(!named_pass(&command, &output, &expected), "{output}");
        }
        Ok(())
    }

    #[test]
    fn duplicate_or_skipped_names_cannot_establish_a_pass() -> Result<(), String> {
        use super::super::parse_counted_test_command;
        let expected = sha256_hex(b"original");
        for (command, pass, skip) in [
            (
                "node --test a.test.js",
                "✔ original (0.2ms)",
                "﹣ original (1ms) # SKIP",
            ),
            (
                "node --test a.test.js",
                "ok 1 - original",
                "ok 2 - original # SKIP",
            ),
            (
                "node --test a.test.js",
                "✔ original (0.2ms)",
                "﹣ original (1ms) # unavailable",
            ),
            (
                "node --test a.test.js",
                "✔ original (0.2ms)",
                "⚠ original (1ms) # unavailable",
            ),
            (
                "node --test a.test.js",
                "ok 1 - original",
                "not ok 2 - original # TODO unavailable",
            ),
            ("vitest run", "✓ original 1ms", "↓ original"),
        ] {
            let parsed = parse_counted_test_command(command)?;
            assert!(named_pass(&parsed, pass, &expected));
            for output in [
                skip.to_owned(),
                format!("{pass}\n{skip}"),
                format!("{pass}\n{pass}"),
            ] {
                assert!(!named_pass(&parsed, &output, &expected), "{output}");
            }
        }
        let nested = parse_counted_test_command("node --test a.test.js")?;
        assert!(!named_pass(
            &nested,
            "▶ group B\n  ✔ original (1ms)\n✔ group B (1ms)",
            &expected
        ));
        let two_files = parse_counted_test_command("node --test a.test.js b.test.js")?;
        assert!(!named_pass(&two_files, "✔ original (1ms)", &expected));
        Ok(())
    }
}
