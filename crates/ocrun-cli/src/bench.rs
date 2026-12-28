use crate::*;
use serde::Serialize;
use serde_json::{Value, json};

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const BENCH_TIMEOUT_MIN_SECS: u64 = 1;
const BENCH_TIMEOUT_MAX_SECS: u64 = 300;
const BENCH_PROMPTS: [BenchPrompt; 3] = [
    BenchPrompt {
        name: "Bug/trace",
        text: "What exact value is printed? Reply with only the final stdout line.\n\nconst values = [1, 2, 3];\nconst alias = values;\nvalues.splice(1, 1, values.pop() + alias[0]);\nconsole.log(values.join(\",\"));",
        grader: grade_bug_trace,
    },
    BenchPrompt {
        name: "Strict JSON",
        text: "Transform these records: [{\"name\":\"pear\",\"qty\":2,\"active\":true},{\"name\":\"plum\",\"qty\":5,\"active\":false},{\"name\":\"fig\",\"qty\":3,\"active\":true}]. Return only a JSON object with exactly these five keys: activeNames (active names in input order), totalQty (sum of all qty), activeCount (number of active records), hasInactive (boolean), summary (object with firstActive and maxQty, where maxQty is the largest qty in all records). Do not include markdown.",
        grader: grade_strict_json,
    },
    BenchPrompt {
        name: "Logic",
        text: "A circular queue has capacity 5 and slots indexed 0 through 4. Its slots are [C, empty, empty, A, B], head=3, length=3, so its logical contents are A,B,C. Dequeue twice, then enqueue D and E. Dequeue advances head modulo 5; enqueue writes at (head + length) modulo 5. What are the final logical contents and final head index? Reply with exactly CONTENTS|HEAD, for example X,Y|2.",
        grader: grade_logic,
    },
];

#[derive(Clone, Copy)]
struct BenchPrompt {
    name: &'static str,
    text: &'static str,
    grader: fn(&str) -> bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BenchCheck {
    prompt: String,
    passed: bool,
    response: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BenchResult {
    model: String,
    score: f64,
    latency_ms: u64,
    status: String,
    checks: Vec<BenchCheck>,
}

struct BenchTempDir(PathBuf);

impl Drop for BenchTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn bench_command(
    base: &Path,
    config: &Config,
    models: Option<String>,
    all_free: bool,
    timeout_secs: u64,
    as_json: bool,
    verbose: bool,
) -> Result<(), String> {
    if all_free && models.is_some() {
        return Err("--models cannot be combined with --all-free".into());
    }

    let route = command_route(base, config)?;
    let selected = match models {
        Some(models) => parse_requested_models(&models)?,
        None => {
            let mut catalog = catalog_models(
                base,
                "opencode",
                false,
                route.proxy.as_deref(),
                route.live_session,
            )?;
            catalog.retain(|model| model.is_enabled() && model.is_free());
            catalog.sort_by(|left, right| left.id.cmp(&right.id));
            catalog.dedup_by(|left, right| left.id == right.id);

            if all_free {
                catalog.into_iter().map(|model| model.id).collect()
            } else {
                let default = catalog
                    .iter()
                    .find(|model| model.id == config.probe_model)
                    .or_else(|| catalog.first())
                    .ok_or_else(|| "the OpenCode catalog has no enabled free models".to_owned())?;
                vec![default.id.clone()]
            }
        }
    };
    if selected.is_empty() {
        return Err("no models were selected for benchmarking".into());
    }

    let binary = resolve_opencode()?;
    let temp = create_bench_temp_dir()?;
    let profile = temp.0.join("profile");
    fs::create_dir_all(&profile)
        .map_err(|error| format!("could not create benchmark profile: {error}"))?;
    set_private_dir(&profile);
    for name in ["config", "data", "state", "cache"] {
        let path = engine_dir(&profile, name);
        fs::create_dir_all(&path)
            .map_err(|error| format!("could not create benchmark profile: {error}"))?;
        set_private_dir(&path);
    }

    let timeout =
        Duration::from_secs(timeout_secs.clamp(BENCH_TIMEOUT_MIN_SECS, BENCH_TIMEOUT_MAX_SECS));
    let mut run_index = 0u64;
    let mut results = Vec::with_capacity(selected.len());
    for model in selected {
        results.push(bench_model(
            &binary,
            &profile,
            &temp.0,
            &model,
            route.proxy.clone(),
            timeout,
            &mut run_index,
        )?);
    }
    rank_results(&mut results);

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&results).map_err(|error| error.to_string())?
        );
    } else {
        print_results_table(&results);
        if verbose {
            print_check_responses(&results);
        }
    }
    Ok(())
}

fn parse_requested_models(models: &str) -> Result<Vec<String>, String> {
    let mut parsed = Vec::new();
    for model in models.split(|character: char| character == ',' || character.is_whitespace()) {
        let model = model.trim();
        if !model.is_empty() && !parsed.iter().any(|existing| existing == model) {
            parsed.push(model.to_owned());
        }
    }
    if parsed.is_empty() {
        return Err("--models must contain at least one model ID".into());
    }
    Ok(parsed)
}

fn bench_model(
    binary: &Path,
    profile: &Path,
    temp_root: &Path,
    model: &str,
    proxy: Option<String>,
    timeout: Duration,
    run_index: &mut u64,
) -> Result<BenchResult, String> {
    let mut checks = Vec::with_capacity(BENCH_PROMPTS.len());
    let mut status = "OK";
    let mut elapsed = Duration::ZERO;
    let mut attempted = 0u32;

    for prompt in BENCH_PROMPTS {
        let workdir = temp_root.join(format!("work-{}", *run_index));
        *run_index = run_index.saturating_add(1);
        fs::create_dir(&workdir)
            .map_err(|error| format!("could not create benchmark work directory: {error}"))?;
        set_private_dir(&workdir);

        let mut command = Command::new(binary);
        command
            .args(["run", "--standalone", "--format", "json", "--model"])
            .arg(model)
            .arg(prompt.text)
            .current_dir(&workdir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        engine_env(&mut command, profile)?;
        set_proxy_env(&mut command, proxy.clone());

        let started = Instant::now();
        let outcome = run_timed_output(&mut command, timeout);
        elapsed += started.elapsed();
        attempted += 1;

        let (passed, response, run_status) = match outcome {
            Ok(process) => grade_process(prompt, process),
            Err(error) => (
                false,
                error.clone(),
                special_failure_status(classify(false, &error)).unwrap_or("Error"),
            ),
        };
        checks.push(BenchCheck {
            prompt: prompt.name.to_owned(),
            passed,
            response: truncate_snippet(&response),
        });
        if run_status != "OK" {
            status = merge_status(status, run_status);
            if matches!(run_status, "QuotaLimited" | "IpBlocked") {
                break;
            }
        }
    }

    let passed_count = checks.iter().filter(|check| check.passed).count();
    let score = 100.0 * passed_count as f64 / BENCH_PROMPTS.len() as f64;
    let latency_ms = if attempted == 0 {
        0
    } else {
        u64::try_from(elapsed.as_millis() / u128::from(attempted)).unwrap_or(u64::MAX)
    };
    Ok(BenchResult {
        model: model.to_owned(),
        score,
        latency_ms,
        status: status.to_owned(),
        checks,
    })
}

fn grade_process(prompt: BenchPrompt, process: CapturedProcess) -> (bool, String, &'static str) {
    let classification = classify(process.status_ok, &process.text);
    let response = extract_assistant_text(&process.text);
    if let Some(status) = special_failure_status(classification) {
        return (false, response, status);
    }
    if process.timed_out {
        return (false, response, "Timeout");
    }
    if !process.status_ok || classification == Usage::NonIpRefusal {
        return (false, response, "Error");
    }
    ((prompt.grader)(&response), response, "OK")
}

fn special_failure_status(usage: Usage) -> Option<&'static str> {
    match usage {
        Usage::QuotaLimited => Some("QuotaLimited"),
        Usage::IpBlocked => Some("IpBlocked"),
        Usage::Works | Usage::NonIpRefusal | Usage::Unverified => None,
    }
}

fn merge_status(current: &str, next: &str) -> &'static str {
    match (current, next) {
        (_, "QuotaLimited") => "QuotaLimited",
        (_, "IpBlocked") if current != "QuotaLimited" => "IpBlocked",
        (_, "Timeout") if !matches!(current, "QuotaLimited" | "IpBlocked") => "Timeout",
        (_, "Error") if current == "OK" => "Error",
        _ => match current {
            "QuotaLimited" => "QuotaLimited",
            "IpBlocked" => "IpBlocked",
            "Timeout" => "Timeout",
            "Error" => "Error",
            _ => "OK",
        },
    }
}

fn create_bench_temp_dir() -> Result<BenchTempDir, String> {
    static BENCH_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let temp_root = std::env::temp_dir();
    for _ in 0..100 {
        let sequence = BENCH_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = temp_root.join(format!("ocrun-bench-{}-{sequence}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => {
                set_private_dir(&path);
                return Ok(BenchTempDir(path));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "could not create benchmark temp directory: {error}"
                ));
            }
        }
    }
    Err("could not allocate a unique benchmark temp directory".into())
}

fn rank_results(results: &mut [BenchResult]) {
    results.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.latency_ms.cmp(&right.latency_ms))
            .then_with(|| left.model.cmp(&right.model))
    });
}

fn print_results_table(results: &[BenchResult]) {
    let model_width = results
        .iter()
        .map(|result| result.model.len())
        .max()
        .unwrap_or(5)
        .max("Model".len());
    let checks_width = "Checks".len().max(18);
    println!(
        "{:<model_width$}  {:>7}  {:<checks_width$}  {:>12}  Status",
        "Model", "Score", "Checks", "Latency(ms)"
    );
    println!(
        "{:-<model_width$}  {:-<7}  {:-<checks_width$}  {:-<12}  {:-<12}",
        "", "", "", "", ""
    );
    for result in results {
        println!(
            "{:<model_width$}  {:>6.1}%  {:<checks_width$}  {:>12}  {}",
            result.model,
            result.score,
            checks_label(&result.checks),
            result.latency_ms,
            result.status
        );
    }
}

fn checks_label(checks: &[BenchCheck]) -> String {
    let passed = checks.iter().filter(|check| check.passed).count();
    let marks = BENCH_PROMPTS
        .iter()
        .map(|prompt| {
            checks
                .iter()
                .find(|check| check.prompt == prompt.name)
                .map_or("–", |check| if check.passed { "P" } else { "F" })
        })
        .collect::<Vec<_>>()
        .join("/");
    format!("{passed}/{} ({marks})", BENCH_PROMPTS.len())
}

fn print_check_responses(results: &[BenchResult]) {
    for result in results {
        println!("{}", result.model);
        for check in &result.checks {
            println!(
                "  {}: {}",
                check.prompt,
                check.response.replace('\n', "\\n")
            );
        }
    }
}

fn truncate_snippet(text: &str) -> String {
    let mut snippet = text.chars().take(160).collect::<String>();
    if text.chars().count() > 160 {
        snippet.push('…');
    }
    snippet
}

fn extract_assistant_text(output: &str) -> String {
    let clean = strip_ansi(output);
    let mut saw_json_events = false;
    let mut current_message = None::<String>;
    let mut response = String::new();

    for line in clean.lines() {
        let Ok(event) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(event_type) = event["type"].as_str() else {
            continue;
        };
        saw_json_events = true;
        if event_type != "text" {
            continue;
        }
        let role = event["role"]
            .as_str()
            .or_else(|| event["message"]["role"].as_str());
        if role.is_some_and(|role| role != "assistant") {
            continue;
        }
        let part = &event["part"];
        if part["type"].as_str().is_some_and(|kind| kind != "text") {
            continue;
        }
        let Some(text) = part["text"].as_str().or_else(|| event["text"].as_str()) else {
            continue;
        };
        let message_id = event["messageID"]
            .as_str()
            .or_else(|| part["messageID"].as_str())
            .unwrap_or_default()
            .to_owned();
        if current_message.as_deref() != Some(message_id.as_str()) {
            response.clear();
            current_message = Some(message_id);
        }
        response.push_str(text);
    }

    if saw_json_events {
        strip_ansi(&response).trim().to_owned()
    } else {
        strip_plain_cli_chrome(&clean)
    }
}

pub(crate) fn strip_ansi(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(character) = chars.next() {
        if character != '\u{1b}' {
            output.push(character);
            continue;
        }
        match chars.next() {
            Some('[') => {
                for code in chars.by_ref() {
                    if ('@'..='~').contains(&code) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(code) = chars.next() {
                    if code == '\u{7}' {
                        break;
                    }
                    if code == '\u{1b}' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            Some(_) | None => {}
        }
    }
    output
}

fn strip_plain_cli_chrome(output: &str) -> String {
    output
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.starts_with("Session ID:")
                && !line.starts_with("Model:")
                && !line.starts_with("To continue, run")
        })
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_owned()
}

fn strip_code_fence(output: &str) -> String {
    let trimmed = output.trim();
    if let Some(body) = trimmed.strip_prefix("```")
        && let Some((_, body)) = body.split_once('\n')
        && let Some(body) = body.trim_end().strip_suffix("```")
    {
        return body.trim().to_owned();
    }
    trimmed.trim_matches('`').trim().to_owned()
}

fn final_answer_line(output: &str) -> String {
    let body = strip_code_fence(&strip_ansi(output));
    body.lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or_default()
        .trim_matches('`')
        .trim()
        .to_owned()
}

pub(crate) fn grade_bug_trace(output: &str) -> bool {
    final_answer_line(output).eq_ignore_ascii_case("1,4")
}

pub(crate) fn grade_strict_json(output: &str) -> bool {
    let body = strip_code_fence(&strip_ansi(output));
    let Ok(value) = serde_json::from_str::<Value>(body.trim()) else {
        return false;
    };
    let Some(object) = value.as_object() else {
        return false;
    };
    let Some(summary) = object.get("summary").and_then(Value::as_object) else {
        return false;
    };
    object.len() == 5
        && object.get("activeNames") == Some(&json!(["pear", "fig"]))
        && object.get("totalQty") == Some(&json!(10))
        && object.get("activeCount") == Some(&json!(2))
        && object.get("hasInactive") == Some(&Value::Bool(true))
        && summary.len() == 2
        && summary.get("firstActive") == Some(&json!("pear"))
        && summary.get("maxQty") == Some(&json!(5))
}

pub(crate) fn grade_logic(output: &str) -> bool {
    let normalized = final_answer_line(output)
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect::<String>();
    normalized
        .trim_end_matches(['.', '?', '!'])
        .eq_ignore_ascii_case("C,D,E|0")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(model: &str, score: f64, latency_ms: u64) -> BenchResult {
        BenchResult {
            model: model.into(),
            score,
            latency_ms,
            status: "OK".into(),
            checks: Vec::new(),
        }
    }

    #[test]
    fn bug_trace_grader_accepts_only_the_final_expected_output_line() {
        assert!(grade_bug_trace("1,4"));
        assert!(grade_bug_trace(" ```text\n1,4\n``` "));
        assert!(grade_bug_trace("`1,4`"));
        assert!(!grade_bug_trace("1,5"));
        assert!(!grade_bug_trace("The output is 1,4"));
    }

    #[test]
    fn strict_json_grader_accepts_raw_or_fenced_exact_schema() {
        let expected = r#"{"activeNames":["pear","fig"],"totalQty":10,"activeCount":2,"hasInactive":true,"summary":{"firstActive":"pear","maxQty":5}}"#;
        assert!(grade_strict_json(expected));
        assert!(grade_strict_json(&format!("```json\n{expected}\n```")));
        assert!(!grade_strict_json(&expected.replace("10", "9")));
        assert!(!grade_strict_json(
            r#"{"activeNames":["pear","fig"],"totalQty":10,"activeCount":2,"hasInactive":true,"summary":{"firstActive":"pear","maxQty":5},"extra":0}"#
        ));
        assert!(!grade_strict_json(
            r#"{"activeNames":["pear","fig"],"totalQty":10,"activeCount":2,"hasInactive":true,"summary":{"firstActive":"pear"}}"#
        ));
        assert!(!grade_strict_json("not json"));
    }

    #[test]
    fn logic_grader_normalizes_the_final_answer_line() {
        assert!(grade_logic("C,D,E|0"));
        assert!(grade_logic("Reasoning omitted\n  c, d, e | 0.  "));
        assert!(!grade_logic("C,D,E|1"));
        assert!(!grade_logic("C,D|0"));
    }

    #[test]
    fn captured_json_events_extract_only_final_assistant_text_and_strip_ansi() {
        let captured = r#"{"type":"step_start","messageID":"intermediate"}
{"type":"reasoning","part":{"type":"reasoning","text":"ignore this"}}
{"type":"text","messageID":"intermediate","part":{"type":"text","text":"wrong"}}
{"type":"step_start","messageID":"final"}
{"type":"text","messageID":"final","part":{"type":"text","text":"\u001b[32m1,"}}
{"type":"text","messageID":"final","part":{"type":"text","text":"4\u001b[0m"}}
{"type":"tool","part":{"type":"tool","text":"ignore this too"}}
{"type":"step_finish","reason":"stop"}"#;
        let answer = extract_assistant_text(captured);
        assert_eq!(answer, "1,4");
        assert!(grade_bug_trace(&answer));
    }

    #[test]
    fn plain_captured_output_strips_ansi_and_known_cli_chrome() {
        let captured =
            "Session ID: hidden\n\u{1b}[32mC, D, E | 0.\u{1b}[0m\nTo continue, run something";
        assert_eq!(extract_assistant_text(captured), "C, D, E | 0.");
        assert!(grade_logic(&extract_assistant_text(captured)));
    }

    #[test]
    fn json_result_contains_check_pass_and_response_snippet() {
        let result = BenchResult {
            model: "opencode/example".into(),
            score: 100.0,
            latency_ms: 12,
            status: "OK".into(),
            checks: vec![BenchCheck {
                prompt: "Bug/trace".into(),
                passed: true,
                response: "1,4".into(),
            }],
        };
        let value = serde_json::to_value(result).unwrap();
        assert_eq!(value["checks"][0]["passed"], true);
        assert_eq!(value["checks"][0]["response"], "1,4");
    }

    #[test]
    fn results_rank_by_score_then_latency() {
        let mut results = vec![
            result("slow-tie", 80.0, 900),
            result("lower-score", 70.0, 1),
            result("fast-tie", 80.0, 300),
        ];
        rank_results(&mut results);
        assert_eq!(
            results
                .iter()
                .map(|result| result.model.as_str())
                .collect::<Vec<_>>(),
            ["fast-tie", "slow-tie", "lower-score"]
        );
    }
}
