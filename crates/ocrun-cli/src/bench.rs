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
        text: "What exact value is printed? Respond with the output only.\n\nconst values = [4, 7];\nlet total = 0;\nfor (let i = 0; i <= values.length; i++) total += values[i];\nconsole.log(total);",
        grader: grade_bug_trace,
    },
    BenchPrompt {
        name: "Strict JSON",
        text: "Return exactly one JSON object, with no markdown or surrounding text. It must have exactly these keys and values: answer is the number 42, and valid is true.",
        grader: grade_strict_json,
    },
    BenchPrompt {
        name: "Logic",
        text: "All glips are norks. No norks are blens. Can any glip be a blen? Respond with exactly one word: YES or NO.",
        grader: grade_logic,
    },
];

#[derive(Clone, Copy)]
struct BenchPrompt {
    name: &'static str,
    text: &'static str,
    grader: fn(&str) -> u8,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BenchGrade {
    prompt: String,
    score: u8,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BenchResult {
    model: String,
    score: f64,
    latency_ms: u64,
    status: String,
    grades: Vec<BenchGrade>,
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
) -> Result<(), String> {
    if all_free && models.is_some() {
        return Err("--models cannot be combined with --all-free".into());
    }

    let route = command_route(base, config)?;
    let selected = match models {
        Some(models) => parse_requested_models(&models)?,
        None => {
            let mut catalog =
                catalog_models(base, false, route.proxy.as_deref(), route.live_session)?;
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
    let mut grades = Vec::with_capacity(BENCH_PROMPTS.len());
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
            .args(["run", "--standalone", "--model"])
            .arg(model)
            .arg(prompt.text)
            .current_dir(&workdir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        engine_env(&mut command, profile);
        set_proxy_env(&mut command, proxy.clone());

        let started = Instant::now();
        let outcome = run_timed_output(&mut command, timeout);
        elapsed += started.elapsed();
        attempted += 1;

        let (grade, run_status) = match outcome {
            Ok(process) => grade_process(prompt, process),
            Err(error) => (
                0,
                special_failure_status(classify(false, &error)).unwrap_or("Error"),
            ),
        };
        grades.push(BenchGrade {
            prompt: prompt.name.to_owned(),
            score: grade,
        });
        if run_status != "OK" {
            status = merge_status(status, run_status);
            if matches!(run_status, "QuotaLimited" | "IpBlocked") {
                break;
            }
        }
    }

    let total_score = grades
        .iter()
        .map(|grade| u32::from(grade.score))
        .sum::<u32>();
    let score = f64::from(total_score) / BENCH_PROMPTS.len() as f64;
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
        grades,
    })
}

fn grade_process(prompt: BenchPrompt, process: CapturedProcess) -> (u8, &'static str) {
    let classification = classify(process.status_ok, &process.text);
    if let Some(status) = special_failure_status(classification) {
        return (0, status);
    }
    if process.timed_out {
        return (0, "Timeout");
    }
    if !process.status_ok || classification == Usage::NonIpRefusal {
        return (0, "Error");
    }
    ((prompt.grader)(&process.text), "OK")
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
    println!(
        "{:<model_width$}  {:>7}  {:>12}  Status",
        "Model", "Score", "Latency(ms)"
    );
    println!(
        "{:-<model_width$}  {:-<7}  {:-<12}  {:-<12}",
        "", "", "", ""
    );
    for result in results {
        println!(
            "{:<model_width$}  {:>6.1}%  {:>12}  {}",
            result.model, result.score, result.latency_ms, result.status
        );
    }
}

fn grade_bug_trace(output: &str) -> u8 {
    if output.trim().eq_ignore_ascii_case("nan") {
        100
    } else {
        0
    }
}

fn grade_strict_json(output: &str) -> u8 {
    let Ok(value) = serde_json::from_str::<Value>(output.trim()) else {
        return 0;
    };
    let Some(object) = value.as_object() else {
        return 30;
    };
    let mut score = 30;
    if object.len() == 2 && object.contains_key("answer") && object.contains_key("valid") {
        score += 20;
    }
    if object.get("answer") == Some(&json!(42)) {
        score += 25;
    }
    if object.get("valid") == Some(&Value::Bool(true)) {
        score += 25;
    }
    score
}

fn grade_logic(output: &str) -> u8 {
    let answer = output
        .trim()
        .trim_matches(|character: char| !character.is_ascii_alphanumeric());
    if answer.eq_ignore_ascii_case("no") {
        100
    } else {
        0
    }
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
            grades: Vec::new(),
        }
    }

    #[test]
    fn bug_trace_grader_requires_the_exact_traced_stdout() {
        assert_eq!(grade_bug_trace("NaN"), 100);
        assert_eq!(grade_bug_trace(" NaN\n"), 100);
        assert_eq!(grade_bug_trace("NaN due to an off-by-one bug"), 0);
        assert_eq!(grade_bug_trace("11"), 0);
    }

    #[test]
    fn strict_json_grader_requires_unwrapped_json_and_expected_fields() {
        assert_eq!(grade_strict_json("{\"answer\":42,\"valid\":true}"), 100);
        assert_eq!(
            grade_strict_json("```json\n{\"answer\":42,\"valid\":true}\n```"),
            0
        );
        assert_eq!(grade_strict_json("{\"answer\":41,\"valid\":true}"), 75);
    }

    #[test]
    fn logic_grader_accepts_only_the_expected_single_word() {
        assert_eq!(grade_logic("NO"), 100);
        assert_eq!(grade_logic("No."), 100);
        assert_eq!(grade_logic("No, because glips are norks."), 0);
        assert_eq!(grade_logic("YES"), 0);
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
