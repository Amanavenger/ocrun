#![allow(unused_imports)]
use crate::*;
use ocrun_egress::gateway::Gateway;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const MODELS_STATE_FILE: &str = "models-overrides.json";
const CATALOG_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CatalogModel {
    pub(crate) id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reasoning: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tool_call: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cost_input: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cost_output: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cost_is_zero: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) context: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) output: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) model_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) enabled: Option<bool>,
    #[serde(default)]
    pub(crate) disabled: bool,
}

impl CatalogModel {
    pub(crate) fn is_free(&self) -> bool {
        let id = self.id.to_ascii_lowercase();
        id.ends_with(":free")
            || id.ends_with("-free")
            || id.ends_with("/free")
            || self.cost_is_zero == Some(true)
            || (self.cost_input == Some(0.0) && self.cost_output == Some(0.0))
    }

    pub(crate) fn is_enabled(&self) -> bool {
        !self.disabled && self.enabled != Some(false)
    }
}

pub(crate) struct CommandRoute {
    pub(crate) proxy: Option<String>,
    pub(crate) live_session: bool,
    _gateway: Option<Arc<Gateway>>,
    _managed_tunnel: Option<ManagedTunnel>,
}

pub(crate) fn command_route(base: &Path, config: &Config) -> Result<CommandRoute, String> {
    let status = live_status(&base.join("ctl.sock"), CTL_TIMEOUT)?;
    if let Some(port) = status
        .as_ref()
        .filter(|response| response["ok"].as_bool() == Some(true))
        .and_then(|response| response["port"].as_u64())
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
    {
        return Ok(CommandRoute {
            proxy: Some(format!("http://127.0.0.1:{port}")),
            live_session: true,
            _gateway: None,
            _managed_tunnel: None,
        });
    }

    if !config.routing {
        return Ok(CommandRoute {
            proxy: None,
            live_session: false,
            _gateway: None,
            _managed_tunnel: None,
        });
    }

    let managed_tunnel = start_ephemeral_tunnel_at(base, config)?;
    let mut gateway_config = config.clone();
    match managed_tunnel.as_ref() {
        Some(ManagedTunnel::Usque(process)) => gateway_config.usque_port = process.port,
        Some(ManagedTunnel::Ssh(process)) => gateway_config.ssh_port = process.port,
        Some(ManagedTunnel::Wireproxy(process)) => gateway_config.wireproxy_port = process.port,
        None => {}
    }
    let gateway = new_gateway(&gateway_config)?;
    Ok(CommandRoute {
        proxy: local_proxy(gateway.as_ref()),
        live_session: false,
        _gateway: gateway,
        _managed_tunnel: managed_tunnel,
    })
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FieldState {
    present: bool,
    #[serde(default)]
    value: Value,
}

impl FieldState {
    fn read(object: Option<&Map<String, Value>>, field: &str) -> Self {
        object
            .and_then(|object| object.get(field))
            .map(|value| Self {
                present: true,
                value: value.clone(),
            })
            .unwrap_or_default()
    }

    fn write(&self, object: &mut Map<String, Value>, field: &str) {
        if self.present {
            object.insert(field.to_owned(), self.value.clone());
        } else {
            object.remove(field);
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManagedField {
    original: FieldState,
    applied: FieldState,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManagedModel {
    existed: bool,
    fields: BTreeMap<String, ManagedField>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManagedOverrides {
    initialized: bool,
    providers_created: bool,
    provider_created: bool,
    models_created: bool,
    models: BTreeMap<String, ManagedModel>,
    #[serde(default)]
    by_provider: BTreeMap<String, ProviderManagedOverrides>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProviderManagedOverrides {
    providers_created: bool,
    provider_created: bool,
    models_created: bool,
    models: BTreeMap<String, ManagedModel>,
}

pub(crate) struct ModelsOptions {
    pub(crate) provider: String,
    pub(crate) all: bool,
    pub(crate) free: bool,
    pub(crate) refresh: bool,
    pub(crate) as_json: bool,
    pub(crate) action: Option<ModelsAction>,
}

pub(crate) fn models_command(
    base: &Path,
    config: &Config,
    options: ModelsOptions,
) -> Result<(), String> {
    let ModelsOptions {
        provider,
        all,
        free,
        refresh,
        as_json,
        action,
    } = options;
    let provider = provider.as_str();
    validate_provider(provider)?;
    if let Some(action) = &action {
        if all || free || refresh || as_json {
            return Err("list flags cannot be combined with a models management subcommand".into());
        }
        match action {
            ModelsAction::Reset => {
                reset_model_overrides(base, provider)?;
                println!("{provider} model overrides reset");
                return Ok(());
            }
            ModelsAction::HideProvider { provider } => {
                set_provider_hidden(base, provider, true)?;
                println!("provider {provider} hidden");
                return Ok(());
            }
            ModelsAction::ShowProvider { provider } => {
                set_provider_hidden(base, provider, false)?;
                println!("provider {provider} shown");
                return Ok(());
            }
            _ => {}
        }
    }

    let route = command_route(base, config)?;
    let catalog = catalog_models(
        base,
        provider,
        refresh,
        route.proxy.as_deref(),
        route.live_session,
    )?;
    let mut models = overlay_config_models(base, provider, catalog.clone())?;

    if let Some(action) = action {
        let message = apply_model_action(base, provider, action, &catalog)?;
        println!("{message}");
        return Ok(());
    }

    let show_free = free || (!all && matches!(provider, "opencode" | "kilo"));
    if show_free {
        models.retain(CatalogModel::is_free);
    }
    models.sort_by(|left, right| left.id.cmp(&right.id));
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&models).map_err(|error| error.to_string())?
        );
    } else {
        print_models_table(&models);
    }
    Ok(())
}

pub(crate) fn catalog_models(
    base: &Path,
    provider: &str,
    refresh: bool,
    proxy: Option<&str>,
    preserve_running_service: bool,
) -> Result<Vec<CatalogModel>, String> {
    let binary = resolve_opencode()?;
    let workdir = engine_dir(base, "data");
    fs::create_dir_all(&workdir)
        .map_err(|error| format!("could not create OpenCode data directory: {error}"))?;

    let service_preexisted = isolated_service_is_running(base);
    let _service_cleanup = ServiceCleanup {
        base: base.to_path_buf(),
        should_stop: !preserve_running_service && !service_preexisted,
    };

    if refresh {
        let model_cache = engine_dir(base, "cache").join("opencode/models.json");
        let _ = fs::remove_file(model_cache);
    }

    let args = ["models", "--standalone"];
    let catalog_output = run_opencode_command(&binary, base, &workdir, proxy, &args)?;
    let provider_prefix = format!("{provider}/");
    let mut models = parse_catalog_output(&catalog_output.text);
    models.retain(|model| model.id.starts_with(&provider_prefix));

    // OpenCode v2's models command only emits IDs. Its authenticated local API can
    // provide metadata when it is available, but catalog membership comes from the
    // standalone `models` output above.
    let need_metadata = models.iter().any(|model| {
        model.display_name.is_none()
            && model.reasoning.is_none()
            && model.tool_call.is_none()
            && model.context.is_none()
    });
    if need_metadata || models.is_empty() {
        let api = run_opencode_command(
            &binary,
            base,
            &workdir,
            proxy,
            &["api", "GET", "/api/model"],
        )?;
        if api.status_ok {
            let api_models = parse_model_api(provider, &api.text);
            merge_catalog_models(&mut models, api_models);
        }
    }

    let provider_prefix = format!("{provider}/");
    models.retain(|model| model.id.starts_with(&provider_prefix));
    models.sort_by(|left, right| left.id.cmp(&right.id));
    models.dedup_by(|left, right| left.id == right.id);
    if models.is_empty() {
        return Err(if catalog_output.timed_out {
            "OpenCode model catalog timed out".into()
        } else {
            format!(
                "OpenCode returned no {provider} models{}",
                if catalog_output.text.trim().is_empty() {
                    String::new()
                } else {
                    format!(": {}", catalog_output.text.trim())
                }
            )
        });
    }
    Ok(models)
}

fn run_opencode_command(
    binary: &Path,
    base: &Path,
    workdir: &Path,
    proxy: Option<&str>,
    args: &[&str],
) -> Result<CapturedProcess, String> {
    let mut command = Command::new(binary);
    command
        .args(args)
        .current_dir(workdir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    engine_env(&mut command, base)?;
    set_proxy_env(&mut command, proxy.map(str::to_owned));
    run_timed_output(&mut command, CATALOG_TIMEOUT)
}

fn isolated_service_is_running(base: &Path) -> bool {
    let state = engine_dir(base, "state").join("opencode");
    [state.join("service.json"), state.join("service-local.json")]
        .iter()
        .filter_map(|path| isolated_service_pid(path))
        .any(|pid| {
            process_name(&pid.to_string()).is_some_and(|name| is_isolated_engine_comm(&name))
        })
}

struct ServiceCleanup {
    base: PathBuf,
    should_stop: bool,
}

impl Drop for ServiceCleanup {
    fn drop(&mut self) {
        if self.should_stop {
            stop_isolated_engine(&self.base);
        }
    }
}

pub(crate) fn parse_catalog_output(text: &str) -> Vec<CatalogModel> {
    let lines: Vec<&str> = text.lines().collect();
    let mut models = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let Some(id) = parse_provider_model_id(lines[index]) else {
            index += 1;
            continue;
        };
        let mut model = CatalogModel {
            id,
            ..CatalogModel::default()
        };
        index += 1;
        while index < lines.len() && lines[index].trim().is_empty() {
            index += 1;
        }
        if index < lines.len() && lines[index].trim_start().starts_with('{') {
            let start = index;
            let mut block = String::new();
            let mut depth = 0i32;
            let mut in_string = false;
            let mut escaped = false;
            while index < lines.len() {
                let line = lines[index];
                block.push_str(line);
                block.push('\n');
                for character in line.chars() {
                    if in_string {
                        if escaped {
                            escaped = false;
                        } else if character == '\\' {
                            escaped = true;
                        } else if character == '"' {
                            in_string = false;
                        }
                    } else if character == '"' {
                        in_string = true;
                    } else if character == '{' {
                        depth += 1;
                    } else if character == '}' {
                        depth -= 1;
                    }
                }
                index += 1;
                if depth == 0 {
                    if let Ok(value) = serde_json::from_str::<Value>(&block) {
                        overlay_verbose_model(&mut model, &value);
                    }
                    break;
                }
            }
            if index == start {
                index += 1;
            }
        }
        models.push(model);
    }
    models
}

fn parse_provider_model_id(line: &str) -> Option<String> {
    let line = line.trim();
    let separator = line.find('/')?;
    if separator == 0 || separator + 1 == line.len() || line.chars().any(char::is_whitespace) {
        return None;
    }
    Some(line.to_owned())
}

fn overlay_verbose_model(model: &mut CatalogModel, value: &Value) {
    model.display_name = value["name"].as_str().map(str::to_owned);
    model.reasoning = value["reasoning"]
        .as_bool()
        .or_else(|| value["capabilities"]["reasoning"]["supported"].as_bool());
    model.tool_call = value["tool_call"].as_bool().or_else(|| {
        value["capabilities"]["tools"]
            .as_bool()
            .or_else(|| value["capabilities"]["tools"]["supported"].as_bool())
    });
    model.model_type = value["type"].as_str().map(str::to_owned);
    model.enabled = value["enabled"].as_bool();
    model.disabled = value["disabled"].as_bool().unwrap_or(false);
    model.context = value["limit"]["context"].as_u64();
    model.output = value["limit"]["output"].as_u64();
    read_cost(&value["cost"], model);
}

fn read_cost(cost: &Value, model: &mut CatalogModel) {
    let costs: Vec<&Value> = if let Some(array) = cost.as_array() {
        array.iter().collect()
    } else if cost.is_object() {
        vec![cost]
    } else {
        Vec::new()
    };
    if costs.is_empty() {
        return;
    }
    model.cost_input = costs.first().and_then(|value| value["input"].as_f64());
    model.cost_output = costs.first().and_then(|value| value["output"].as_f64());
    model.cost_is_zero = Some(costs.iter().all(|value| {
        value["input"].as_f64() == Some(0.0) && value["output"].as_f64() == Some(0.0)
    }));
}

pub(crate) fn parse_model_api(provider: &str, text: &str) -> Vec<CatalogModel> {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let data = value.get("data").unwrap_or(&value);
    let Some(entries) = data.as_array() else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|entry| entry["providerID"].as_str() == Some(provider))
        .filter_map(|entry| {
            let short_id = entry["modelID"].as_str().or_else(|| entry["id"].as_str())?;
            let prefix = format!("{provider}/");
            let id = if short_id.starts_with(&prefix) {
                short_id.to_owned()
            } else {
                format!("{prefix}{short_id}")
            };
            let mut model = CatalogModel {
                id,
                display_name: entry["name"].as_str().map(str::to_owned),
                model_type: entry["type"].as_str().map(str::to_owned),
                enabled: entry["enabled"].as_bool(),
                disabled: entry["disabled"].as_bool().unwrap_or(false),
                context: entry["limit"]["context"].as_u64(),
                output: entry["limit"]["output"].as_u64(),
                ..CatalogModel::default()
            };
            model.reasoning = entry["capabilities"]["reasoning"]
                .as_bool()
                .or_else(|| entry["capabilities"]["reasoning"]["supported"].as_bool())
                .or_else(|| entry["reasoning"].as_bool());
            model.tool_call = entry["capabilities"]["tools"]
                .as_bool()
                .or_else(|| entry["capabilities"]["tools"]["supported"].as_bool())
                .or_else(|| entry["tool_call"].as_bool());
            read_cost(&entry["cost"], &mut model);
            Some(model)
        })
        .collect()
}

fn merge_catalog_models(target: &mut [CatalogModel], incoming: Vec<CatalogModel>) {
    for model in incoming {
        if let Some(existing) = target.iter_mut().find(|candidate| candidate.id == model.id) {
            if model.display_name.is_some() {
                existing.display_name = model.display_name;
            }
            if model.reasoning.is_some() {
                existing.reasoning = model.reasoning;
            }
            if model.tool_call.is_some() {
                existing.tool_call = model.tool_call;
            }
            if model.cost_input.is_some() {
                existing.cost_input = model.cost_input;
                existing.cost_output = model.cost_output;
                existing.cost_is_zero = model.cost_is_zero;
            }
            if model.context.is_some() {
                existing.context = model.context;
            }
            if model.output.is_some() {
                existing.output = model.output;
            }
            if model.model_type.is_some() {
                existing.model_type = model.model_type;
            }
            if model.enabled.is_some() {
                existing.enabled = model.enabled;
            }
        }
    }
}

fn model_config_path(base: &Path) -> PathBuf {
    engine_dir(base, "config")
        .join("opencode")
        .join("opencode.jsonc")
}

fn models_state_path(base: &Path) -> PathBuf {
    base.join(MODELS_STATE_FILE)
}

fn load_jsonc_config(path: &Path) -> Result<Value, String> {
    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(json!({})),
        Err(error) => return Err(format!("could not read OpenCode config: {error}")),
    };
    let json = strip_jsonc(&contents)?;
    serde_json::from_str(&json)
        .map_err(|error| format!("OpenCode config is invalid JSONC: {error}"))
}

pub(crate) fn strip_jsonc(input: &str) -> Result<String, String> {
    let chars: Vec<char> = input.chars().collect();
    let mut uncommented = String::with_capacity(input.len());
    let mut index = 0;
    let mut in_string = false;
    let mut escaped = false;
    while index < chars.len() {
        let current = chars[index];
        if in_string {
            uncommented.push(current);
            if escaped {
                escaped = false;
            } else if current == '\\' {
                escaped = true;
            } else if current == '"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if current == '"' {
            in_string = true;
            uncommented.push(current);
            index += 1;
        } else if current == '/' && chars.get(index + 1) == Some(&'/') {
            index += 2;
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
        } else if current == '/' && chars.get(index + 1) == Some(&'*') {
            index += 2;
            let mut closed = false;
            while index + 1 < chars.len() {
                if chars[index] == '*' && chars[index + 1] == '/' {
                    index += 2;
                    closed = true;
                    break;
                }
                if chars[index] == '\n' {
                    uncommented.push('\n');
                }
                index += 1;
            }
            if !closed {
                return Err("OpenCode config has an unterminated block comment".into());
            }
        } else {
            uncommented.push(current);
            index += 1;
        }
    }

    let chars: Vec<char> = uncommented.chars().collect();
    let mut output = String::with_capacity(input.len());
    let mut in_string = false;
    let mut escaped = false;
    for (index, current) in chars.iter().copied().enumerate() {
        if in_string {
            output.push(current);
            if escaped {
                escaped = false;
            } else if current == '\\' {
                escaped = true;
            } else if current == '"' {
                in_string = false;
            }
        } else if current == '"' {
            in_string = true;
            output.push(current);
        } else if current == ',' {
            let next = chars[index + 1..]
                .iter()
                .copied()
                .find(|character| !character.is_whitespace());
            if !matches!(next, Some('}' | ']')) {
                output.push(current);
            }
        } else {
            output.push(current);
        }
    }
    Ok(output)
}

pub(crate) fn overlay_config_models(
    base: &Path,
    provider: &str,
    catalog: Vec<CatalogModel>,
) -> Result<Vec<CatalogModel>, String> {
    let root = load_jsonc_config(&model_config_path(base))?;
    let config_models = root["providers"][provider]["models"].as_object();
    let prefix = format!("{provider}/");
    let mut by_id = catalog
        .into_iter()
        .map(|model| (model.id.clone(), model))
        .collect::<BTreeMap<_, _>>();
    if let Some(config_models) = config_models {
        for (short_id, config_model) in config_models {
            let id = format!("{prefix}{short_id}");
            let model = by_id.entry(id.clone()).or_insert_with(|| CatalogModel {
                id,
                ..CatalogModel::default()
            });
            if let Some(name) = config_model["name"].as_str() {
                model.display_name = Some(name.to_owned());
            }
            if let Some(disabled) = config_model["disabled"].as_bool() {
                model.disabled = disabled;
            }
        }
    }
    Ok(by_id.into_values().collect())
}

pub(crate) fn apply_model_action(
    base: &Path,
    provider_name: &str,
    action: ModelsAction,
    catalog: &[CatalogModel],
) -> Result<String, String> {
    let path = model_config_path(base);
    let mut root = load_jsonc_config(&path)?;
    let root_object = root
        .as_object_mut()
        .ok_or("OpenCode config must contain a JSON object")?;
    let state_path = models_state_path(base);
    let mut state = load_managed_overrides(&state_path)?;
    let providers_existed = root_object.contains_key("providers");
    let providers = ensure_object(root_object, "providers")?;
    let provider_existed = providers.contains_key(provider_name);
    let provider_value = providers.get(provider_name);
    let models_existed = provider_value
        .and_then(Value::as_object)
        .is_some_and(|provider| provider.contains_key("models"));

    let mut providers = ensure_object(root_object, "providers")?;
    let mut provider = ensure_object(&mut providers, provider_name)?;
    let mut model_map = ensure_object(&mut provider, "models")?;
    let prefix = format!("{provider_name}/");
    let live_catalog = catalog
        .iter()
        .map(|model| model.id.clone())
        .collect::<BTreeSet<_>>();
    let known = live_catalog
        .iter()
        .cloned()
        .chain(model_map.keys().map(|model| format!("{prefix}{model}")))
        .collect::<BTreeSet<_>>();
    let changes = match action.clone() {
        ModelsAction::Keep { model_ids } => {
            let kept = resolve_model_ids(model_ids, provider_name, &live_catalog)?;
            live_catalog
                .iter()
                .map(|id| {
                    Ok((
                        model_key(provider_name, id)?,
                        "disabled".to_owned(),
                        (!kept.contains(id)).then_some(json!(true)),
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?
        }
        ModelsAction::Hide { model_ids } => resolve_model_ids(model_ids, provider_name, &known)?
            .into_iter()
            .map(|id| {
                Ok((
                    model_key(provider_name, &id)?,
                    "disabled".into(),
                    Some(json!(true)),
                ))
            })
            .collect::<Result<Vec<_>, String>>()?,
        ModelsAction::Show { model_ids } => resolve_model_ids(model_ids, provider_name, &known)?
            .into_iter()
            .map(|id| Ok((model_key(provider_name, &id)?, "disabled".into(), None)))
            .collect::<Result<Vec<_>, String>>()?,
        ModelsAction::Tag { model_id, label } => {
            let id = resolve_model_ids(vec![model_id], provider_name, &known)?
                .into_iter()
                .next()
                .ok_or("model ID is required")?;
            vec![(
                model_key(provider_name, &id)?,
                "name".into(),
                Some(json!(label)),
            )]
        }
        ModelsAction::Reset
        | ModelsAction::HideProvider { .. }
        | ModelsAction::ShowProvider { .. } => {
            unreachable!("reset and provider policies are handled before model catalog loading")
        }
    };

    let managed = state
        .by_provider
        .entry(provider_name.to_owned())
        .or_insert_with(|| ProviderManagedOverrides {
            providers_created: !providers_existed,
            provider_created: !provider_existed,
            models_created: !models_existed,
            models: BTreeMap::new(),
        });
    for (short_id, field, desired) in changes {
        let model_value = model_map
            .entry(short_id.clone())
            .or_insert_with(|| json!({}));
        let model_object = model_value.as_object_mut().ok_or_else(|| {
            format!("model config for {provider_name}/{short_id} must be an object")
        })?;
        let managed_model =
            managed
                .models
                .entry(short_id.clone())
                .or_insert_with(|| ManagedModel {
                    existed: !model_object.is_empty(),
                    fields: BTreeMap::new(),
                });
        let managed_field = managed_model
            .fields
            .entry(field.clone())
            .or_insert_with(|| ManagedField {
                original: FieldState::read(Some(model_object), &field),
                applied: FieldState::default(),
            });
        let desired_state = desired
            .map(|value| FieldState {
                present: true,
                value,
            })
            .unwrap_or_default();
        desired_state.write(model_object, &field);
        managed_field.applied = desired_state;
    }

    provider.insert("models".into(), Value::Object(model_map));
    providers.insert(provider_name.to_owned(), Value::Object(provider));
    root_object.insert("providers".into(), Value::Object(providers));
    set_private_dir(path.parent().ok_or("OpenCode config path has no parent")?);
    atomic_write(
        &state_path,
        serde_json::to_vec_pretty(&state).map_err(|error| error.to_string())?,
    )?;
    atomic_write(
        &path,
        serde_json::to_vec_pretty(&root).map_err(|error| error.to_string())?,
    )?;
    let action_name = match action {
        ModelsAction::Keep { .. } => "allowlist updated",
        ModelsAction::Hide { .. } => "models hidden",
        ModelsAction::Show { .. } => "models shown",
        ModelsAction::Tag { .. } => "model tag saved",
        _ => unreachable!(),
    };
    Ok(format!("{provider_name} {action_name}"))
}

fn validate_provider(provider: &str) -> Result<(), String> {
    if provider.is_empty() || provider.contains('/') || provider.chars().any(char::is_whitespace) {
        return Err(format!("invalid provider ID {provider:?}"));
    }
    Ok(())
}

fn resolve_model_ids(
    ids: Vec<String>,
    provider: &str,
    known: &BTreeSet<String>,
) -> Result<BTreeSet<String>, String> {
    let prefix = format!("{provider}/");
    ids.into_iter()
        .map(|id| {
            let id = id.trim();
            if known.contains(id) {
                return Ok(id.to_owned());
            }
            let prefixed = format!("{prefix}{id}");
            if known.contains(&prefixed) {
                return Ok(prefixed);
            }
            Err(format!("model {id:?} is not in the {provider} catalog"))
        })
        .collect()
}

fn model_key(provider: &str, id: &str) -> Result<String, String> {
    let prefix = format!("{provider}/");
    id.strip_prefix(&prefix)
        .filter(|model| !model.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("expected a {provider} model ID, got {id:?}"))
}

fn set_provider_hidden(base: &Path, provider: &str, hidden: bool) -> Result<(), String> {
    validate_provider(provider)?;
    let path = model_config_path(base);
    let mut root = load_jsonc_config(&path)?;
    let root_object = root
        .as_object_mut()
        .ok_or("OpenCode config must contain a JSON object")?;
    let mut policies = match root_object.get("policies") {
        Some(Value::Array(policies)) => policies.clone(),
        Some(_) => return Err("OpenCode config key \"policies\" must be an array".into()),
        None => Vec::new(),
    };
    let matches_policy = |policy: &Value| {
        policy["action"].as_str() == Some("provider.use")
            && policy["resource"].as_str() == Some(provider)
            && policy["effect"].as_str() == Some("deny")
    };
    if hidden {
        if !policies.iter().any(matches_policy) {
            policies.push(json!({"action":"provider.use","resource":provider,"effect":"deny"}));
        }
    } else {
        policies.retain(|policy| !matches_policy(policy));
    }
    root_object.insert("policies".into(), Value::Array(policies));
    set_private_dir(path.parent().ok_or("OpenCode config path has no parent")?);
    atomic_write(
        &path,
        serde_json::to_vec_pretty(&root).map_err(|error| error.to_string())?,
    )
}

fn ensure_object(object: &mut Map<String, Value>, key: &str) -> Result<Map<String, Value>, String> {
    let value = object.entry(key.to_owned()).or_insert_with(|| json!({}));
    value
        .as_object()
        .cloned()
        .ok_or_else(|| format!("OpenCode config key {key:?} must be an object"))
}

fn load_managed_overrides(path: &Path) -> Result<ManagedOverrides, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| format!("managed model overrides are invalid: {error}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(ManagedOverrides::default())
        }
        Err(error) => Err(format!("could not read managed model overrides: {error}")),
    }
}

fn reset_model_overrides(base: &Path, provider_name: &str) -> Result<(), String> {
    let state_path = models_state_path(base);
    let mut state = load_managed_overrides(&state_path)?;
    if !state_path.exists() {
        return Ok(());
    }
    let path = model_config_path(base);
    let mut root = load_jsonc_config(&path)?;
    let mut changed = false;
    if let Some(root_object) = root.as_object_mut() {
        let mut remove_root_providers = false;
        if let Some(providers) = root_object
            .get_mut("providers")
            .and_then(Value::as_object_mut)
        {
            if let Some(scope) = state.by_provider.remove(provider_name) {
                if let Some(provider) = providers
                    .get_mut(provider_name)
                    .and_then(Value::as_object_mut)
                {
                    changed |= restore_managed_models(provider, &scope.models);
                    if scope.models_created
                        && provider
                            .get("models")
                            .and_then(Value::as_object)
                            .is_some_and(Map::is_empty)
                    {
                        provider.remove("models");
                        changed = true;
                    }
                    if scope.provider_created && provider.is_empty() {
                        providers.remove(provider_name);
                        changed = true;
                    }
                }
                if scope.providers_created && providers.is_empty() {
                    remove_root_providers = true;
                }
            }

            if provider_name == "opencode" {
                if let Some(provider) = providers.get_mut("opencode").and_then(Value::as_object_mut)
                {
                    changed |= restore_managed_models(provider, &state.models);
                    if state.models_created
                        && provider
                            .get("models")
                            .and_then(Value::as_object)
                            .is_some_and(Map::is_empty)
                    {
                        provider.remove("models");
                        changed = true;
                    }
                    if state.provider_created && provider.is_empty() {
                        providers.remove("opencode");
                        changed = true;
                    }
                }
                if state.providers_created && providers.is_empty() {
                    remove_root_providers = true;
                }
                state.initialized = false;
                state.providers_created = false;
                state.provider_created = false;
                state.models_created = false;
                state.models.clear();
            }
        }
        if remove_root_providers {
            root_object.remove("providers");
            changed = true;
        }
    }
    if changed {
        atomic_write(
            &path,
            serde_json::to_vec_pretty(&root).map_err(|error| error.to_string())?,
        )?;
    }
    if state.by_provider.is_empty() && state.models.is_empty() && !state.initialized {
        fs::remove_file(&state_path)
            .map_err(|error| format!("could not remove managed model overrides: {error}"))?;
    } else {
        atomic_write(
            &state_path,
            serde_json::to_vec_pretty(&state).map_err(|error| error.to_string())?,
        )?;
    }
    Ok(())
}

fn restore_managed_models(
    provider: &mut Map<String, Value>,
    models: &BTreeMap<String, ManagedModel>,
) -> bool {
    let Some(model_map) = provider.get_mut("models").and_then(Value::as_object_mut) else {
        return false;
    };
    let mut changed = false;
    let mut remove_models = Vec::new();
    for (model_id, managed_model) in models {
        let Some(model_object) = model_map.get_mut(model_id).and_then(Value::as_object_mut) else {
            continue;
        };
        for (field, managed_field) in &managed_model.fields {
            if FieldState::read(Some(model_object), field) == managed_field.applied {
                managed_field.original.write(model_object, field);
                changed = true;
            }
        }
        if !managed_model.existed && model_object.is_empty() {
            remove_models.push(model_id.clone());
        }
    }
    for model_id in remove_models {
        model_map.remove(&model_id);
        changed = true;
    }
    changed
}

fn print_models_table(models: &[CatalogModel]) {
    let metadata_columns = model_metadata_columns(models);
    let mut headers = vec!["Model ID".to_owned(), "Display Name / Tag".to_owned()];
    headers.extend(metadata_columns.iter().map(|column| (*column).to_owned()));
    headers.push("Status".to_owned());
    let rows = models
        .iter()
        .map(|model| {
            let mut row = vec![
                model.id.clone(),
                model.display_name.clone().unwrap_or_else(|| "—".into()),
            ];
            row.extend(metadata_columns.iter().map(|column| match *column {
                "Reasoning" => bool_label(model.reasoning),
                "Tools" => bool_label(model.tool_call),
                "Context" => limit_label(model.context),
                "Output" => limit_label(model.output),
                _ => unreachable!("metadata column list is static"),
            }));
            row.push(if model.is_enabled() {
                "visible".into()
            } else {
                "hidden".into()
            });
            row
        })
        .collect::<Vec<_>>();
    let widths = (0..headers.len())
        .map(|column| {
            rows.iter()
                .map(|row| row[column].len())
                .chain([headers[column].len()])
                .max()
                .unwrap_or(0)
        })
        .collect::<Vec<_>>();
    print_row(&headers, &widths);
    print_row(
        &widths
            .iter()
            .map(|width| "-".repeat(*width))
            .collect::<Vec<_>>(),
        &widths,
    );
    for row in rows {
        print_row(&row, &widths);
    }
}

fn model_metadata_columns(models: &[CatalogModel]) -> Vec<&'static str> {
    [
        (
            "Reasoning",
            models.iter().any(|model| model.reasoning.is_some()),
        ),
        (
            "Tools",
            models.iter().any(|model| model.tool_call.is_some()),
        ),
        (
            "Context",
            models.iter().any(|model| model.context.is_some()),
        ),
        ("Output", models.iter().any(|model| model.output.is_some())),
    ]
    .into_iter()
    .filter_map(|(column, available)| available.then_some(column))
    .collect()
}

fn print_row(row: &[String], widths: &[usize]) {
    let line = row
        .iter()
        .zip(widths)
        .map(|(cell, width)| format!("{cell:<width$}"))
        .collect::<Vec<_>>()
        .join("  ");
    println!("{line}");
}

fn bool_label(value: Option<bool>) -> String {
    match value {
        Some(true) => "yes".into(),
        Some(false) => "no".into(),
        None => "?".into(),
    }
}

fn limit_label(value: Option<u64>) -> String {
    value.map_or_else(|| "?".into(), |value| value.to_string())
}

pub(crate) fn select_fallback_model<'a>(
    models: &'a [CatalogModel],
    current_model: &str,
) -> Option<&'a CatalogModel> {
    let current = if current_model.starts_with("opencode/") {
        current_model.to_owned()
    } else {
        format!("opencode/{current_model}")
    };
    let mut candidates = models
        .iter()
        .filter(|model| model.id != current)
        .filter(|model| model.is_enabled() && model.is_free())
        .filter(|model| {
            model
                .model_type
                .as_deref()
                .is_none_or(|kind| kind == "chat")
        })
        .filter(|model| !model.id.to_ascii_lowercase().contains("jev-"))
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        let left_score =
            u8::from(left.reasoning == Some(true)) + u8::from(left.tool_call == Some(true));
        let right_score =
            u8::from(right.reasoning == Some(true)) + u8::from(right.tool_call == Some(true));
        right_score
            .cmp(&left_score)
            .then_with(|| left.id.cmp(&right.id))
    });
    candidates.into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn model_child_uses_resolved_home_across_workdir_changes() {
        // Change cwd only in an isolated test process, before resolving the root there.
        const TEST: &str = "models::tests::model_child_uses_resolved_home_across_workdir_changes";
        if let Some(expected) = std::env::var_os("OCRUN_TEST_ROOT") {
            let base = base_dir().unwrap();
            assert_eq!(base, PathBuf::from(expected));
            ensure_dirs(&base).unwrap();
            let workdir = engine_dir(&base, "data");
            std::env::set_current_dir(&workdir).unwrap();
            assert_eq!(base_dir().unwrap(), base);
            assert_eq!(default_usque_config_path(), base.join("usque-config.json"));
            for json in ["{}", r#"{"usqueConfig":""}"#] {
                fs::write(config_path(&base), json).unwrap();
                assert_eq!(
                    usque_config_path(&load_config(&base).unwrap()),
                    base.join("usque-config.json")
                );
            }
            fs::write(config_path(&base), r#"{"usqueConfig":"custom/path.json"}"#).unwrap();
            assert_eq!(load_config(&base).unwrap().usque_config, "custom/path.json");
            let env = run_opencode_command(Path::new("/usr/bin/env"), &base, &workdir, None, &[])
                .unwrap();
            for (key, path) in [
                ("OCRUN_HOME", base.clone()),
                ("XDG_DATA_HOME", workdir),
                ("OCRUN_PROFILES_DIR", profiles_dir(&base)),
            ] {
                assert!(
                    env.text
                        .lines()
                        .any(|line| line == format!("{key}={}", path.display()))
                );
            }
            return;
        }
        let dir = std::env::temp_dir().join(format!("ocrun-root-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        for (root, expected) in [
            (Some("isolated"), "isolated"),
            (None, "home/.local/share/ocrun"),
        ] {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .current_dir(&dir)
                .args(["--exact", TEST])
                .env_remove("OCRUN_HOME")
                .env("HOME", "home")
                .env("OCRUN_TEST_ROOT", dir.join(expected));
            if let Some(root) = root {
                command.env("OCRUN_HOME", root);
            }
            let result = command.output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stdout)
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parses_verbose_catalog_ids_and_metadata() {
        let output = r#"opencode/free-chat
{
  "name": "Free Chat",
  "reasoning": true,
  "tool_call": true,
  "cost": { "input": 0, "output": 0 },
  "limit": { "context": 128000, "output": 8192 }
}
other/paid-chat
{
  "name": "Paid Chat"
}
"#;
        let models = parse_catalog_output(output)
            .into_iter()
            .filter(|model| model.id.starts_with("opencode/"))
            .collect::<Vec<_>>();
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "opencode/free-chat");
        assert_eq!(models[0].display_name.as_deref(), Some("Free Chat"));
        assert_eq!(models[0].reasoning, Some(true));
        assert_eq!(models[0].tool_call, Some(true));
        assert_eq!(models[0].context, Some(128000));
        assert!(models[0].is_free());
    }

    #[test]
    fn parses_live_v2_model_api_metadata_and_free_costs() {
        let body = r#"{"location":{"directory":"/tmp/project"},"data":[{"id":"free-chat","modelID":"free-chat","providerID":"opencode","type":"chat","name":"Free Chat","capabilities":{"reasoning":true,"tools":true},"cost":[{"input":0,"output":0}],"limit":{"context":64000,"output":4096},"enabled":true},{"id":"paid-chat","modelID":"paid-chat","providerID":"openai","type":"chat"}]}"#;
        let models = parse_model_api("opencode", body);
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "opencode/free-chat");
        assert_eq!(models[0].display_name.as_deref(), Some("Free Chat"));
        assert_eq!(models[0].reasoning, Some(true));
        assert_eq!(models[0].tool_call, Some(true));
        assert_eq!(models[0].context, Some(64000));
        assert!(models[0].is_free());
    }

    #[test]
    fn jsonc_comments_and_trailing_commas_parse_without_touching_strings() {
        let json = strip_jsonc(
            r#"{
  // comment
  "url": "https://example.invalid/a//b",
  "list": [1, 2,], /* block */
}"#,
        )
        .unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["url"], "https://example.invalid/a//b");
        assert_eq!(value["list"], json!([1, 2]));
    }

    #[test]
    fn fallback_selection_is_deterministic_and_skips_disabled_decision_and_current() {
        let models = vec![
            CatalogModel {
                id: "opencode/current-free".into(),
                model_type: Some("chat".into()),
                cost_is_zero: Some(true),
                ..CatalogModel::default()
            },
            CatalogModel {
                id: "opencode/jev-reasoner-free".into(),
                model_type: Some("decision".into()),
                cost_is_zero: Some(true),
                reasoning: Some(true),
                tool_call: Some(true),
                ..CatalogModel::default()
            },
            CatalogModel {
                id: "opencode/disabled-free".into(),
                cost_is_zero: Some(true),
                disabled: true,
                ..CatalogModel::default()
            },
            CatalogModel {
                id: "opencode/reasoner-free".into(),
                model_type: Some("chat".into()),
                cost_is_zero: Some(true),
                reasoning: Some(true),
                tool_call: Some(true),
                ..CatalogModel::default()
            },
            CatalogModel {
                id: "opencode/tool-free".into(),
                model_type: Some("chat".into()),
                cost_is_zero: Some(true),
                tool_call: Some(true),
                ..CatalogModel::default()
            },
        ];
        let selected = select_fallback_model(&models, "opencode/current-free").unwrap();
        assert_eq!(selected.id, "opencode/reasoner-free");
    }

    #[test]
    fn keep_hide_show_tag_reset_preserve_paid_provider_config() {
        let base = std::env::temp_dir().join(format!("ocmodels-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let path = model_config_path(&base);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            r#"{
  "$schema": "https://opencode.ai/config.json",
  "providers": {
    "anthropic": { "name": "Paid provider", "models": { "paid": { "name": "Keep me" } } },
    "opencode": { "models": { "one-free": { "name": "Original" } } }
  },
}"#,
        )
        .unwrap();
        let catalog = vec![
            CatalogModel {
                id: "opencode/one-free".into(),
                cost_is_zero: Some(true),
                ..CatalogModel::default()
            },
            CatalogModel {
                id: "opencode/two-free".into(),
                cost_is_zero: Some(true),
                ..CatalogModel::default()
            },
        ];

        apply_model_action(
            &base,
            "opencode",
            ModelsAction::Keep {
                model_ids: vec!["opencode/one-free".into()],
            },
            &catalog,
        )
        .unwrap();
        let kept = load_jsonc_config(&path).unwrap();
        assert!(kept["providers"]["opencode"]["models"]["two-free"]["disabled"] == true);
        assert!(
            kept["providers"]["opencode"]["models"]["one-free"]
                .get("disabled")
                .is_none()
        );
        assert_eq!(kept["providers"]["anthropic"]["name"], "Paid provider");

        apply_model_action(
            &base,
            "opencode",
            ModelsAction::Hide {
                model_ids: vec!["opencode/one-free".into()],
            },
            &catalog,
        )
        .unwrap();
        apply_model_action(
            &base,
            "opencode",
            ModelsAction::Show {
                model_ids: vec!["opencode/one-free".into()],
            },
            &catalog,
        )
        .unwrap();
        apply_model_action(
            &base,
            "opencode",
            ModelsAction::Tag {
                model_id: "opencode/one-free".into(),
                label: "[Curated] One".into(),
            },
            &catalog,
        )
        .unwrap();
        let tagged = load_jsonc_config(&path).unwrap();
        assert_eq!(
            tagged["providers"]["opencode"]["models"]["one-free"]["name"],
            "[Curated] One"
        );

        reset_model_overrides(&base, "opencode").unwrap();
        let reset = load_jsonc_config(&path).unwrap();
        assert_eq!(
            reset["providers"]["opencode"]["models"]["one-free"]["name"],
            "Original"
        );
        assert!(
            reset["providers"]["opencode"]["models"]["one-free"]
                .get("disabled")
                .is_none()
        );
        assert!(
            reset["providers"]["opencode"]["models"]["two-free"]
                .get("disabled")
                .is_none()
        );
        assert_eq!(
            reset["providers"]["anthropic"]["models"]["paid"]["name"],
            "Keep me"
        );
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn provider_catalog_parsing_keeps_provider_ids_and_cost_free_markers() {
        let output = "kilo/model-a:free\nkilo/model-b\nopencode/model-c";
        let models = parse_catalog_output(output)
            .into_iter()
            .filter(|model| model.id.starts_with("kilo/"))
            .collect::<Vec<_>>();
        assert_eq!(
            models
                .iter()
                .map(|model| model.id.as_str())
                .collect::<Vec<_>>(),
            ["kilo/model-a:free", "kilo/model-b"]
        );
        assert!(models[0].is_free());
        assert!(!models[1].is_free());

        let api = r#"{"data":[{"providerID":"kilo","modelID":"model-a","type":"chat","cost":[{"input":0,"output":0}]},{"providerID":"opencode","modelID":"model-b"}]}"#;
        let parsed = parse_model_api("kilo", api);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "kilo/model-a");
        assert!(parsed[0].is_free());
    }

    #[test]
    fn provider_model_actions_and_reset_are_isolated() {
        let base = std::env::temp_dir().join(format!("ocmulti-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let path = model_config_path(&base);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            r#"{
  "providers": {
    "opencode": { "models": { "oc-one": { "name": "OpenCode original" } } },
    "kilo": { "models": { "ki-one": { "name": "Kilo original" } } },
    "anthropic": { "models": { "paid": { "name": "Paid keep" } } }
  }
}"#,
        )
        .unwrap();
        let opencode = vec![CatalogModel {
            id: "opencode/oc-one".into(),
            ..CatalogModel::default()
        }];
        let kilo = vec![
            CatalogModel {
                id: "kilo/ki-one".into(),
                ..CatalogModel::default()
            },
            CatalogModel {
                id: "kilo/ki-two".into(),
                ..CatalogModel::default()
            },
        ];

        apply_model_action(
            &base,
            "opencode",
            ModelsAction::Tag {
                model_id: "oc-one".into(),
                label: "OC tag".into(),
            },
            &opencode,
        )
        .unwrap();
        apply_model_action(
            &base,
            "kilo",
            ModelsAction::Tag {
                model_id: "ki-one".into(),
                label: "Kilo tag".into(),
            },
            &kilo,
        )
        .unwrap();
        apply_model_action(
            &base,
            "kilo",
            ModelsAction::Keep {
                model_ids: vec!["ki-one".into()],
            },
            &kilo,
        )
        .unwrap();
        let after_keep = load_jsonc_config(&path).unwrap();
        assert_eq!(
            after_keep["providers"]["kilo"]["models"]["ki-two"]["disabled"],
            true
        );
        assert_eq!(
            after_keep["providers"]["opencode"]["models"]["oc-one"]["name"],
            "OC tag"
        );

        reset_model_overrides(&base, "kilo").unwrap();
        let after_kilo_reset = load_jsonc_config(&path).unwrap();
        assert_eq!(
            after_kilo_reset["providers"]["kilo"]["models"]["ki-one"]["name"],
            "Kilo original"
        );
        assert!(
            after_kilo_reset["providers"]["kilo"]["models"]["ki-two"]
                .get("disabled")
                .is_none()
        );
        assert_eq!(
            after_kilo_reset["providers"]["opencode"]["models"]["oc-one"]["name"],
            "OC tag"
        );

        apply_model_action(
            &base,
            "kilo",
            ModelsAction::Tag {
                model_id: "kilo/ki-one".into(),
                label: "Kilo retained".into(),
            },
            &kilo,
        )
        .unwrap();
        reset_model_overrides(&base, "opencode").unwrap();
        let after_opencode_reset = load_jsonc_config(&path).unwrap();
        assert_eq!(
            after_opencode_reset["providers"]["opencode"]["models"]["oc-one"]["name"],
            "OpenCode original"
        );
        assert_eq!(
            after_opencode_reset["providers"]["kilo"]["models"]["ki-one"]["name"],
            "Kilo retained"
        );
        assert_eq!(
            after_opencode_reset["providers"]["anthropic"]["models"]["paid"]["name"],
            "Paid keep"
        );
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn hide_show_provider_updates_only_matching_deny_policy() {
        let base = std::env::temp_dir().join(format!("ocpolicy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let path = model_config_path(&base);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            r#"{"providers":{"opencode":{"name":"keep"},"kilo":{"name":"also keep"}},"policies":[{"action":"provider.use","resource":"anthropic","effect":"deny"},{"action":"file.read","resource":"*","effect":"allow"}]}"#,
        ).unwrap();

        set_provider_hidden(&base, "kilo", true).unwrap();
        set_provider_hidden(&base, "kilo", true).unwrap();
        let hidden = load_jsonc_config(&path).unwrap();
        let policies = hidden["policies"].as_array().unwrap();
        assert_eq!(
            policies
                .iter()
                .filter(|policy| policy["resource"] == "kilo")
                .count(),
            1
        );
        assert_eq!(hidden["providers"]["opencode"]["name"], "keep");
        assert_eq!(hidden["providers"]["kilo"]["name"], "also keep");

        set_provider_hidden(&base, "kilo", false).unwrap();
        let shown = load_jsonc_config(&path).unwrap();
        let policies = shown["policies"].as_array().unwrap();
        assert_eq!(
            policies
                .iter()
                .filter(|policy| policy["resource"] == "kilo")
                .count(),
            0
        );
        assert_eq!(
            policies
                .iter()
                .filter(|policy| policy["resource"] == "anthropic")
                .count(),
            1
        );
        assert_eq!(
            policies
                .iter()
                .filter(|policy| policy["action"] == "file.read")
                .count(),
            1
        );
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn table_hides_metadata_columns_when_catalog_values_are_all_unknown() {
        let unknown = CatalogModel {
            id: "opencode/free-chat".into(),
            ..CatalogModel::default()
        };
        assert!(model_metadata_columns(std::slice::from_ref(&unknown)).is_empty());

        let partial = CatalogModel {
            reasoning: Some(true),
            ..unknown
        };
        assert_eq!(model_metadata_columns(&[partial]), vec!["Reasoning"]);
    }
}
