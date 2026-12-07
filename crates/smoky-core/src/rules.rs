//! Правила детектирования. По умолчанию встроены из `rules/default.toml`;
//! в портативной сборке рядом с exe можно положить свой `rules.toml`.

use regex::Regex;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;

/// Встроенные правила (перенесены из IRScout `Config.ps1`).
pub const DEFAULT_RULES: &str = include_str!("../../../rules/default.toml");

#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    #[error("не удалось прочитать {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("ошибка в правилах: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("неверное регулярное выражение `{pattern}`: {source}")]
    Regex {
        pattern: String,
        source: regex::Error,
    },
    #[error("правило MITRE {id}: неизвестное условие `{cond}`")]
    UnknownCondition { id: String, cond: String },
}

/// Условия, которые умеет вычислять анализатор процессов.
pub const MITRE_CONDITIONS: &[&str] = &[
    "is_powershell",
    "is_cmd",
    "has_suspicious_args",
    "has_external_conn",
    "has_autorun",
    "has_cred_access",
    "has_new_task",
    "has_susp_service",
    "has_proxy_exec",
    "has_injection_api",
    "has_sec_disabled",
    "has_high_entropy",
    "is_masquerading",
    "is_unsigned",
    "is_lolbin",
    "is_tunnel_tool",
];

// ---------- сырой вид файла ----------

#[derive(Debug, Deserialize)]
struct RawRules {
    processes: RawProcesses,
    patterns: RawPatterns,
    network: RawNetwork,
    persistence: RawPersistence,
    defense: RawDefense,
    events: RawEvents,
    #[serde(default)]
    mitre: Vec<MitreRule>,
    /// Нет в своём `rules.toml` — берём из встроенных правил.
    #[serde(default)]
    fim: Option<FimRules>,
}

/// Контроль целостности файлов: какие файлы хэшировать при каждом триаже.
/// Пути могут содержать переменные окружения (`%SystemRoot%`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct FimRules {
    /// Отдельные файлы.
    #[serde(default)]
    pub files: Vec<String>,
    /// Папки без рекурсии: `папка\*.sys` — только с этим расширением,
    /// `папка\*` — все файлы.
    #[serde(default)]
    pub folders: Vec<String>,
    /// Специальные возможности (sethc.exe и т.п.): подмена — классический
    /// бэкдор на экране входа (T1546.008).
    #[serde(default)]
    pub accessibility: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawProcesses {
    system: Vec<String>,
    known_bad: Vec<String>,
    tunneling: Vec<String>,
    lolbins: Vec<String>,
    high_risk_lolbins: Vec<String>,
    prefetch_watch: Vec<String>,
    system_sounding: Vec<String>,
    #[serde(default)]
    user_whitelist: Vec<String>,
    risky_parents: Vec<String>,
    #[serde(default)]
    trusted_launchers: Vec<String>,
    trusted_signers: Vec<String>,
    #[serde(default)]
    suspicious_args: Vec<RawArgRule>,
}

#[derive(Debug, Deserialize)]
struct RawArgRule {
    pattern: String,
    reason: String,
    points: u32,
}

#[derive(Debug, Deserialize)]
struct RawPatterns {
    injection_api: String,
    cred_access: String,
    security_disabling: String,
    proxy_exec_target: String,
    powershell_suspicious: String,
    strong_cmdline: String,
}

#[derive(Debug, Deserialize)]
struct RawNetwork {
    suspicious_ports: Vec<u16>,
    private_ip: String,
    suspicious_dns: String,
    dga_dns: String,
    c2_pipe_prefixes: Vec<String>,
    pipe_whitelist: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawPersistence {
    run_keys: Vec<String>,
    wmi_whitelist: Vec<String>,
    ifeo_whitelist: Vec<String>,
    ifeo_telemetry_targets: Vec<String>,
    ifeo_security_targets: Vec<String>,
    task_whitelist: Vec<String>,
    bits_url_whitelist: String,
}

#[derive(Debug, Deserialize)]
struct RawDefense {
    max_signature_age_days: u32,
    third_party_firewalls: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawEvents {
    critical_ids: Vec<u32>,
}

// ---------- скомпилированные правила ----------

/// Правило MITRE ATT&CK: срабатывает, если истинны все условия `when`.
#[derive(Debug, Clone, Deserialize)]
pub struct MitreRule {
    pub id: String,
    pub name: String,
    pub weight: u32,
    pub when: Vec<String>,
}

/// Признак в командной строке процесса.
#[derive(Debug, Clone)]
pub struct ArgRule {
    pub pattern: Regex,
    pub reason: String,
    pub points: u32,
}

#[derive(Debug, Clone)]
pub struct ProcessRules {
    pub system: HashSet<String>,
    pub known_bad: HashSet<String>,
    pub tunneling: HashSet<String>,
    pub lolbins: HashSet<String>,
    pub high_risk_lolbins: HashSet<String>,
    pub prefetch_watch: HashSet<String>,
    pub system_sounding: HashSet<String>,
    pub user_whitelist: HashSet<String>,
    pub risky_parents: HashSet<String>,
    pub trusted_launchers: HashSet<String>,
    pub trusted_signers: Vec<String>,
    pub suspicious_args: Vec<ArgRule>,
}

#[derive(Debug, Clone)]
pub struct Patterns {
    pub injection_api: Regex,
    pub cred_access: Regex,
    pub security_disabling: Regex,
    pub proxy_exec_target: Regex,
    pub powershell_suspicious: Regex,
    pub strong_cmdline: Regex,
}

#[derive(Debug, Clone)]
pub struct NetworkRules {
    pub suspicious_ports: HashSet<u16>,
    pub private_ip: Regex,
    pub suspicious_dns: Regex,
    pub dga_dns: Regex,
    pub c2_pipe_prefixes: Vec<Regex>,
    pub pipe_whitelist: Vec<Regex>,
}

#[derive(Debug, Clone)]
pub struct PersistenceRules {
    pub run_keys: Vec<String>,
    pub wmi_whitelist: Vec<String>,
    pub ifeo_whitelist: HashSet<String>,
    pub ifeo_telemetry_targets: HashSet<String>,
    pub ifeo_security_targets: HashSet<String>,
    pub task_whitelist: Vec<Regex>,
    pub bits_url_whitelist: Regex,
}

/// Все правила детектирования, готовые к использованию.
#[derive(Debug, Clone)]
pub struct Rules {
    pub processes: ProcessRules,
    pub patterns: Patterns,
    pub network: NetworkRules,
    pub persistence: PersistenceRules,
    pub third_party_firewalls: HashSet<String>,
    pub max_signature_age_days: u32,
    pub critical_event_ids: Vec<u32>,
    pub mitre: Vec<MitreRule>,
    pub fim: FimRules,
}

fn re(pattern: &str) -> Result<Regex, RulesError> {
    Regex::new(&format!("(?i){pattern}")).map_err(|source| RulesError::Regex {
        pattern: pattern.to_string(),
        source,
    })
}

fn res(patterns: &[String]) -> Result<Vec<Regex>, RulesError> {
    patterns.iter().map(|p| re(p)).collect()
}

fn lower_set(items: Vec<String>) -> HashSet<String> {
    items.into_iter().map(|s| s.to_lowercase()).collect()
}

impl Rules {
    /// Встроенные правила. Паника здесь — ошибка сборки, её ловит тест.
    pub fn builtin() -> Self {
        Self::parse(DEFAULT_RULES).expect("встроенные правила должны быть корректны")
    }

    /// Правила из файла `path`, если он есть, иначе встроенные.
    pub fn load_or_builtin(path: &Path) -> Result<Self, RulesError> {
        if path.is_file() {
            let text = std::fs::read_to_string(path).map_err(|source| RulesError::Io {
                path: path.display().to_string(),
                source,
            })?;
            Self::parse(&text)
        } else {
            Ok(Self::builtin())
        }
    }

    pub fn parse(text: &str) -> Result<Self, RulesError> {
        let raw: RawRules = toml::from_str(text)?;

        for rule in &raw.mitre {
            for cond in &rule.when {
                if !MITRE_CONDITIONS.contains(&cond.as_str()) {
                    return Err(RulesError::UnknownCondition {
                        id: rule.id.clone(),
                        cond: cond.clone(),
                    });
                }
            }
        }

        let p = raw.processes;
        let processes = ProcessRules {
            system: lower_set(p.system),
            known_bad: lower_set(p.known_bad),
            tunneling: lower_set(p.tunneling),
            lolbins: lower_set(p.lolbins),
            high_risk_lolbins: lower_set(p.high_risk_lolbins),
            prefetch_watch: lower_set(p.prefetch_watch),
            system_sounding: lower_set(p.system_sounding),
            user_whitelist: lower_set(p.user_whitelist),
            risky_parents: lower_set(p.risky_parents),
            trusted_launchers: lower_set(p.trusted_launchers),
            trusted_signers: p.trusted_signers,
            suspicious_args: p
                .suspicious_args
                .into_iter()
                .map(|a| {
                    Ok(ArgRule {
                        pattern: re(&a.pattern)?,
                        reason: a.reason,
                        points: a.points,
                    })
                })
                .collect::<Result<_, RulesError>>()?,
        };

        let pt = raw.patterns;
        let patterns = Patterns {
            injection_api: re(&pt.injection_api)?,
            cred_access: re(&pt.cred_access)?,
            security_disabling: re(&pt.security_disabling)?,
            proxy_exec_target: re(&pt.proxy_exec_target)?,
            powershell_suspicious: re(&pt.powershell_suspicious)?,
            strong_cmdline: re(&pt.strong_cmdline)?,
        };

        let n = raw.network;
        let network = NetworkRules {
            suspicious_ports: n.suspicious_ports.into_iter().collect(),
            private_ip: re(&n.private_ip)?,
            suspicious_dns: re(&n.suspicious_dns)?,
            dga_dns: re(&n.dga_dns)?,
            c2_pipe_prefixes: res(&n.c2_pipe_prefixes)?,
            pipe_whitelist: res(&n.pipe_whitelist)?,
        };

        let ps = raw.persistence;
        let persistence = PersistenceRules {
            run_keys: ps.run_keys,
            wmi_whitelist: ps.wmi_whitelist,
            ifeo_whitelist: lower_set(ps.ifeo_whitelist),
            ifeo_telemetry_targets: lower_set(ps.ifeo_telemetry_targets),
            ifeo_security_targets: lower_set(ps.ifeo_security_targets),
            // Якорь в начале имени: `OneDrive` не должен пропускать
            // `Evil_OneDrive`; сопоставление продолжений (`…TaskMachineUA`)
            // допускаем, но анализ задач дополнительно требует подпись
            task_whitelist: ps
                .task_whitelist
                .iter()
                .map(|p| re(&format!("^(?:{p})")))
                .collect::<Result<_, _>>()?,
            bits_url_whitelist: re(&ps.bits_url_whitelist)?,
        };

        Ok(Self {
            processes,
            patterns,
            network,
            persistence,
            third_party_firewalls: lower_set(raw.defense.third_party_firewalls),
            max_signature_age_days: raw.defense.max_signature_age_days,
            critical_event_ids: raw.events.critical_ids,
            mitre: raw.mitre,
            fim: match raw.fim {
                Some(f) => f,
                None => builtin_fim(),
            },
        })
    }

    /// Адрес не из частных сетей (внешнее соединение).
    pub fn is_external_ip(&self, addr: &str) -> bool {
        !self.network.private_ip.is_match(addr)
    }
}

fn builtin_fim() -> FimRules {
    #[derive(Deserialize)]
    struct OnlyFim {
        fim: FimRules,
    }
    toml::from_str::<OnlyFim>(DEFAULT_RULES)
        .map(|o| o.fim)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_parse() {
        let r = Rules::builtin();
        assert!(r.processes.known_bad.contains("ngrok"));
        assert!(r.processes.lolbins.contains("mshta.exe"));
        assert!(r.network.suspicious_ports.contains(&4444));
        assert_eq!(r.mitre.len(), 14);
        assert_eq!(r.persistence.run_keys.len(), 5);
        assert!(r.fim.files.iter().any(|f| f.ends_with(r"\hosts")));
        assert!(r.fim.accessibility.contains(&"sethc.exe".to_string()));
    }

    #[test]
    fn custom_rules_without_fim_use_builtin() {
        let start = DEFAULT_RULES.find("[fim]").unwrap();
        let end = DEFAULT_RULES[start..]
            .find("\n[[")
            .map_or(DEFAULT_RULES.len(), |e| start + e + 1);
        let custom = format!("{}{}", &DEFAULT_RULES[..start], &DEFAULT_RULES[end..]);
        assert!(!custom.contains("[fim]"));
        let r = Rules::parse(&custom).unwrap();
        assert!(!r.fim.files.is_empty());
    }

    #[test]
    fn patterns_are_case_insensitive() {
        let r = Rules::builtin();
        assert!(r.patterns.cred_access.is_match("C:\\Tools\\MIMIKATZ.exe"));
        assert!(r.processes.suspicious_args[0]
            .pattern
            .is_match("powershell -ENC abc"));
    }

    #[test]
    fn private_ip_detection() {
        let r = Rules::builtin();
        assert!(!r.is_external_ip("192.168.1.5"));
        assert!(!r.is_external_ip("172.20.0.1"));
        assert!(!r.is_external_ip("::1"));
        assert!(r.is_external_ip("8.8.8.8"));
        assert!(r.is_external_ip("172.32.0.1"));
    }

    #[test]
    fn unknown_mitre_condition_rejected() {
        let bad = DEFAULT_RULES.replace("\"is_cmd\"]", "\"is_cmdd\"]");
        assert!(matches!(
            Rules::parse(&bad),
            Err(RulesError::UnknownCondition { .. })
        ));
    }
}
