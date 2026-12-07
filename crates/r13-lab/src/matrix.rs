//! The coverage matrix document: `matrix.json` (stable schema) and
//! `matrix.md` (Russian table for the documentation page «Матрица покрытия»).
//!
//! # `matrix.json`, schema `radar13.lab.matrix` version 1
//!
//! ```text
//! {
//!   "schema": "radar13.lab.matrix", "version": 1,
//!   "build": "26200.9974",                  // directory name, <CurrentBuild>.<UBR>
//!   "generated_utc_ms": 1796533468942,
//!   "probe_version": "0.1.0",
//!   "repetitions": 3,                       // per scenario
//!   "environment": { EnvFacts },            // module env; no identity of machine or user
//!   "safety": { "interactive_clipboard_unchanged": true, "simulator_reports_clipboard_unchanged": true,
//!               "sessions_started": 51, "sessions_left": 0, "captures_valid": 51 },
//!   "scenarios": [ { "name", "sim_args", "repetitions", "valid", "invalid_reasons" } ],
//!   "schemas": [ SchemaResult ],            // module schema
//!   "rows": [ RowResult ],                  // module rows; merged rows included
//!   "merged": [ { "file", "present", "verdict" } ],
//!   "summary": { "verified", "partial", "not_observed", "not_exercised", "failed", "shortfalls" }
//! }
//! ```
//!
//! Version 1 rules: fields are only added in later versions, never renamed
//! or removed without raising `version`. Enumerations are lower snake case.
//! Times are Unix milliseconds; measurements are whole milliseconds.
//!
//! Neither file contains a PID, creation time, SID, user, computer or path:
//! the row notes are fixed texts with booleans and counts, the merged rows copy
//! only check ids, the experiments' verdicts and counts (module
//! [`crate::merge`]).

use serde::{Deserialize, Serialize};

use crate::env::EnvFacts;
use crate::rows::{Area, Mark, RowResult, State, Summary};
use crate::schema::{SchemaResult, provider_name};

/// Value of `schema`.
pub const MATRIX_SCHEMA: &str = "radar13.lab.matrix";

/// Value of `version`.
pub const MATRIX_VERSION: u32 = 1;

/// Safety record of the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Safety {
    /// The interactive clipboard's sequence number was the same before and after the whole run.
    pub interactive_clipboard_unchanged: bool,
    /// Every simulator report that checked it said the same.
    pub simulator_reports_clipboard_unchanged: bool,
    /// ETW sessions the probe started.
    pub sessions_started: u32,
    /// Of those, still present at the end (must be 0).
    pub sessions_left: u32,
    /// Captures that were valid.
    pub captures_valid: u32,
}

/// One scenario's repetitions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioSummary {
    /// Probe scenario name.
    pub name: String,
    /// Simulator arguments.
    pub sim_args: Vec<String>,
    /// Repetitions run.
    pub repetitions: u32,
    /// Valid ones.
    pub valid: u32,
    /// Distinct reasons of invalid ones (Russian).
    pub invalid_reasons: Vec<String>,
}

/// A merged result file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedFile {
    /// File name.
    pub file: String,
    /// Whether it existed.
    pub present: bool,
    /// Its `verdict`.
    pub verdict: Option<String>,
}

/// The whole document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Matrix {
    /// [`MATRIX_SCHEMA`].
    pub schema: String,
    /// [`MATRIX_VERSION`].
    pub version: u32,
    /// `<CurrentBuild>.<UBR>`.
    pub build: String,
    /// When it was made.
    pub generated_utc_ms: i64,
    /// Version of `r13-lab`.
    pub probe_version: String,
    /// Repetitions per scenario.
    pub repetitions: u32,
    /// Environment facts.
    pub environment: EnvFacts,
    /// Safety record.
    pub safety: Safety,
    /// Scenarios.
    pub scenarios: Vec<ScenarioSummary>,
    /// Schema results.
    pub schemas: Vec<SchemaResult>,
    /// Rows.
    pub rows: Vec<RowResult>,
    /// Merged files.
    pub merged: Vec<MergedFile>,
    /// Counts.
    pub summary: Summary,
}

fn yes_no(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "да",
        Some(false) => "нет",
        None => "неизвестно",
    }
}

fn utc_date(ms: i64) -> String {
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let days = ms.div_euclid(86_400_000);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

fn range(r: Option<crate::rows::Range>) -> String {
    match r {
        None => "–".to_string(),
        Some(r) if r.min == r.max => r.min.to_string(),
        Some(r) => format!("{}…{}", r.min, r.max),
    }
}

/// The legend printed above the table.
pub const LEGEND: &str = "\
Ступени (подробно — на странице «Лаборатория»):

1. **Схема** — событие описано в манифесте провайдера, поля, которые читает адаптер, на месте.
2. **Событие** — действие имитатора порождает событие (или, где так и ожидается, не порождает).
3. **Доставка** — событие получает сеанс реального времени администратора без драйвера и PPL.
4. **Процесс** — событие называет тот же процесс, что отчёт имитатора: PID и время создания.
5. **Семантика** — значения полей и вывод модели совпадают с тем, что сделано.

Отметки: ✓ пройдено во всех действительных повторах, ✗ опровергнуто, ~ частично, – неприменимо или не проверялось.

Состояния строк: **подтверждено** — все применимые ступени пройдены; **частично** — чего-то не хватает
(в примечании сказано чего); **не наблюдалось** — ожидаемое событие не пришло ни разу; **не проверялось** —
сценария нет или событие возникает лишь при условии, которого опыт не создаёт (указан источник факта);
**опровергнуто** — наблюдение противоречит допущению продукта на этой сборке.
";

/// Renders the Russian Markdown page body.
pub fn render_markdown(m: &Matrix) -> String {
    let env = &m.environment;
    let ci = env.code_integrity;
    let mut out = String::new();
    out.push_str(&format!("# Матрица покрытия — сборка {}\n\n", m.build));
    out.push_str(&format!(
        "Построена `r13-probe matrix` {} (UTC), {} повтор(а) на сценарий. Файл данных: `matrix.json` \
         (схема `{}`, версия {}).\n\n",
        utc_date(m.generated_utc_ms),
        m.repetitions,
        MATRIX_SCHEMA,
        MATRIX_VERSION
    ));
    out.push_str("## Среда\n\n| Свойство | Значение |\n|---|---|\n");
    out.push_str(&format!(
        "| Windows | сборка {}, {} {} |\n",
        m.build,
        env.display_version.as_deref().unwrap_or("?"),
        env.edition.as_deref().unwrap_or("")
    ));
    out.push_str(&format!("| Архитектура | {} (зонд: {}) |\n", env.architecture, env.probe_architecture));
    out.push_str(&format!("| Secure Boot | {} |\n", yes_no(env.secure_boot)));
    out.push_str(&format!("| VBS (изолированный режим) | {} |\n", yes_no(ci.map(|c| c.vbs))));
    out.push_str(&format!("| HVCI (целостность памяти) | {} |\n", yes_no(ci.map(|c| c.hvci))));
    out.push_str(&format!(
        "| Права зонда | {} |\n",
        if env.elevated == Some(true) {
            "администратор (повышенные)"
        } else {
            "без повышения"
        }
    ));
    out.push_str(&format!(
        "| Провайдеры | Win32k: {}, Kernel-Process: {} |\n\n",
        yes_no(Some(env.providers.win32k)),
        yes_no(Some(env.providers.kernel_process))
    ));
    let s = &m.summary;
    out.push_str(&format!(
        "## Итог\n\nПодтверждено {}, частично {}, не наблюдалось {}, не проверялось {}, опровергнуто {}. \
         Строк, ожидавших подтверждения и не получивших его: {}.\n\n",
        s.verified, s.partial, s.not_observed, s.not_exercised, s.failed, s.shortfalls
    ));
    let safety = &m.safety;
    out.push_str(&format!(
        "Безопасность прогона: номер последовательности интерактивного буфера до и после прогона {}; \
         сеансов ETW запущено {}, осталось {}; действительных записей {} из {}.\n\n",
        if safety.interactive_clipboard_unchanged { "совпал" } else { "НЕ совпал" },
        safety.sessions_started,
        safety.sessions_left,
        safety.captures_valid,
        safety.sessions_started
    ));
    out.push_str("## Легенда\n\n");
    out.push_str(LEGEND);
    out.push('\n');
    out.push_str(&render_schema_table(&m.schemas));
    out.push_str(&render_row_tables(&m.rows));
    out.push_str(
        "«Повторы» — в скольких действительных повторах строка прошла целиком, из скольких запущенных. \
         «Шаг→событие» — время события минус время шага в отчёте имитатора (шаг отмечается перед вызовом, \
         с точностью до миллисекунды). «Доставка» — от времени события до его получения потребителем при \
         таймере сброса 1 с.\n",
    );
    out
}

/// The schema table (ladder step 1).
pub fn render_schema_table(schemas: &[SchemaResult]) -> String {
    let mut out = format!("## {}\n\n", Area::Schema.title());
    out.push_str("| Событие | Версии | Проверена | Состояние | Примечание |\n|---|---|---|---|---|\n");
    for sch in schemas {
        let versions: Vec<String> = sch.versions.iter().map(u8::to_string).collect();
        let mut notes = Vec::new();
        if !sch.missing.is_empty() {
            notes.push(format!("нет полей: {}", sch.missing.join(", ")));
        }
        if !sch.optional_missing.is_empty() {
            notes.push(format!("нет необязательных полей: {}", sch.optional_missing.join(", ")));
        }
        notes.extend(sch.errors.iter().cloned());
        out.push_str(&format!(
            "| {} {} ({}) | {} | {} | {} | {} |\n",
            provider_name(sch.provider),
            sch.id,
            sch.name,
            if versions.is_empty() { "–".to_string() } else { versions.join(", ") },
            sch.checked_version.map_or("–".to_string(), |v| format!("v{v}")),
            if sch.verified { State::Verified.label() } else { State::Failed.label() },
            cell(&notes.join("; "))
        ));
    }
    out.push('\n');
    out
}

/// The row tables, one per area.
pub fn render_row_tables(all: &[RowResult]) -> String {
    let mut out = String::new();
    let areas = [Area::Clipboard, Area::Keyboard, Area::Process, Area::Network, Area::Service];
    for area in areas {
        let rows: Vec<&RowResult> = all.iter().filter(|r| r.area == area).collect();
        if rows.is_empty() {
            continue;
        }
        out.push_str(&format!("## {}\n\n", area.title()));
        out.push_str(
            "| Строка | Что проверяется | 1 | 2 | 3 | 4 | 5 | Состояние | Повторы | Шаг→событие, мс | Доставка, мс | Примечание |\n\
             |---|---|---|---|---|---|---|---|---|---|---|---|\n",
        );
        for r in rows {
            let marks: Vec<&str> = r.ladder.marks().iter().map(|m| Mark::cell(*m)).collect();
            let reps = if r.repetitions.run == 0 {
                "–".to_string()
            } else {
                format!("{}/{}", r.repetitions.passed, r.repetitions.run)
            };
            out.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                r.id,
                cell(&r.title),
                marks.first().unwrap_or(&"–"),
                marks.get(1).unwrap_or(&"–"),
                marks.get(2).unwrap_or(&"–"),
                marks.get(3).unwrap_or(&"–"),
                marks.get(4).unwrap_or(&"–"),
                r.state.label(),
                reps,
                range(r.step_to_event_ms),
                range(r.delivery_ms),
                cell(&r.notes.join("; "))
            ));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::Providers;
    use crate::rows::{Expect, Ladder, Range, Repetitions};

    fn matrix() -> Matrix {
        let row = RowResult {
            id: "kbd.raw".into(),
            area: Area::Keyboard,
            title: "RegisterRawInputDevices | с чертой".into(),
            scenarios: vec!["kbd-raw".into()],
            expect: Expect::Verified,
            state: State::Verified,
            ladder: Ladder {
                schema: Mark::Pass,
                occurs: Mark::Pass,
                received: Mark::Pass,
                process: Mark::Pass,
                semantics: Mark::Partial,
            },
            repetitions: Repetitions { run: 3, valid: 3, sampled: 3, passed: 3 },
            events: 6,
            step_to_event_ms: Some(Range { min: 0, max: 1 }),
            delivery_ms: Some(Range { min: 900, max: 900 }),
            notes: vec!["примечание".into()],
        };
        Matrix {
            schema: MATRIX_SCHEMA.into(),
            version: MATRIX_VERSION,
            build: "26200.9974".into(),
            generated_utc_ms: 1_796_533_468_942,
            probe_version: "0.1.0".into(),
            repetitions: 3,
            environment: EnvFacts {
                build: Some(26200),
                ubr: Some(9974),
                display_version: Some("25H2".into()),
                edition: Some("Professional".into()),
                architecture: "x64".into(),
                probe_architecture: "x86_64".into(),
                secure_boot: Some(true),
                code_integrity: None,
                elevated: Some(true),
                interactive_session: Some(true),
                providers: Providers { win32k: true, kernel_process: true },
            },
            safety: Safety {
                interactive_clipboard_unchanged: true,
                simulator_reports_clipboard_unchanged: true,
                sessions_started: 3,
                sessions_left: 0,
                captures_valid: 3,
            },
            scenarios: Vec::new(),
            schemas: vec![SchemaResult::test_verified(crate::evaluate::Provider::Win32k, 1001)],
            rows: vec![row.clone()],
            merged: Vec::new(),
            summary: Summary::of(&[row]),
        }
    }

    #[test]
    fn json_round_trip_keeps_the_schema_fields() {
        let m = matrix();
        let text = serde_json::to_string_pretty(&m).unwrap_or_default();
        assert!(text.contains("\"schema\": \"radar13.lab.matrix\"") && text.contains("\"version\": 1"));
        assert!(text.contains("\"state\": \"verified\"") && text.contains("\"semantics\": \"partial\""));
        let back: Result<Matrix, _> = serde_json::from_str(&text);
        assert_eq!(back.ok(), Some(m));
    }

    #[test]
    fn markdown_has_the_legend_the_table_and_escaped_cells() {
        let md = render_markdown(&matrix());
        assert!(md.starts_with("# Матрица покрытия — сборка 26200.9974"));
        assert!(md.contains("2026-12-06"), "{md}");
        assert!(md.contains("**Схема**") && md.contains("**опровергнуто**"));
        assert!(md.contains("| `kbd.raw` | RegisterRawInputDevices \\| с чертой | ✓ | ✓ | ✓ | ✓ | ~ | подтверждено | 3/3 | 0…1 | 900 | примечание |"), "{md}");
        assert!(md.contains("Microsoft-Windows-Win32k 1001"));
    }

    #[test]
    fn civil_dates() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(951_782_400_000), "2000-02-29");
        assert_eq!(utc_date(-86_400_000), "1969-12-31");
    }
}
