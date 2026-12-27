//! Runtime localization: language selection, lookup in the embedded tables and `{0}` formatting.

use crate::i18n::{strings_en, strings_es, strings_zh};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Lang {
    #[default]
    En,
    Es,
    Zh,
}

impl Lang {
    pub const ALL: [Lang; 3] = [Lang::En, Lang::Es, Lang::Zh];

    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Es => "es",
            Lang::Zh => "zh-Hans",
        }
    }

    /// The language's own name, as language switchers usually show them.
    pub fn native_name(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::Es => "Español",
            Lang::Zh => "简体中文",
        }
    }

    pub fn next(self) -> Lang {
        match self {
            Lang::En => Lang::Es,
            Lang::Es => Lang::Zh,
            Lang::Zh => Lang::En,
        }
    }

    /// Normalizes a culture name the way `LocalizationManager.NormalizeCulture` does.
    pub fn parse(culture: &str) -> Lang {
        let name = culture.trim().to_ascii_lowercase();
        if name.is_empty() {
            return Lang::En;
        }
        if name == "es" || name.starts_with("es-") {
            return Lang::Es;
        }
        if name == "zh-hans" || name.starts_with("zh-hans-") || name == "zh-cn" || name == "zh-sg" {
            return Lang::Zh;
        }
        Lang::En
    }
}

fn table(lang: Lang) -> &'static [(&'static str, &'static str)] {
    match lang {
        Lang::En => strings_en::ENTRIES,
        Lang::Es => strings_es::ENTRIES,
        Lang::Zh => strings_zh::ENTRIES,
    }
}

/// Strings for controls the egui port adds that have no counterpart in the WPF resource files
/// (the Settings tab, text-based import/export and file-dialog titles). Sorted by key.
pub static EXTRA: &[(&str, &str, &str, &str)] = &[
    ("AdminBanner_Text", "OpenNetLimit isn't running as administrator. Changes are disabled — restart it as administrator to edit rules, limits and settings.", "¿OpenNetLimit no se está ejecutando como administrador? Los cambios están deshabilitados: reinícialo como administrador para editar reglas, límites y configuración.", "OpenNetLimit 当前未以管理员身份运行，更改已禁用。请以管理员身份重新启动以编辑规则、限制和设置。"),
    ("AdminBanner_Button", "Restart as administrator", "Reiniciar como administrador", "以管理员身份重新启动"),
    ("AdminBanner_RestartFailed", "OpenNetLimit couldn't restart as administrator (the elevation prompt was cancelled or denied).", "OpenNetLimit no pudo reiniciarse como administrador (se canceló o denegó el aviso de elevación).", "OpenNetLimit 无法以管理员身份重新启动（提升权限提示被取消或拒绝）。"),
    ("Columns_Reset", "Reset columns", "Restablecer columnas", "重置列宽"),
    ("Columns_ResizeHint", "Drag to resize this column. Double-click to reset all columns to their designed widths.", "Arrastra para cambiar el ancho de esta columna. Haz doble clic para restablecer todas las columnas.", "拖动以调整此列宽度。双击可将所有列恢复为默认宽度。"),
    ("ProcessList_PinHint", "Pin to top: keep this row at the top of the list so it stops moving around.", "Fijar arriba: mantén esta fila en la parte superior de la lista para que deje de moverse.", "固定到顶部：将此行保留在列表顶部，使其不再移动。"),
    ("ProcessList_PinList", "Pin list", "Fijar lista", "固定列表"),
    ("ProcessList_PinListHint", "Pin the whole overview: every row keeps its current order so nothing jumps around as speeds change. New apps appear at the bottom, and pinned apps stay on top.", "Fija toda la lista: cada fila mantiene su orden actual para que nada se mueva al cambiar las velocidades. Las apps nuevas aparecen abajo y las apps fijadas siguen arriba.", "固定整个列表：所有行都保持当前顺序，速度变化时不会移动。新应用会出现在底部，已固定的应用仍位于顶部。"),
    ("ProcessList_UnpinHint", "Unpin: let this row follow the sort order again.", "Desfijar: deja que esta fila vuelva a seguir el orden de clasificación.", "取消固定：让此行重新按排序顺序移动。"),
    ("Menu_Pin", "Pin to top", "Fijar arriba", "固定到顶部"),
    ("Menu_Unpin", "Unpin", "Desfijar", "取消固定"),
    ("History_AllApps", "All apps", "Todas las apps", "所有应用"),
    ("History_Last24Hours", "24 hours", "24 horas", "24 小时"),
    ("History_Last7Days", "7 days", "7 días", "7 天"),
    ("History_Last30Days", "30 days", "30 días", "30 天"),
    ("History_Last90Days", "90 days", "90 días", "90 天"),
    ("History_Last12Months", "12 months", "12 meses", "12 个月"),
    ("History_Loading", "Loading...", "Cargando...", "正在加载…"),
    ("History_ChartEmpty", "Nothing recorded in this range yet.", "Aún no hay datos en este intervalo.", "此时间范围内还没有记录。"),
    ("History_Total", "Total: {0}.", "Total: {0}.", "总计：{0}。"),
    ("History_Split", "Internet: {0}. Local network: {1}.", "Internet: {0}. Red local: {1}.", "互联网：{0}。本地网络：{1}。"),
    ("History_TopAppsTitle", "Top apps", "Apps con más uso", "流量最多的应用"),
    ("History_TopAppsEmpty", "No traffic recorded in this range yet.", "Aún no hay tráfico registrado en este intervalo.", "此时间范围内还没有流量记录。"),
    ("History_ColumnApp", "App", "App", "应用"),
    ("History_ColumnTotal", "Total", "Total", "总计"),
    ("History_ColumnShare", "Share", "Porcentaje", "占比"),
    ("Rules_More", "More", "Más", "更多"),
    ("Rules_FilterPlaceholder", "Filter by app, group, profile or state...", "Filtrar por app, grupo, perfil o estado...", "按应用、组、配置文件或状态筛选…"),
    ("Rules_FilterCount", "{0} of {1}", "{0} de {1}", "{0}/{1}"),
    ("Rules_NoMatches", "No rules match the filter.", "Ninguna regla coincide con el filtro.", "没有符合筛选条件的规则。"),
    ("Menu_RestartAsAdmin", "Restart as administrator…", "Reiniciar como administrador…", "以管理员身份重新启动…"),
    ("Action_Close", "Close", "Cerrar", "关闭"),
    ("Action_Copy", "Copy", "Copiar", "复制"),
    ("Action_Import", "Import", "Importar", "导入"),
    ("Action_Paste", "Paste from clipboard", "Pegar del portapapeles", "从剪贴板粘贴"),
    ("Demo_ModeDetail", "Demo mode (sample data)", "Modo de demostración (datos de ejemplo)", "演示模式（示例数据）"),
    ("Demo_ShowingSampleData", "Showing sample data.", "Mostrando datos de ejemplo.", "正在显示示例数据。"),
    ("FileDialog_HistoryExport", "Export history", "Exportar historial", "导出历史"),
    ("FileDialog_RulesExport", "Export rules", "Exportar reglas", "导出规则"),
    ("FileDialog_RulesImport", "Import rules", "Importar reglas", "导入规则"),
    ("Rules_ExportEmpty", "There are no rules to export yet.", "Aún no hay reglas para exportar.", "还没有可导出的规则。"),
    ("Rules_FromText", "From text…", "Desde texto…", "从文本导入…"),
    ("Rules_ToText", "To text…", "A texto…", "导出为文本…"),
    ("Rules_ExportTextTitle", "Exported rules JSON", "JSON de reglas exportadas", "导出的规则 JSON"),
    ("Rules_ImportTextTitle", "Import rules from JSON", "Importar reglas desde JSON", "从 JSON 导入规则"),
    ("Settings_Appearance", "Appearance", "Apariencia", "外观"),
    ("Settings_Demo", "Use demo mode (sample data, no service)", "Usar modo de demostración (datos de ejemplo, sin servicio)", "使用演示模式（示例数据，无需服务）"),
    ("Settings_Diagnostics", "Diagnostics", "Diagnóstico", "诊断"),
    ("Settings_DiagnosticsHint", "Collects service replies (STATUS, RULES, QUOTAS, ALERTS, PC_LIMIT, ASK) into a JSON file for bug reports. The last result is shown below.", "Recopila respuestas del servicio (STATUS, RULES, QUOTAS, ALERTS, PC_LIMIT, ASK) en un archivo JSON para informes de errores. El último resultado se muestra abajo.", "将服务响应（STATUS、RULES、QUOTAS、ALERTS、PC_LIMIT、ASK）收集到 JSON 文件中，用于错误报告。最近一次结果显示在下方。"),
    ("Settings_Engine", "Engine", "Motor", "引擎"),
    ("Settings_EngineHint", "Pausing unloads the packet-filtering driver so games and anti-cheat tools aren't disturbed. Resume brings your limits back.", "La pausa descarga el controlador de filtrado de paquetes para no molestar a juegos ni herramientas anti-trampas. Reanudar vuelve a aplicar tus límites.", "暂停会卸载数据包过滤驱动，以免干扰游戏和反作弊工具。恢复后限制会重新生效。"),
    ("Settings_FirstRun", "First-run setup", "Configuración inicial", "初次设置"),
    ("Settings_FirstRunHint", "Open the welcome wizard again. Finishing or skipping it marks setup as complete.", "Vuelve a abrir el asistente de bienvenida. Al finalizarlo u omitirlo se marca la configuración como completada.", "重新打开欢迎向导。完成或跳过即视为设置完成。"),
    ("Settings_OpenDataFolder", "Open settings folder", "Abrir carpeta de configuración", "打开设置文件夹"),
    ("Settings_Pause", "Pause for games", "Pausar para juegos", "游戏时暂停"),
    ("Settings_Pending", "Working…", "Trabajando…", "正在处理…"),
    ("Settings_Reconnect", "Try to connect to the service", "Intentar conectar con el servicio", "尝试连接服务"),
    ("Settings_Resume", "Resume", "Reanudar", "恢复"),
    ("Settings_Service", "Service connection", "Conexión con el servicio", "服务连接"),
    ("Settings_ShowWizard", "Open setup wizard", "Abrir asistente de configuración", "打开设置向导"),
    ("Settings_StayPaused", "Stay paused after restart", "Seguir en pausa tras reiniciar", "重启后保持暂停"),
    ("Settings_Title", "Settings & diagnostics", "Configuración y diagnóstico", "设置与诊断"),
    ("Settings_UpdateHint", "Checks GitHub at most once a day for a new release. Nothing is downloaded or installed.", "Comprueba en GitHub como máximo una vez al día si hay una versión nueva. No se descarga ni instala nada.", "每天最多检查一次 GitHub 上是否有新版本。不会下载或安装任何内容。"),
    ("Settings_UpdatesTitle", "Updates", "Actualizaciones", "更新"),
    ("Tab_Settings", "Settings", "Configuración", "设置"),
    ("Title_RuleEditor", "Rule", "Regla", "规则"),
];

fn lookup_in(entries: &'static [(&'static str, &'static str)], key: &str) -> Option<&'static str> {
    entries
        .binary_search_by(|(k, _)| k.cmp(&key))
        .ok()
        .map(|i| entries[i].1)
}

fn lookup_extra(lang: Lang, key: &str) -> Option<&'static str> {
    EXTRA.iter().find(|(k, _, _, _)| *k == key).map(|(_, en, es, zh)| match lang {
        Lang::En => *en,
        Lang::Es => *es,
        Lang::Zh => *zh,
    })
}

/// Looks a string up in `lang`, falling back to English and then to the key itself.
pub fn text(lang: Lang, key: &str) -> String {
    if let Some(found) = lookup_in(table(lang), key) {
        return found.to_string();
    }
    if let Some(found) = lookup_extra(lang, key) {
        return found.to_string();
    }
    if let Some(found) = lookup_in(strings_en::ENTRIES, key) {
        return found.to_string();
    }
    if let Some(found) = lookup_extra(Lang::En, key) {
        return found.to_string();
    }
    key.to_string()
}

/// Translates and fills `{0}`, `{1}`, ... placeholders.
pub fn format(lang: Lang, key: &str, args: &[&str]) -> String {
    let template = text(lang, key);
    fill_placeholders(&template, args)
}

/// Like [`format`] but takes owned arguments (for values built at runtime).
pub fn format_owned(lang: Lang, key: &str, args: &[String]) -> String {
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    format(lang, key, &refs)
}

pub fn fill_placeholders(template: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let chars: Vec<char> = template.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '{' {
            // Find the closing brace; only replace when it holds a plain index.
            if let Some(rel_close) = chars[i + 1..].iter().position(|c| *c == '}') {
                let close = i + 1 + rel_close;
                let inner: String = chars[i + 1..close].iter().collect();
                if let Ok(index) = inner.parse::<usize>() {
                    if let Some(arg) = args.get(index) {
                        out.push_str(arg);
                        i = close + 1;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_language_has_the_english_keys() {
        for lang in [Lang::Es, Lang::Zh] {
            let table = table(lang);
            for (key, _) in strings_en::ENTRIES {
                assert!(lookup_in(table, key).is_some(), "{:?} is missing {key}", lang);
            }
        }
    }

    #[test]
    fn normalizes_culture_names() {
        assert_eq!(Lang::parse("en-US"), Lang::En);
        assert_eq!(Lang::parse("es-MX"), Lang::Es);
        assert_eq!(Lang::parse("ES"), Lang::Es);
        assert_eq!(Lang::parse("zh-CN"), Lang::Zh);
        assert_eq!(Lang::parse("zh-Hans"), Lang::Zh);
        assert_eq!(Lang::parse("zh-TW"), Lang::En);
        assert_eq!(Lang::parse("fr-FR"), Lang::En);
        assert_eq!(Lang::parse(""), Lang::En);
    }

    #[test]
    fn formats_placeholders_and_keeps_unknown_keys() {
        assert_eq!(format(Lang::En, "Tab_Realtime", &[]), "Real-time");
        assert_eq!(format(Lang::En, "StatusBar_ActiveRules", &["3"]), "Active Rules: 3");
        assert_eq!(
            format(Lang::En, "AppLimit_SetSome", &["A", "B", "busy"]),
            "Set the limit on A, but not on B. busy"
        );
        // Unused args and unmatched placeholders are left alone.
        assert_eq!(fill_placeholders("{0} and {1}", &["x"]), "x and {1}");
        assert_eq!(fill_placeholders("{name}", &["x"]), "{name}");
        assert_eq!(text(Lang::En, "No_Such_Key_XYZ"), "No_Such_Key_XYZ");
    }

    #[test]
    fn translated_strings_are_not_english() {
        assert_ne!(text(Lang::Es, "Tab_Realtime"), text(Lang::En, "Tab_Realtime"));
        assert_ne!(text(Lang::Zh, "Tab_Realtime"), text(Lang::En, "Tab_Realtime"));
    }

    #[test]
    fn cycles_languages() {
        assert_eq!(Lang::En.next(), Lang::Es);
        assert_eq!(Lang::Es.next(), Lang::Zh);
        assert_eq!(Lang::Zh.next(), Lang::En);
    }
}
