//! Runtime localization: language selection, lookup in the embedded tables and `{0}` formatting.

use crate::i18n::{features::FEATURE_STRINGS, strings_en, strings_es, strings_zh};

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
    ("AdminBanner_Text", "OpenNetLimit-RS isn't running as administrator. Changes are disabled; restart it as administrator to edit rules, limits and settings.", "¿OpenNetLimit-RS no se está ejecutando como administrador? Los cambios están deshabilitados: reinícialo como administrador para editar reglas, límites y configuración.", "OpenNetLimit-RS 当前未以管理员身份运行，更改已禁用。请以管理员身份重新启动以编辑规则、限制和设置。"),
    ("AdminBanner_Button", "Restart as administrator", "Reiniciar como administrador", "以管理员身份重新启动"),
    ("AdminBanner_RestartFailed", "OpenNetLimit-RS couldn't restart as administrator (the elevation prompt was cancelled or denied).", "OpenNetLimit-RS no pudo reiniciarse como administrador (se canceló o denegó el aviso de elevación).", "OpenNetLimit-RS 无法以管理员身份重新启动（提升权限提示被取消或拒绝）。"),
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
    ("Settings_UpdateHint", "Checks GitHub once a day for a new release. Nothing is downloaded until you select Update.", "Busca una versión nueva en GitHub una vez al día. No descarga nada hasta que selecciones Actualizar.", "每天在 GitHub 检查一次新版本。选择「更新」之前不会下载任何内容。"),
    ("Settings_UpdatesTitle", "Updates", "Actualizaciones", "更新"),
    ("Tab_Settings", "Settings", "Configuración", "设置"),
    ("Title_RuleEditor", "Rule", "Regla", "规则"),
    // ----- Speed units & speed boxes (1.3.1) -------------------------------------------------
    ("RateUnit_KilobitsPerSecond", "Kbps", "Kbps", "Kbps"),
    ("Column_LimitKilobits", "Limit (Kbps)", "Límite (Kbps)", "限制 (Kbps)"),
    ("SetLimit_SpeedHint", "Type 512, 2.5 MB/s, 512 KB/s, 500 Kbps or 20 Mbps.", "Escribe 512, 2.5 MB/s, 512 KB/s, 500 Kbps o 20 Mbps.", "可输入 512、2.5 MB/s、512 KB/s、500 Kbps 或 20 Mbps。"),
    // ----- Settings redesign (1.3.1) ---------------------------------------------------------
    ("Settings_Display", "Display", "Pantalla", "显示"),
    ("Settings_Theme", "Theme", "Tema", "主题"),
    ("Settings_Language", "Language", "Idioma", "语言"),
    ("Settings_SpeedUnits", "Speed units", "Unidades de velocidad", "速度单位"),
    ("Settings_UnitsBytes", "Bytes per second (KB/s, MB/s)", "Bytes por segundo (KB/s, MB/s)", "字节每秒（KB/s、MB/s）"),
    ("Settings_UnitsBits", "Bits per second (Kbps, Mbps)", "Bits por segundo (Kbps, Mbps)", "比特每秒（Kbps、Mbps）"),
    ("Settings_TextSize", "Text size", "Tamaño del texto", "文字大小"),
    ("Settings_TextSizeAuto", "Windows default ({0}%)", "Predeterminado de Windows ({0}%)", "Windows 默认（{0}%）"),
    ("Settings_TextSizeHint", "Until you pick a size, the app follows the text size set in Windows' Accessibility settings.", "Hasta que elijas un tamaño, la app sigue el tamaño de texto configurado en Accesibilidad de Windows.", "在选择之前，应用会跟随 Windows 辅助功能设置中的文本大小。"),
    ("Settings_ApplyOnSave", "Theme, language, units and text size take effect when you select Save.", "El tema, el idioma, las unidades y el tamaño del texto se aplican al pulsar Guardar.", "主题、语言、单位和文字大小在点击“保存”后生效。"),
    ("Settings_Save", "Save", "Guardar", "保存"),
    ("Settings_Saved", "Settings saved.", "Configuración guardada.", "设置已保存。"),
    ("Settings_SpeedOnTop", "Speeds on top", "Velocidades encima", "置顶速度窗"),
    ("Settings_SpeedOnTopHint", "Shows the download and upload speeds in a small window that stays above other windows and doesn't take focus.", "Muestra las velocidades de descarga y subida en una ventana pequeña que queda por encima de las demás y no toma el foco.", "在始终位于其他窗口之上且不抢占焦点的小窗口中显示下载与上传速度。"),
    ("Settings_HistoryRetention", "History retention", "Conservación del historial", "历史记录保留"),
    ("Settings_HistoryRetentionHint", "How long traffic history is kept is chosen by the service. This version of the service doesn't report it.", "El servicio decide cuánto tiempo se conserva el historial de tráfico. Esta versión del servicio no lo informa.", "流量历史保留多久由服务决定。此版本的服务不会报告该信息。"),
    ("Settings_HistoryUnknown", "Not known", "Desconocido", "未知"),
    // ----- Rule form sections & fields (1.3.1) -----------------------------------------------
    ("RuleEditor_SectionSchedule", "Schedule", "Horario", "计划"),
    ("RuleEditor_SectionConnections", "Connection filters", "Filtros de conexión", "连接筛选"),
    ("RuleEditor_SectionNetworks", "Networks", "Redes", "网络"),
    ("RuleEditor_SectionDataCap", "Data cap", "Límite de datos", "流量上限"),
    ("RuleEditor_SectionGrouping", "Grouping", "Agrupación", "分组与备注"),
    ("RuleEditor_NoteLabel", "Note (optional)", "Nota (opcional)", "备注（可选）"),
    ("RuleEditor_NoteHint", "Up to 500 characters. The Rules tab shows notes and searches them; nothing else goes by it.", "Hasta 500 caracteres. La pestaña Reglas muestra y busca notas; no afecta a nada más.", "最多 500 个字符。规则选项卡会显示并搜索备注；它不影响任何实际行为。"),
    ("RuleEditor_NoteTooLong", "The note can be at most 500 characters long.", "La nota puede tener como máximo 500 caracteres.", "备注最多 500 个字符。"),
    ("RuleEditor_NoteCount", "{0}/500", "{0}/500", "{0}/500"),
    ("RuleEditor_ScopeLabel", "Traffic", "Tráfico", "流量范围"),
    ("RuleEditor_ScopeAll", "All traffic", "Todo el tráfico", "全部流量"),
    ("RuleEditor_ScopeInternet", "Internet only", "Solo internet", "仅互联网"),
    ("RuleEditor_ScopeLocal", "Local network only", "Solo red local", "仅本地网络"),
    ("RuleEditor_SkipPcLimit", "Leave out of the whole-PC limit", "Excluir del límite del equipo", "不计入整机限速"),
    ("RuleEditor_LimitEachProcess", "Give each process the whole limit", "Dar el límite completo a cada proceso", "每个进程各自获得全部限额"),
    ("RuleEditor_LimitEachConnection", "Give each connection the whole limit", "Dar el límite completo a cada conexión", "每个连接各自获得全部限额"),
    ("RuleEditor_LimitEachConnectionHint", "Each connection the rule matches gets the rate on its own; they do not share it.", "Cada conexión que coincide con la regla recibe la velocidad por separado; no la comparten.", "规则匹配的每个连接各自获得该速率，不与其他连接共享。"),
    ("RuleEditor_EachProcessLocked", "This program only runs other apps, so each of its processes always gets the whole limit.", "Este programa solo ejecuta otras apps, así que cada proceso siempre recibe el límite completo.", "此程序仅用于运行其他应用，因此其每个进程始终各自获得全部限额。"),
    ("RuleEditor_IncludeChildren", "Include programs it starts", "Incluir los programas que inicia", "包括它启动的程序"),
    ("RuleEditor_IncludeChildrenHint", "Programs this program starts follow the rule and share its limit for as long as they run.", "Los programas que inicia siguen la regla y comparten su límite mientras se ejecutan.", "由该程序启动的程序在运行期间跟随此规则并共享其限额。"),
    ("RuleEditor_PortLabel", "Remote ports", "Puertos remotos", "远程端口"),
    ("RuleEditor_PortHint", "One port like 443, a range like 27015-27050, or a list like 80, 443, 8000-8100.", "Un puerto como 443, un rango como 27015-27050 o una lista como 80, 443, 8000-8100.", "单个端口如 443，范围如 27015-27050，或列表如 80, 443, 8000-8100。"),
    ("RuleEditor_PortMissing", "The port filter is empty or has a comma with no port beside it.", "El filtro de puertos está vacío o tiene una coma sin puerto al lado.", "端口筛选为空，或逗号旁缺少端口。"),
    ("RuleEditor_PortOutOfRange", "Ports go from 1 to 65535.", "Los puertos van de 1 a 65535.", "端口范围为 1 到 65535。"),
    ("RuleEditor_PortBackwards", "A port range is backwards. The lower port goes first.", "Un rango de puertos está al revés. El puerto menor va primero.", "端口范围写反了，较小的端口应在前。"),
    ("RuleEditor_BadPort", "Enter ports like 443, 27015-27050 or 80, 443, 8000-8100.", "Escribe puertos como 443, 27015-27050 o 80, 443, 8000-8100.", "请输入端口，如 443、27015-27050 或 80, 443, 8000-8100。"),
    ("RuleEditor_MoreHours", "Add hours", "Añadir horas", "添加时段"),
    ("RuleEditor_RemoveHours", "Remove", "Quitar", "移除"),
    ("RuleEditor_SpeedExampleHint", "Accepts 512, 2.5 MB/s, 512 KB/s, 500 Kbps or 20 Mbps.", "Acepta 512, 2.5 MB/s, 512 KB/s, 500 Kbps o 20 Mbps.", "可输入 512、2.5 MB/s、512 KB/s、500 Kbps 或 20 Mbps。"),
    ("RuleEditor_QuotaHint", "MB and GB count in thousands; MiB and GiB in 1024s. A plain number is MiB.", "MB y GB cuentan en millares; MiB y GiB en 1024. Un número sin unidad es MiB.", "MB 和 GB 按千进制，MiB 和 GiB 按 1024 进制；不带单位按 MiB 计。"),
    ("RuleEditor_NeedThrottleBits", "Enter the speed to slow it to, above 0 Kbps.", "Escribe la velocidad a la que ralentizarlo, por encima de 0 Kbps.", "请输入降速后的速度，须大于 0 Kbps。"),
    ("RuleEditor_AnyNetwork", "Any network", "Cualquier red", "任意网络"),
    ("RuleEditor_NoCap", "No data cap", "Sin límite de datos", "无流量上限"),
    ("RuleEditor_AllConnections", "All connections", "Todas las conexiones", "所有连接"),
    ("RuleEditor_NotSet", "Not set", "Sin definir", "未设置"),
    // ----- Rules list (1.3.1) ----------------------------------------------------------------
    ("Rules_Expired", "Expired", "Caducada", "已过期"),
    ("Rules_ScopeInternet", "Internet only", "Solo internet", "仅互联网"),
    ("Rules_ScopeLocal", "Local network only", "Solo red local", "仅本地网络"),
    ("Rules_PortHintShort", "Ports {0}", "Puertos {0}", "端口 {0}"),
    ("Rules_SkipPcHintShort", "Left out of whole-PC limit", "Fuera del límite del equipo", "不计入整机限速"),
    ("Rules_EachProcessHintShort", "Each process gets the whole limit", "Cada proceso recibe el límite completo", "每个进程各自获得全部限额"),
    ("Rules_EachConnectionHintShort", "Each connection gets the whole limit", "Cada conexión recibe el límite completo", "每个连接各自获得全部限额"),
    ("Rules_IncludeChildrenHintShort", "Includes programs it starts", "Incluye programas que inicia", "包括其启动的程序"),
    ("Rules_ColumnNote", "Note", "Nota", "备注"),
    ("Rules_ProgramNotFound", "Program not found", "Programa no encontrado", "找不到程序"),
    // ----- Real-time list --------------------------------------------------------------------
    ("ProcessList_NoLimit", "No limit", "Sin límite", "无限制"),
    ("ProcessList_GroupProcesses", "{0} processes", "{0} procesos", "{0} 个进程"),
    // ----- Tray & notices --------------------------------------------------------------------
    ("Tray_TooltipSpeeds", "↓ {0}  ↑ {1}", "↓ {0}  ↑ {1}", "↓ {0}  ↑ {1}"),
    ("Tray_SpeedsOnTop", "Speeds on top", "Velocidades encima", "置顶速度窗"),
    ("Notice_Dismiss", "Dismiss", "Descartar", "关闭"),
    ("Notice_SettingsSaved", "Settings saved.", "Configuración guardada.", "设置已保存。"),
    ("Notice_UndoHint", "Put it back", "Restaurar", "恢复"),
    // ----- Connection log (1.3.1) -------------------------------------------------------------
    ("Tab_ConnectionLog", "Connection log", "Registro de conexiones", "连接日志"),
    ("ConnLog_Title", "Connection log", "Registro de conexiones", "连接日志"),
    ("ConnLog_Subtitle", "Recent connections, newest first. Events are kept for 7 days; hosts follow the hourly history retention.", "Las conexiones más recientes primero. Los eventos se guardan 7 días; los hosts siguen la retención del historial por horas.", "最近的连接，最新在前。事件保留 7 天；主机随每小时历史记录的保留期保存。"),
    ("ConnLog_ViewEvents", "Events", "Eventos", "事件"),
    ("ConnLog_ViewHosts", "Hosts", "Hosts", "主机"),
    ("ConnLog_Last24Hours", "24 h", "24 h", "24 小时"),
    ("ConnLog_Last7Days", "7 days", "7 días", "7 天"),
    ("Hosts_SearchPlaceholder", "Filter by host or app.", "Filtrar por host o app.", "按主机或应用筛选。"),
    ("Hosts_ColumnHost", "Host", "Host", "主机"),
    ("Hosts_ColumnApps", "Apps", "Apps", "应用"),
    ("Hosts_ColumnReceived", "Received", "Recibido", "接收"),
    ("Hosts_ColumnSent", "Sent", "Enviado", "发送"),
    ("Hosts_ColumnConnections", "Connections", "Conexiones", "连接"),
    ("Hosts_ColumnLastSeen", "Last seen", "Visto por última vez", "最近出现"),
    ("Hosts_Empty", "No host history yet. Hosts appear after connections move traffic.", "Todavía no hay historial de hosts. Los hosts aparecen cuando las conexiones mueven tráfico.", "尚无主机历史。连接产生流量后会显示主机。"),
    ("Hosts_NoMatch", "No host matches the filter.", "Ningún host coincide con el filtro.", "没有主机匹配筛选条件。"),
    ("Hosts_Unavailable", "The service did not return the host history.", "El servicio no devolvió el historial de hosts.", "服务未返回主机历史。"),
    // ----- Connection quality and speed test ------------------------------------------------
    ("Settings_SectionQuality", "Connection quality", "Calidad de conexión", "连接质量"),
    ("Quality_Hint", "Latency tracking and speed tests. Tracking is off until you turn it on.", "Seguimiento de latencia y pruebas de velocidad. El seguimiento está desactivado hasta que lo actives.", "延迟跟踪和速度测试。跟踪默认关闭，开启后才会发送 ping。"),
    ("Quality_TrackLatency", "Track connection quality (ping)", "Seguir la calidad de la conexión (ping)", "跟踪连接质量（ping）"),
    ("Quality_TargetLabel", "Ping target", "Destino de ping", "Ping 目标"),
    ("Quality_TargetHint", "One IPv4 or IPv6 address, or leave it empty for automatic (8.8.8.8, then 9.9.9.9). Hostnames are not accepted.", "Una dirección IPv4 o IPv6, o déjalo vacío para automático (8.8.8.8 y luego 9.9.9.9). No se aceptan nombres de host.", "一个 IPv4 或 IPv6 地址，留空则自动选择（先用 8.8.8.8，再用 9.9.9.9）。不接受主机名。"),
    ("Quality_TargetInvalid", "Enter one IP address, like 8.8.8.8, or leave it empty.", "Escribe una dirección IP, como 8.8.8.8, o déjalo vacío.", "请输入一个 IP 地址，例如 8.8.8.8，或留空。"),
    ("Quality_BaseUrlLabel", "Speed test URL (advanced)", "URL de prueba de velocidad (avanzado)", "测速地址（高级）"),
    ("Quality_BaseUrlHint", "Leave empty for Cloudflare. Custom servers must support /__down?bytes= and /__up.", "Déjalo vacío para Cloudflare. Los servidores propios deben admitir /__down?bytes= y /__up.", "留空使用 Cloudflare。自定义服务器需支持 /__down?bytes= 和 /__up。"),
    ("Quality_BaseUrlInvalid", "Enter an http:// or https:// URL, or leave it empty.", "Escribe una URL http:// o https://, o déjalo vacío.", "请输入 http:// 或 https:// 地址，或留空。"),
    ("Quality_ScheduleLabel", "Speed test schedule", "Programación de prueba de velocidad", "测速计划"),
    ("Quality_ScheduleOff", "Off", "Desactivada", "关闭"),
    ("Quality_Schedule6h", "Every 6 hours", "Cada 6 horas", "每 6 小时"),
    ("Quality_ScheduleDaily", "Daily", "Diaria", "每天"),
    ("Quality_RunTest", "Run speed test", "Ejecutar prueba de velocidad", "运行测速"),
    ("Quality_Running", "Speed test running...", "Prueba de velocidad en curso...", "测速进行中..."),
    ("Quality_RunTestHint", "Uses about 25 MB download and 10 MB upload. Scheduled tests skip metered connections.", "Usa unos 25 MB de bajada y 10 MB de subida. Las pruebas programadas omiten conexiones medidas.", "约消耗 25 MB 下载和 10 MB 上传。定时测速会跳过按流量计费的连接。"),
    ("Quality_Save", "Save quality settings", "Guardar ajustes de calidad", "保存连接质量设置"),
    ("Quality_Saved", "Quality settings saved.", "Ajustes de calidad guardados.", "连接质量设置已保存。"),
    ("Quality_Unavailable", "Quality settings are unavailable.", "Los ajustes de calidad no están disponibles.", "连接质量设置不可用。"),
    ("Quality_LiveOff", "Tracking off", "Seguimiento desactivado", "跟踪已关闭"),
    ("Quality_LiveNoAnswer", "No ping answer yet", "Sin respuesta de ping todavía", "尚无 ping 响应"),
    ("Quality_LivePing", "Ping: {0} ms", "Ping: {0} ms", "Ping：{0} ms"),
    ("Quality_LiveJitter", "jitter {0} ms", "variación {0} ms", "抖动 {0} ms"),
    ("Quality_LiveLoss", "{0}% loss", "{0}% pérdida", "丢包 {0}%"),
    ("Quality_NoTests", "No speed tests yet.", "Todavía no hay pruebas de velocidad.", "尚无测速结果。"),
    ("Quality_LastResult", "{0} Mbps down, {1} Mbps up", "{0} Mbps bajada, {1} Mbps subida", "下载 {0} Mbps，上传 {1} Mbps"),
    ("Quality_LastTestFailed", "Speed test failed: {0}", "La prueba de velocidad falló: {0}", "测速失败：{0}"),
    ("History_QualityTitle", "Connection quality", "Calidad de conexión", "连接质量"),
    ("History_QualityOff", "Connection quality tracking is off. Turn it on in Settings > Connection quality.", "El seguimiento de calidad está desactivado. Actívalo en Ajustes > Calidad de conexión.", "连接质量跟踪已关闭，请在 设置 > 连接质量 中开启。"),
    ("History_QualityEmpty", "No latency samples yet.", "Todavía no hay muestras de latencia.", "尚无延迟样本。"),
    ("History_QualityLoss", "Loss: {0}%", "Pérdida: {0}%", "丢包：{0}%"),
    ("ConnLog_SearchPlaceholder", "Filter by app, host or rule…", "Filtrar por app, host o regla…", "按应用、主机或规则筛选…"),
    ("ConnLog_FilterAll", "All", "Todas", "全部"),
    ("ConnLog_FilterBlocked", "Blocked", "Bloqueadas", "已封禁"),
    ("ConnLog_FilterWaiting", "Waiting", "En espera", "等待中"),
    ("ConnLog_ActionBlocked", "Blocked", "Bloqueada", "已封禁"),
    ("ConnLog_ActionWaiting", "Waiting", "En espera", "等待中"),
    ("ConnLog_ActionEstablished", "Connected", "Conectada", "已连接"),
    ("ConnLog_ColumnTime", "Time", "Hora", "时间"),
    ("ConnLog_ColumnAction", "Action", "Acción", "操作"),
    ("ConnLog_ColumnProtocol", "Protocol", "Protocolo", "协议"),
    ("ConnLog_ColumnRemote", "Remote", "Destino", "远程地址"),
    ("ConnLog_ColumnRule", "Rule", "Regla", "规则"),
    ("ConnLog_Copy", "Copy", "Copiar", "复制"),
    ("ConnLog_Clear", "Clear", "Limpiar", "清空"),
    ("ConnLog_Copied", "Copied {0} entries to the clipboard.", "Se copiaron {0} entradas al portapapeles.", "已将 {0} 条记录复制到剪贴板。"),
    ("ConnLog_CopiedOne", "Copied 1 entry to the clipboard.", "Se copió 1 entrada al portapapeles.", "已将 1 条记录复制到剪贴板。"),
    ("ConnLog_CopyFailed", "Couldn't copy to the clipboard: {0}", "No se pudo copiar al portapapeles: {0}", "无法复制到剪贴板：{0}"),
    ("ConnLog_Empty", "No connections match. Try another search or filter.", "Ninguna conexión coincide. Prueba otra búsqueda u otro filtro.", "没有匹配的连接。请换个搜索词或筛选条件。"),
    ("ConnLog_EmptyYet", "No connections yet. New ones show up here as apps make them.", "Todavía no hay conexiones. Las nuevas aparecerán aquí a medida que las aplicaciones las abran.", "还没有连接。应用建立新连接时会显示在这里。"),
    ("ConnLog_CopyHint", "Copies the selected rows, or every row showing when none are selected", "Copia las filas seleccionadas, o todas las visibles si no hay ninguna", "复制已选行；未选择时复制所有可见行"),
    ("ConnLog_ClearHint", "Empties this list. The service keeps its own log.", "Vacía esta lista. El servicio conserva su propio registro.", "清空此列表。服务自己的日志会保留。"),
    ("ConnLog_RuleAskMode", "Ask mode", "Modo de pregunta", "询问模式"),
    ("Empty_NotConnected", "Not connected to the OpenNetLimit-RS service, so there's nothing to show yet. This fills in as soon as it's back.", "No hay conexión con el servicio de OpenNetLimit-RS, así que todavía no hay nada que mostrar. Se llenará en cuanto vuelva.", "尚未连接到 OpenNetLimit-RS 服务，暂无内容可显示。服务恢复后会自动填充。"),
    // ----- History retention (1.3.1) ----------------------------------------------------------
    ("Settings_RetentionDays", "{0} days", "{0} días", "{0} 天"),
    ("Settings_HistoryHourly", "Keep hourly detail", "Guardar el detalle por hora", "保留每小时明细"),
    ("Settings_HistoryDaily", "Keep daily totals", "Guardar los totales diarios", "保留每日总量"),
    ("Settings_HistoryAlways", "Always", "Siempre", "始终保留"),
    ("Settings_HistoryHint", "The 24-hour chart uses hourly detail. Longer ones use daily totals, which take far less room. What's older than this is removed once a day.", "El gráfico de 24 horas usa el detalle por hora. Los más largos usan los totales diarios, que ocupan mucho menos. Lo que sea más antiguo se elimina una vez al día.", "24 小时图表使用每小时明细。更长的时间段使用每日总量，占用空间小得多。超过期限的数据每天清理一次。"),
    ("History_Saved", "History retention saved.", "Se guardó la retención del historial.", "历史保留期限已保存。"),
    ("History_RemovesHourly", "The next cleanup, after {1}, removes hourly detail older than {0} days.", "La próxima limpieza, después del {1}, eliminará el detalle por hora de más de {0} días.", "下次清理（{1} 之后）会删除超过 {0} 天的每小时明细。"),
    ("History_RemovesDaily", "The next cleanup, after {1}, removes daily totals older than {0} days.", "La próxima limpieza, después del {1}, eliminará los totales diarios de más de {0} días.", "下次清理（{1} 之后）会删除超过 {0} 天的每日总量。"),
    ("History_RemovesBoth", "The next cleanup, after {2}, removes hourly detail older than {0} days and daily totals older than {1} days.", "La próxima limpieza, después del {2}, eliminará el detalle por hora de más de {0} días y los totales diarios de más de {1} días.", "下次清理（{2} 之后）会删除超过 {0} 天的每小时明细和超过 {1} 天的每日总量。"),
    ("History_Restored", "Traffic history is kept as long as before. Nothing was removed.", "El historial de tráfico se guarda tanto tiempo como antes. No se eliminó nada.", "流量历史的保留时间已恢复原样，没有删除任何数据。"),
    ("History_RestoredLate", "Traffic history is kept as long as before, but the cleanup at {0} had already removed the older part.", "El historial de tráfico se guarda tanto tiempo como antes, pero la limpieza del {0} ya había eliminado la parte más antigua.", "流量历史的保留时间已恢复原样，但 {0} 的清理已删除较早的部分。"),
    ("Problem_NotSaved", "What you changed is in force but couldn't be saved to {0}, so a restart will lose it: {1}", "Lo que cambiaste ya se aplica, pero no se pudo guardar en {0}, así que se perderá al reiniciar: {1}", "所做的更改已生效，但无法保存到 {0}，重启后会丢失：{1}"),
    ("Settings_AutoPauseReadOnly", "To change this, run OpenNetLimit-RS as administrator with the service connected.", "Para cambiar esto, ejecuta OpenNetLimit-RS como administrador con el servicio conectado.", "若要更改，请以管理员身份运行 OpenNetLimit-RS 并连接服务。"),
    ("Settings_InvalidServiceResponse", "The service sent back something OpenNetLimit-RS couldn't read.", "El servicio respondió algo que OpenNetLimit-RS no pudo leer.", "服务返回了 OpenNetLimit-RS 无法读取的内容。"),
    // ----- Limit-overrun notices (1.3.1) ------------------------------------------------------
    ("Overrun_Title", "Limit didn't hold", "El límite no se cumplió", "限速未生效"),
    ("Overrun_DownloadVerb", "downloaded", "descargó", "下载了"),
    ("Overrun_UploadVerb", "uploaded", "subió", "上传了"),
    ("Overrun_BothVerb", "moved data", "transfirió datos", "传输了数据"),
    ("Overrun_UnknownApp", "Unknown app", "App desconocida", "未知应用"),
    ("Overrun_Body", "{0} {1} at {2}, past its {3} limit.", "{0} {1} a {2}, por encima de su límite de {3}.", "{0} {1}，速度达到 {2}，超过了 {3} 的限制。"),
    ("Overrun_BodyAdapter", "{0} {1} at {2}, past its {3} limit on {4}.", "{0} {1} a {2}, por encima de su límite de {3} en {4}.", "{0} {1}，速度达到 {2}，超过了 {3} 的限制（适配器：{4}）。"),
    // ----- Diagnostics bundle warnings and cautions (1.3.1) -----------------------------------
    ("Diagnose_Cautions", "Check this on your PC: {0}", "Revisa esto en tu PC: {0}", "请检查此电脑上的情况：{0}"),
    ("Caution_VirusTotalKeyReadable", "Every account on this PC can read the VirusTotal key in {0}. Save the key with \"onl virustotal-key set\" in an Administrator terminal, then remove the variable and restart the service.", "Cualquier cuenta de este PC puede leer la clave de VirusTotal en {0}. Guarda la clave con \"onl virustotal-key set\" en un terminal de administrador, luego quita la variable y reinicia el servicio.", "本机的任何账户都能读取 {0} 中的 VirusTotal 密钥。请在管理员终端中用「onl virustotal-key set」保存密钥，然后删除该变量并重启服务。"),
    ("Caution_VirusTotalKeyReadableSaved", "Every account on this PC can read the VirusTotal key in {0}. The service uses the saved key and ignores this one, so remove the variable.", "Cualquier cuenta de este PC puede leer la clave de VirusTotal en {0}. El servicio usa la clave guardada e ignora esta, así que quita la variable.", "本机的任何账户都能读取 {0} 中的 VirusTotal 密钥。服务使用已保存的密钥并忽略此密钥，因此请删除该变量。"),
    ("DiagnoseWarning_NoAnswer", "The service didn't answer {0}.", "El servicio no respondió a {0}.", "服务没有响应 {0}。"),
    ("DiagnoseWarning_ErrorAnswer", "The service answered {0} with an error: {1}", "El servicio respondió a {0} con un error: {1}", "服务对 {0} 返回了错误：{1}"),
    ("DiagnoseWarning_Fetch", "Could not fetch {0}: {1}", "No se pudo obtener {0}: {1}", "无法获取 {0}：{1}"),
    ("DiagnoseWarning_File", "Could not read {0}: {1}", "No se pudo leer {0}: {1}", "无法读取 {0}：{1}"),
    // ----- New-app alerts and global shortcuts -----------------------------------------------
    ("Settings_SectionAlertsShortcuts", "Alerts & shortcuts", "Alertas y atajos", "提醒和快捷键"),
    ("Settings_NewAppAlerts", "Tell me when an app connects for the first time", "Avisarme cuando una app se conecte por primera vez", "应用首次联网时提醒我"),
    ("Settings_NewAppAlertsHint", "Existing apps are remembered silently. Each new app is announced once with a tray notification and an app.firstSeen plugin event.", "Las apps existentes se recuerdan en silencio. Cada app nueva se anuncia una vez con una notificación de la bandeja y un evento app.firstSeen.", "已有应用会静默记住。每个新应用只通知一次，通过托盘通知和 app.firstSeen 插件事件。"),
    ("Settings_NewAppAlertsSaved", "New-app alerts saved.", "Alertas de apps nuevas guardadas.", "新应用提醒已保存。"),
    ("Settings_NewAppAlertsFailed", "Couldn't save the alert setting.", "No se pudo guardar el ajuste de alertas.", "无法保存提醒设置。"),
    ("Settings_NewAppAlertsRecent", "Recent first connections", "Primeras conexiones recientes", "最近的首次连接"),
    ("Settings_NewAppAlertsNone", "No new apps yet.", "Todavía no hay apps nuevas.", "尚无新应用。"),
    ("Settings_ShortcutsTitle", "Global shortcuts", "Atajos globales", "全局快捷键"),
    ("Settings_ShortcutsHint", "Work while OpenNetLimit-RS runs, including in the tray. Use Ctrl, Alt or Shift plus a letter, number or F1-F24; leave a box empty to turn that shortcut off.", "Funcionan mientras OpenNetLimit-RS se ejecuta, también en la bandeja. Usa Ctrl, Alt o Shift más una letra, número o F1-F24; deja un cuadro vacío para desactivar ese atajo.", "OpenNetLimit-RS 运行时（包括在托盘中）生效。使用 Ctrl、Alt 或 Shift 加字母、数字或 F1-F24；留空可关闭该快捷键。"),
    ("Hotkey_PauseResume", "Pause or resume", "Pausar o reanudar", "暂停或继续"),
    ("Hotkey_ShowWindow", "Show the window", "Mostrar la ventana", "显示窗口"),
    ("Hotkey_SpeedsOnTop", "Speeds on top", "Velocidades encima", "网速置顶"),
    ("Settings_ShortcutsSave", "Save shortcuts", "Guardar atajos", "保存快捷键"),
    ("Settings_ShortcutsSaved", "Shortcuts saved.", "Atajos guardados.", "快捷键已保存。"),
    ("Settings_ShortcutsInvalid", "Use Ctrl, Alt or Shift plus a letter, number or F1-F24, like Ctrl+Alt+P.", "Usa Ctrl, Alt o Shift más una letra, número o F1-F24, como Ctrl+Alt+P.", "使用 Ctrl、Alt 或 Shift 加字母、数字或 F1-F24，例如 Ctrl+Alt+P。"),
    ("Settings_ShortcutsFailed", "Couldn't save shortcuts: {0}", "No se pudieron guardar los atajos: {0}", "无法保存快捷键：{0}"),
    ("Settings_ShortcutsDefaults", "Reset to defaults", "Restablecer predeterminados", "恢复默认"),
    ("Alert_NewAppTitle", "New app online", "Nueva app en línea", "新应用已联网"),
    ("Alert_NewAppBody", "{0} connected to the internet for the first time.", "{0} se conectó a Internet por primera vez.", "{0} 首次连接到互联网。"),
    // ----- Friendly IP names ----------------------------------------------------------------
    ("ConnLog_IpNames", "IP names", "Nombres de IP", "IP 名称"),
    ("ConnLog_IpNamesHint", "Give IP addresses friendly names shown in connections and history.", "Da nombres amigables a las direcciones IP para verlas en conexiones e historial.", "为 IP 地址设置友好名称，显示在连接和历史记录中。"),
    ("IpNames_Title", "IP names", "Nombres de IP", "IP 名称"),
    ("IpNames_Subtitle", "Friendly names for IPv4 and IPv6 addresses. They replace raw addresses in open connections, connection log events and host history.", "Nombres amigables para direcciones IPv4 e IPv6. Sustituyen a las direcciones en conexiones abiertas, eventos del registro de conexiones e historial de hosts.", "IPv4 和 IPv6 地址的友好名称。它们会替换打开的连接、连接日志事件和主机历史中的原始地址。"),
    ("IpNames_Address", "IP address", "Dirección IP", "IP 地址"),
    ("IpNames_Name", "Name", "Nombre", "名称"),
    ("IpNames_AddressHint", "192.168.1.10 or 2001:db8::10", "192.168.1.10 o 2001:db8::10", "192.168.1.10 或 2001:db8::10"),
    ("IpNames_NameHint", "Home server", "Servidor de casa", "家庭服务器"),
    ("IpNames_Add", "Save name", "Guardar nombre", "保存名称"),
    ("IpNames_Edit", "Edit", "Editar", "编辑"),
    ("IpNames_Remove", "Remove", "Quitar", "移除"),
    ("IpNames_Empty", "No named IP addresses yet.", "Todavía no hay direcciones IP con nombre.", "尚无已命名的 IP 地址。"),
    ("IpNames_ColumnAddress", "IP address", "Dirección IP", "IP 地址"),
    ("IpNames_ColumnName", "Name", "Nombre", "名称"),
    ("IpNames_Saved", "IP names saved.", "Nombres de IP guardados.", "IP 名称已保存。"),
    ("IpNames_Unavailable", "IP names are unavailable.", "Los nombres de IP no están disponibles.", "IP 名称不可用。"),
    ("IpNames_InvalidAddress", "Enter one IPv4 or IPv6 address, like 192.168.1.10.", "Escribe una dirección IPv4 o IPv6, como 192.168.1.10.", "请输入一个 IPv4 或 IPv6 地址，例如 192.168.1.10。"),
    ("IpNames_InvalidName", "Enter a name of 1 to 64 characters.", "Escribe un nombre de 1 a 64 caracteres.", "请输入 1 到 64 个字符的名称。"),
    // ----- Advanced URL logging -------------------------------------------------------------
    ("Settings_SectionAdvanced", "Advanced", "Avanzado", "高级"),
    ("UrlLog_Hint", "Advanced mode records hostnames seen in TLS and DNS, plus full URLs for unencrypted HTTP requests, in both directions. HTTPS paths and queries stay encrypted and are not logged. Entries stay in traffic.db for 7 days.", "El modo avanzado registra los nombres de host vistos en TLS y DNS, y las URL completas de solicitudes HTTP sin cifrar, en ambas direcciones. Las rutas y consultas HTTPS siguen cifradas y no se registran. Las entradas se guardan en traffic.db durante 7 días.", "高级模式会记录 TLS 和 DNS 中出现的主机名，以及双方未加密 HTTP 请求的完整 URL。HTTPS 路径和查询仍保持加密，不会被记录。条目在 traffic.db 中保留 7 天。"),
    ("UrlLog_Toggle", "Log URLs (advanced)", "Registrar URL (avanzado)", "记录 URL（高级）"),
    ("UrlLog_Unavailable", "The URL log is unavailable.", "El registro de URL no está disponible.", "URL 日志不可用。"),
    ("UrlLog_Saved", "URL logging setting saved.", "Ajuste de registro de URL guardado.", "URL 记录设置已保存。"),
    ("UrlLog_Cleared", "URL log cleared.", "Registro de URL borrado.", "URL 日志已清空。"),
    ("UrlLog_Clear", "Clear URL log", "Borrar registro de URL", "清空 URL 日志"),
    ("UrlLog_Off", "URL logging is off. Turn it on to record hostnames and plaintext HTTP URLs.", "El registro de URL está desactivado. Actívalo para registrar nombres de host y URL HTTP sin cifrar.", "URL 记录已关闭。开启后会记录主机名和明文 HTTP URL。"),
    ("UrlLog_Empty", "No URLs recorded yet.", "Todavía no hay URL registradas.", "尚未记录 URL。"),
    ("UrlLog_NoMatch", "No URL matches the filter.", "Ninguna URL coincide con el filtro.", "没有匹配的 URL。"),
    ("UrlLog_SearchPlaceholder", "Filter by URL, host or app.", "Filtrar por URL, host o app.", "按 URL、主机或应用筛选。"),
    ("UrlLog_ColumnTime", "Time", "Hora", "时间"),
    ("UrlLog_ColumnDirection", "Direction", "Dirección", "方向"),
    ("UrlLog_ColumnProcess", "Process", "Proceso", "进程"),
    ("UrlLog_ColumnHost", "Host", "Host", "主机"),
    ("UrlLog_ColumnUrl", "URL", "URL", "URL"),
    ("UrlLog_DirectionOut", "Out", "Salida", "出站"),
    ("UrlLog_DirectionIn", "In", "Entrada", "入站"),
    ("ConnLog_ViewUrls", "URLs", "URL", "URL"),
];

fn lookup_in(entries: &'static [(&'static str, &'static str)], key: &str) -> Option<&'static str> {
    entries
        .binary_search_by(|(k, _)| k.cmp(&key))
        .ok()
        .map(|i| entries[i].1)
}

fn pick_language(lang: Lang, row: &'static (&'static str, &'static str, &'static str, &'static str)) -> Option<&'static str> {
    match lang {
        Lang::En => Some(row.1),
        Lang::Es => Some(row.2),
        Lang::Zh => Some(row.3),
    }
}

fn lookup_extra(lang: Lang, key: &str) -> Option<&'static str> {
    EXTRA
        .iter()
        .find(|(k, _, _, _)| *k == key)
        .and_then(|row| pick_language(lang, row))
        .or_else(|| {
            FEATURE_STRINGS
                .iter()
                .find(|(k, _, _, _)| *k == key)
                .and_then(|row| pick_language(lang, row))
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
    fn every_feature_string_has_all_three_languages() {
        for (key, en, es, zh) in FEATURE_STRINGS {
            assert!(!en.trim().is_empty(), "{key} has no English text");
            assert!(!es.trim().is_empty(), "{key} has no Spanish text");
            assert!(!zh.trim().is_empty(), "{key} has no Chinese text");
            assert_ne!(en, es, "{key} Spanish is still English");
            assert_ne!(en, zh, "{key} Chinese is still English");
            assert_eq!(text(Lang::En, key), *en, "{key}");
        }
    }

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
