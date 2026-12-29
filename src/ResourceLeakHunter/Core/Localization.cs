using System.Globalization;
using ResourceLeakHunter.Models;

namespace ResourceLeakHunter.Core;

public static class Localization
{
    private static readonly Dictionary<string, (string Ru, string En)> Texts = new()
    {
        ["brand_sub"] = (
            "Поиск утечек памяти, дескрипторов, процессов и дисковых аномалий",
            "Detects gradual memory, handle, child-process & disk I/O leaks"
        ),
        ["status_live"] = ("Мониторинг", "Monitoring"),
        ["status_paused"] = ("Пауза", "Paused"),
        ["pause"] = ("Пауза", "Pause"),
        ["resume"] = ("Продолжить", "Resume"),
        ["scan_now"] = ("Снимок", "Scan Now"),
        ["settings"] = ("Настройки", "Settings"),
        ["kpi_anom"] = ("Аномалии", "Anomalies"),
        ["kpi_proc"] = ("Процессы / Службы", "Processes / Services"),
        ["kpi_hist"] = ("Окно истории", "History Window"),
        ["kpi_db"] = ("Размер истории", "History Size"),
        ["crit"] = ("крит.", "crit"),
        ["warn"] = ("предупр.", "warn"),
        ["services_word"] = ("служб", "services"),
        ["snapshots_word"] = ("снимков", "snapshots"),
        ["points_word"] = ("тчк", "pts"),
        ["disk_store"] = ("GZip на диске", "GZip on disk"),
        ["kb"] = ("КБ", "KB"),
        ["mb"] = ("МБ", "MB"),
        ["mbs"] = ("МБ/с", "MB/s"),
        ["tab_anomalies"] = ("Аномалии", "Anomalies"),
        ["tab_processes"] = ("Процессы", "Processes"),
        ["filter_all"] = ("Все", "All"),
        ["filter_ram"] = ("RAM", "RAM"),
        ["filter_svc"] = ("Службы", "Services"),
        ["filter_handles"] = ("Дескрипторы", "Handles"),
        ["filter_children"] = ("Дочерние", "Children"),
        ["filter_disk"] = ("Диск", "Disk"),
        ["search_hint"] = ("Поиск по имени или PID…", "Search name or PID…"),
        ["services_only"] = ("Только службы", "Services only"),
        ["th_sev"] = ("Уровень", "Severity"),
        ["th_type"] = ("Тип", "Type"),
        ["th_proc"] = ("Процесс / Служба", "Process / Service"),
        ["th_trend"] = ("Тренд", "Trend"),
        ["th_details"] = ("Детали", "Details"),
        ["th_pid"] = ("PID", "PID"),
        ["th_service"] = ("Служба", "Service"),
        ["th_ram"] = ("RAM (МБ)", "RAM (MB)"),
        ["th_ram_delta"] = ("Δ RAM", "Δ RAM"),
        ["th_handles"] = ("Handles", "Handles"),
        ["th_handles_delta"] = ("Δ Handles", "Δ Handles"),
        ["th_children"] = ("Дети", "Children"),
        ["th_disk"] = ("Диск (МБ/с)", "Disk (MB/s)"),
        ["th_alerts"] = ("Аномалии", "Alerts"),
        ["empty_anom_title"] = ("Аномалий пока не обнаружено", "No anomalies detected yet"),
        ["empty_anom_desc"] = (
            "Идёт сбор истории для отличия реальных утечек от обычного шума. Подождите накопления снимков.",
            "History is being collected to separate real leaks from normal noise. Wait for more snapshots to accumulate."
        ),
        ["close"] = ("Закрыть", "Close"),
        ["cancel"] = ("Отмена", "Cancel"),
        ["save"] = ("Сохранить", "Save"),
        ["settings_title"] = ("Настройки", "Settings"),
        ["lbl_interval"] = ("Интервал сбора", "Collection interval"),
        ["lbl_window"] = ("Окно анализа истории", "History analysis window"),
        ["lbl_sensitivity"] = ("Чувствительность детекции", "Detection sensitivity"),
        ["sens_sensitive"] = ("Чувствительная (быстрые сигналы)", "Sensitive (faster alerts)"),
        ["sens_balanced"] = ("Сбалансированная (рекомендуется)", "Balanced (recommended)"),
        ["sens_strict"] = ("Строгая (минимум ложных)", "Strict (fewer false positives)"),
        ["lbl_clear_title"] = ("История мониторинга", "Monitoring history"),
        ["lbl_clear_desc"] = ("Удалить все сохранённые снимки с диска", "Delete all saved snapshots from disk"),
        ["clear_db"] = ("Очистить историю", "Clear History"),
        ["clear_confirm"] = (
            "Удалить всю накопленную историю мониторинга?",
            "Delete all saved monitoring history?"
        ),
        ["cleared_msg"] = ("История очищена", "History cleared"),
        ["saved_msg"] = ("Настройки сохранены", "Settings saved"),
        ["export_ok"] = ("Отчёт сохранён: ", "Report saved: "),
        ["export_err"] = ("Ошибка экспорта: ", "Export failed: "),
        ["chart_ram"] = ("Приватная память (RAM, МБ)", "Private Memory (RAM, MB)"),
        ["chart_handles"] = ("Дескрипторы (Handles)", "OS Handles"),
        ["chart_children"] = ("Дочерние процессы", "Child Processes"),
        ["chart_disk"] = ("Нагрузка на диск (МБ/с)", "Disk I/O (MB/s)"),
        ["cur"] = ("тек.", "cur"),
        ["min"] = ("мин.", "min"),
        ["max"] = ("макс.", "max"),
        ["active_anom"] = ("Активные аномалии", "Active anomalies"),
        ["no_active_anom"] = (
            "Для этого процесса аномалий не зафиксировано.",
            "No anomalies detected for this process."
        ),
        ["waiting"] = ("Ожидание первого снимка…", "Waiting for first snapshot…"),
        ["last_tick"] = ("Последний снимок:", "Last snapshot:"),
        ["ticks"] = ("тиков", "ticks"),
        ["report_title"] = (
            "ResourceLeakHunter — Отчёт об аномалиях",
            "ResourceLeakHunter — Anomaly Report"
        ),
        ["report_generated"] = ("Сгенерировано", "Generated"),
        ["tray_open"] = ("Открыть", "Open"),
        ["tray_exit"] = ("Выход", "Exit"),
        ["tray_hint"] = (
            "ResourceLeakHunter продолжает мониторинг в трее.",
            "ResourceLeakHunter keeps monitoring in the tray."
        ),
        ["info_company"] = ("Издатель", "Publisher"),
        ["info_path"] = ("Путь", "Path"),
        ["info_uptime"] = ("Аптайм", "Uptime"),
        ["info_threads"] = ("Потоки", "Threads"),
        ["info_priority"] = ("Приоритет", "Priority"),
        ["info_children"] = ("Дочерние сейчас", "Live children"),
        ["lbl_actions"] = ("Действия", "Actions"),
        ["lbl_cause"] = ("Что происходит", "What's happening"),
        ["lbl_forecast"] = ("Прогноз", "Forecast"),
        ["lbl_advice"] = ("Что сделать", "What to do"),
        ["act_open_folder"] = ("Папка", "Open Folder"),
        ["act_restart_svc"] = ("Рестарт службы", "Restart Service"),
        ["act_lower_prio"] = ("Ниже приоритет", "Lower Priority"),
        ["act_normal_prio"] = ("Обычн. приоритет", "Normal Priority"),
        ["act_kill"] = ("Завершить", "End Process"),
        ["act_kill_tree"] = ("Завершить дерево", "End Tree"),
        ["act_copy"] = ("Копировать", "Copy"),
        ["act_ignore"] = ("Не следить", "Ignore"),
        ["act_unignore"] = ("Вернуть в слежение", "Unignore"),
        ["act_no_path"] = ("Не удалось определить путь к файлу", "Could not resolve executable path"),
        ["act_no_service"] = ("Служба не найдена", "No Windows service associated"),
        ["act_opened"] = ("Папка открыта в Проводнике", "Opened folder in Explorer"),
        ["act_prio_lowered"] = ("Приоритет снижен до BelowNormal", "Priority lowered to BelowNormal"),
        ["act_prio_normal"] = ("Приоритет возвращён к Normal", "Priority restored to Normal"),
        ["act_killed"] = ("Процесс завершён", "Process terminated"),
        ["act_tree_killed"] = ("Дерево процессов завершено", "Process tree terminated"),
        ["act_svc_restarting"] = ("Перезапуск службы:", "Restarting service:"),
        ["act_copied"] = ("Диагностика скопирована в буфер обмена", "Diagnostics copied to clipboard"),
        ["act_ignored"] = ("Добавлено в исключения:", "Added to ignore list:"),
        ["act_unignored"] = ("Удалено из исключений:", "Removed from ignore list:"),
        ["confirm_kill"] = (
            "Завершить процесс {0} (PID {1})? Несохранённые данные могут быть потеряны.",
            "Terminate {0} (PID {1})? Unsaved data may be lost."
        ),
        ["confirm_kill_protected"] = (
            "ВНИМАНИЕ: {0} — системный процесс Windows! Его завершение может вызвать сбой системы. Всё равно продолжить?",
            "WARNING: {0} is a Windows system process! Terminating it may crash Windows. Continue anyway?"
        ),
        ["confirm_restart_svc"] = (
            "Перезапустить службу Windows «{0}»? (Потребуются права администратора)",
            "Restart Windows service '{0}'? (Administrator prompt will appear)"
        ),
        ["lbl_ignored_title"] = ("Исключения аномалий", "Ignored processes"),
        ["clear_ignored"] = ("Сбросить", "Clear"),
        ["ignored_cleared"] = ("Список исключений очищен", "Ignore list cleared"),
        ["closed_badge"] = ("ЗАКРЫТ", "CLOSED"),
        ["closed_at"] = ("Закрыт в", "Closed at"),
        ["active_only"] = ("Только активные", "Active only"),
        ["proc_closed_msg"] = ("Процесс был закрыт снаружи.", "Process was closed externally."),
        ["lbl_handles_section"] = ("Открытые дескрипторы", "Open handles"),
        ["btn_inspect_handles"] = ("Показать дескрипторы", "Inspect handles"),
        ["h_loading"] = ("Сканирование открытых дескрипторов…", "Scanning open handles…"),
        ["h_access_denied"] = (
            "Требуются права администратора, чтобы прочитать дескрипторы этого процесса.",
            "Administrator privileges are required to inspect handles of this process."
        ),
        ["h_open_failed"] = ("Не удалось открыть процесс", "Could not open process"),
        ["h_summary"] = ("Проверено {0} из {1} дескрипторов", "Inspected {0} of {1} handles"),
        ["h_types_title"] = ("Типы ресурсов (для чего используются)", "Resource types (what they are for)"),
        ["h_objects_title"] = ("Конкретные открытые объекты (файлы, реестр, IPC)", "Concrete open objects (files, registry, IPC)"),
        ["h_no_named"] = (
            "Именованных объектов (файлов/ключей реестра) в выборке не найдено.",
            "No named objects (files / registry keys) found in sample."
        ),
        ["h_truncated"] = ("(показана часть)", "(partial sample)"),
    };

    public static string NormalizeLang(string? lang) =>
        !string.IsNullOrEmpty(lang) && lang.StartsWith("en", StringComparison.OrdinalIgnoreCase)
            ? "en"
            : "ru";

    public static string T(string key, string lang)
    {
        var l = NormalizeLang(lang);
        if (Texts.TryGetValue(key, out var pair))
            return l == "en" ? pair.En : pair.Ru;
        return key;
    }

    public static string FormatDuration(double seconds, string lang)
    {
        var l = NormalizeLang(lang);
        var sec = Math.Max(0, (int)Math.Round(seconds));
        if (l == "en")
        {
            if (sec < 60) return $"{sec}s";
            if (sec < 3600) return $"{sec / 60}m {sec % 60}s";
            return $"{sec / 3600}h {(sec % 3600) / 60}m";
        }
        if (sec < 60) return $"{sec}с";
        if (sec < 3600) return $"{sec / 60}м {sec % 60}с";
        return $"{sec / 3600}ч {(sec % 3600) / 60}м";
    }

    public static string FormatAnomalyTitle(AnomalyKind kind, string lang)
    {
        var en = NormalizeLang(lang) == "en";
        return kind switch
        {
            AnomalyKind.RamLeak => en ? "RAM Leak" : "Утечка RAM",
            AnomalyKind.ServiceRamLeak => en ? "Service Memory Leak" : "Утечка памяти службы",
            AnomalyKind.HandleLeak => en ? "Handle Leak" : "Утечка дескрипторов",
            AnomalyKind.ChildExplosion => en ? "Child Process Growth" : "Рост дочерних процессов",
            AnomalyKind.SustainedDiskIo => en ? "Sustained Disk I/O" : "Постоянная нагрузка на диск",
            _ => kind.ToString()
        };
    }

    public static string FormatAnomalySummary(Anomaly a, string lang)
    {
        var en = NormalizeLang(lang) == "en";
        var inv = CultureInfo.InvariantCulture;

        return a.Kind switch
        {
            AnomalyKind.RamLeak or AnomalyKind.ServiceRamLeak => en
                ? string.Format(
                    inv,
                    "Memory grew by +{0:F1} MB ({1:F1} MB/h, R²={2:F2}, rising in {3:F0}% of steps)",
                    a.DeltaValue, a.SlopePerHour, a.RSquared, a.MonotonicRatio * 100)
                : string.Format(
                    inv,
                    "Память выросла на +{0:F1} МБ ({1:F1} МБ/ч, R²={2:F2}, рост в {3:F0}% шагов)",
                    a.DeltaValue, a.SlopePerHour, a.RSquared, a.MonotonicRatio * 100),

            AnomalyKind.HandleLeak => en
                ? string.Format(
                    inv,
                    "Handles grew by +{0} ({1:F0}/h, R²={2:F2}, rising in {3:F0}% of steps)",
                    (int)Math.Round(a.DeltaValue), a.SlopePerHour, a.RSquared, a.MonotonicRatio * 100)
                : string.Format(
                    inv,
                    "Дескрипторы выросли на +{0} ({1:F0}/ч, R²={2:F2}, рост в {3:F0}% шагов)",
                    (int)Math.Round(a.DeltaValue), a.SlopePerHour, a.RSquared, a.MonotonicRatio * 100),

            AnomalyKind.ChildExplosion => en
                ? string.Format(
                    inv,
                    "Child processes: {0} → {1} (max {2}, +{3:F1}/h)",
                    (int)a.StartValue, (int)a.CurrentValue,
                    (int)(a.Series.Count > 0 ? a.Series.Max(p => p.Value) : a.CurrentValue),
                    a.SlopePerHour)
                : string.Format(
                    inv,
                    "Дочерние процессы: {0} → {1} (макс. {2}, +{3:F1}/ч)",
                    (int)a.StartValue, (int)a.CurrentValue,
                    (int)(a.Series.Count > 0 ? a.Series.Max(p => p.Value) : a.CurrentValue),
                    a.SlopePerHour),

            AnomalyKind.SustainedDiskIo => en
                ? string.Format(
                    inv,
                    "Avg speed {0:F1} MB/s, total {1:F0} MB (busy in {2:F0}% of intervals)",
                    a.Series.Count > 0 ? a.Series.Average(p => p.Value) : a.CurrentValue,
                    a.DeltaValue,
                    a.MonotonicRatio * 100)
                : string.Format(
                    inv,
                    "Средняя скорость {0:F1} МБ/с, всего {1:F0} МБ (активен в {2:F0}% интервалов)",
                    a.Series.Count > 0 ? a.Series.Average(p => p.Value) : a.CurrentValue,
                    a.DeltaValue,
                    a.MonotonicRatio * 100),

            _ => string.Empty
        };
    }

    public static string FormatAnomalyCause(Anomaly a, string lang)
    {
        bool en = NormalizeLang(lang) == "en";
        return a.Kind switch
        {
            AnomalyKind.RamLeak => en
                ? "The process keeps allocating private memory without releasing it back to Windows (possible memory leak, unbounded cache, or retained objects)."
                : "Процесс постоянно выделяет приватную память и не возвращает её системе (возможна утечка памяти, бесконечный кэш или накопление объектов).",

            AnomalyKind.ServiceRamLeak => en
                ? $"Windows service '{a.ServiceName}' is steadily consuming more memory over time (long-running background service leak or growing internal queue)."
                : $"Служба Windows «{a.ServiceName}» стабильно увеличивает потребление памяти (утечка в фоновой службе или рост внутренней очереди).",

            AnomalyKind.HandleLeak => en
                ? "The process opens OS handles (files, sockets, registry keys, events, mutexes, or GDI/thread handles) and does not close them. At ~10,000 handles apps often freeze or fail to open new files."
                : "Процесс открывает системные дескрипторы (файлы, сокеты, ключи реестра, события, мьютексы или потоки) и не закрывает их. При ~10 000 дескрипторов приложение может зависнуть или перестать открывать файлы.",

            AnomalyKind.ChildExplosion => en
                ? "The process is continuously spawning child processes faster than they exit (stuck worker pool, retry loop, or orphaned helpers)."
                : "Процесс постоянно порождает дочерние процессы быстрее, чем они завершаются (зацикливание воркеров, повторные перезапуски или «осиротевшие» помощники).",

            AnomalyKind.SustainedDiskIo => en
                ? "The process keeps reading/writing the disk almost continuously rather than in a short burst (indexing, verbose logging, cache thrashing, or background scan)."
                : "Процесс почти непрерывно читает/пишет на диск вместо разового всплеска (индексация, активное логирование, пересборка кэша или фоновое сканирование).",

            _ => string.Empty
        };
    }

    public static string FormatAnomalyForecast(Anomaly a, string lang)
    {
        bool en = NormalizeLang(lang) == "en";
        var inv = CultureInfo.InvariantCulture;

        return a.Kind switch
        {
            AnomalyKind.RamLeak or AnomalyKind.ServiceRamLeak => en
                ? string.Format(
                    inv,
                    "In 1h: ~{0:F0} MB · In 6h: ~{1:F0} MB",
                    a.CurrentValue + a.SlopePerHour,
                    a.CurrentValue + a.SlopePerHour * 6)
                : string.Format(
                    inv,
                    "Через 1 ч: ~{0:F0} МБ · Через 6 ч: ~{1:F0} МБ",
                    a.CurrentValue + a.SlopePerHour,
                    a.CurrentValue + a.SlopePerHour * 6),

            AnomalyKind.HandleLeak => BuildHandleForecast(a, en),

            AnomalyKind.ChildExplosion => en
                ? string.Format(inv, "At current rate: ~{0:F0} child processes in 1h", Math.Max(a.CurrentValue, a.CurrentValue + a.SlopePerHour))
                : string.Format(inv, "При текущем темпе: ~{0:F0} дочерних процессов через 1 ч", Math.Max(a.CurrentValue, a.CurrentValue + a.SlopePerHour)),

            AnomalyKind.SustainedDiskIo => en
                ? string.Format(inv, "Average sustained load: ~{0:F1} GB/hour", (a.Series.Count > 0 ? a.Series.Average(p => p.Value) : a.CurrentValue) * 3.6)
                : string.Format(inv, "Средний объём при текущем темпе: ~{0:F1} ГБ/ч", (a.Series.Count > 0 ? a.Series.Average(p => p.Value) : a.CurrentValue) * 3.6),

            _ => string.Empty
        };
    }

    private static string BuildHandleForecast(Anomaly a, bool en)
    {
        var inv = CultureInfo.InvariantCulture;
        double in1h = a.CurrentValue + a.SlopePerHour;
        if (a.SlopePerHour > 1 && a.CurrentValue < 10000)
        {
            double hoursTo10k = (10000 - a.CurrentValue) / a.SlopePerHour;
            if (hoursTo10k <= 72)
            {
                return en
                    ? string.Format(inv, "In 1h: ~{0:F0} handles · ~{1:F1}h until 10,000 limit", in1h, hoursTo10k)
                    : string.Format(inv, "Через 1 ч: ~{0:F0} дескр. · ~{1:F1} ч до порога 10 000", in1h, hoursTo10k);
            }
        }
        return en
            ? string.Format(inv, "In 1h: ~{0:F0} handles", in1h)
            : string.Format(inv, "Через 1 ч: ~{0:F0} дескрипторов", in1h);
    }

    public static string FormatAnomalyAdvice(Anomaly a, string lang)
    {
        bool en = NormalizeLang(lang) == "en";
        return a.Kind switch
        {
            AnomalyKind.ServiceRamLeak => en
                ? "Click 'Restart Service' to free memory immediately, check for updates, or click 'Ignore' if this service is expected to cache data."
                : "Нажмите «Рестарт службы», чтобы сразу освободить память, проверьте обновления или добавьте в «Не следить», если кэширование ожидаемо.",

            AnomalyKind.RamLeak => en
                ? "Save your work and restart the process (or click 'End Process'). Open its folder to verify the publisher or update the app."
                : "Сохраните работу и перезапустите программу (или нажмите «Завершить»). Откройте папку файла, чтобы проверить издателя или обновить ПО.",

            AnomalyKind.HandleLeak => en
                ? "Restart the app/service to release leaked handles immediately. If it keeps recurring, check for app updates or add it to Ignore if normal."
                : "Перезапустите приложение/службу, чтобы мгновенно освободить дескрипторы. Если ситуация повторяется — проверьте обновления или скопируйте отчёт.",

            AnomalyKind.ChildExplosion => en
                ? "Check the 'Live children' list above to see what is spawning. Use 'End Tree' to stop all spawned children together."
                : "Посмотрите список «Дочерние сейчас» выше, чтобы понять, какие именно процессы плодятся. Используйте «Завершить дерево», чтобы остановить их разом.",

            AnomalyKind.SustainedDiskIo => en
                ? "Try 'Lower Priority' so the background job stops slowing down your PC, restart the service, or open its folder to inspect what app it belongs to."
                : "Нажмите «Ниже приоритет», чтобы фоновый процесс не тормозил систему, перезапустите службу или откройте папку файла.",

            _ => string.Empty
        };
    }
}
