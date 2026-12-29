# ResourceLeakHunter

[![Windows](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D6)](#)
[![.NET 9](https://img.shields.io/badge/.NET-9.0-512BD4)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](#)

Легковесная **нативная Windows-утилита (C# / WPF / Win32 & NT P/Invoke)** без сторонних NuGet-зависимостей для поиска программ и служб, которые **постепенно** потребляют всё больше ресурсов. Интерфейс полностью на **Русском / English**.

*Lightweight native Windows desktop utility (**C# / WPF / Win32 & NT P/Invoke**, zero NuGet dependencies, **English / Russian UI**) that builds compressed process history and detects gradual resource leaks and anomalies.*

## Возможности / Features

- **5 детекторов аномалий по истории**: RAM leak, Service memory leak, Handle leak, Child process growth, Sustained disk I/O
- **Нативный инспектор открытых дескрипторов** (`ntdll.dll`): типы ресурсов и конкретные открытые файлы/ключи реестра/IPC (защита от зависаний)
- **Детальная диагностика и действия**: издатель, путь, аптайм, потоки, приоритет, дочерние процессы, прогноз и рекомендации, действия (Папка, Рестарт службы, Ниже приоритет, Завершить процесс/дерево, Копировать отчёт, Исключения)
- **Древовидный список процессов** (`▾ / ▸`) с защитой от циклов PID
- **Отслеживание закрытых снаружи процессов** (`ЗАКРЫТ / CLOSED`, время закрытия, фильтр «Только активные»)
- **Компактная GZip-история** (`history.gz`, ~5.5 байт/запись)
- **Системный трей** с выгрузкой ненужной памяти (`SetProcessWorkingSetSize`)
- **Экспорт отчётов** в автономный `HTML` (SVG-графики) и `JSON`
- **Переключение языка `EN | RU`** без перезапуска

## Скачать / Download

Скачайте **`ResourceLeakHunter.exe`** из раздела [Releases](https://github.com/WtekSupport/ResourceLeakHunter/releases).

> Требуется **.NET 9 Desktop Runtime (x64)**.
