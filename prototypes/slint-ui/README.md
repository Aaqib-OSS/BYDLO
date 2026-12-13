# Прототип интерфейса на Slint

Одноразовый прототип для [ADR-0002](../../docs/adr/0002-ui-framework.md). Его нельзя переносить в
продукт. Все данные — Mock: процессов, движков и сетевых запросов нет.

Отдельный крейт со своим `Cargo.lock`, в общий workspace не входит.

## Запуск

```bash
source ../../scripts/env.sh
cargo run -- --mock                 # окно и трей, русский интерфейс
cargo run -- --mock --lang en       # английский
cargo run -- --mock --screenshot shots   # скриншоты без окна в папку shots/
cargo run --release -- --mock --measure-startup   # время холодного старта
```

## Что проверить вручную (пункты 3–5 ADR-0002)

- Трей: меню «Подключить/Отключить», «Открыть», «Выйти» на Windows, Linux (KDE, GNOME с расширением
  AppIndicator) и macOS. Закрытие окна прячет его в трей.
- Linux: запуск под Wayland и X11 (`WAYLAND_DISPLAY=` для X11), HiDPI и дробный масштаб 125–150 %.
- Поле импорта («Добавить» на вкладке VPN): ввод через IME, `Ctrl+V` и кнопка «Вставить».
