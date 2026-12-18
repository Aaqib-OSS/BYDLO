<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="ui/assets/tray-white.png">
    <img src="ui/assets/tray-black.png" width="96" alt="Логотип BYDLO">
  </picture>
</p>

<h1 align="center">BYDLO</h1>
<p align="center"><b>B</b>ypass <b>Y</b>our <b>D</b>igital <b>L</b>imitations <b>O</b>nline<br>
<i>Одно приложение. Все протоколы.</i></p>

BYDLO — бесплатный open-source клиент с графическим интерфейсом для VPN, прокси и инструментов свободного доступа
к интернету. Он не изобретает протоколы заново, а управляет проверенными движками (sing-box, Xray-core, AmneziaWG,
OpenVPN), [Zapret](https://github.com/Flowseal/zapret-discord-youtube) и
[tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy) через один простой интерфейс.

## Состояние проекта

> **В `main` идёт разработка BYDLO 0.9 — новой версии на Rust.** Пользоваться ей пока нельзя.
> Текущая рабочая версия — **0.4.4**: [скачать](https://github.com/endercodezz/BYDLO/releases),
> исходники и документация — в ветке [`legacy/0.4`](https://github.com/endercodezz/BYDLO/tree/legacy/0.4).

0.9 — это не перенос старого кода, а новая кодовая база с намеренно меньшим набором функций:

- **Минималистичный интерфейс** из трёх вкладок: VPN, Инструменты, Настройки.
- **Privacy by Design и Local First:** никакой телеметрии и фоновых запросов, журнал всех внешних запросов,
  секреты зашифрованы ключом из системного хранилища.
- **Все движки в комплекте:** один архив на платформу, каждый движок проверяется по SHA-256 перед первым запуском,
  ничего не скачивается с GitHub ([ADR-0013](docs/adr/0013-bundled-engines.md)).
- **Windows, Linux, macOS и Android** ([ADR-0012](docs/adr/0012-android.md)).

Почему так и что убрано — в [аудите](docs/REIMAGINED-0.9.md); принятые решения — в [ADR](docs/adr/README.md);
задачи — в [дорожной карте](docs/ROADMAP.md) и [эпике #538](https://github.com/endercodezz/BYDLO/issues/538).
Выпуск: публичная `0.9.0-beta`, затем стабильная `0.9.0` после недели тестирования без критических проблем.

### Пользователям 0.4

- 0.4.x получает только критические исправления до выхода 0.9.0.
- Установщики, `.deb`, AppImage, пакеты Arch и flake для NixOS берите из [релизов](https://github.com/endercodezz/BYDLO/releases)
  или из ветки `legacy/0.4` (Nix: `nix run "github:endercodezz/BYDLO?ref=legacy/0.4"`).
- На NixOS запустите 0.9 командой `nix run github:endercodezz/BYDLO`. Для установки подключите
  `bydlo.nixosModules.default` и задайте `programs.bydlo.enable = true;`.
  [Настройка модуля и владельца helper](docs/NIXOS.md).
- Файлы `notice.json` и `themes/` остаются в `main`, потому что установленные 0.4 читают их оттуда.

## Установка

Сборок 0.9 ещё нет. Релиз будет содержать для каждой платформы архив для распаковки вручную и установщики:

| Система | Файл |
|---|---|
| Windows x64 | `bydlo-<версия>-windows-x86_64-setup.exe`, вместе со службой helper |
| Debian 13, Ubuntu 24.04 и новее | `bydlo-<версия>-linux-x86_64.deb` |
| Fedora, openSUSE | `bydlo-<версия>-linux-x86_64.rpm` |
| Arch Linux | `bydlo-<версия>-linux-x86_64.pkg.tar.zst` |
| Другие Linux | `bydlo-<версия>-linux-x86_64.AppImage`, служба helper ставится из настроек |
| NixOS | [flake](docs/NIXOS.md) |
| macOS, Apple Silicon | `bydlo-<версия>-macos-aarch64.pkg`, вместе со службой helper |

В Linux службу helper для режима «Всё устройство» [включают одной командой](docs/DESKTOP.md#установка-helper-на-linux).
Сборки не подписаны сертификатами разработчика, поэтому Windows и macOS предупредят о неизвестном издателе. Как проверить файл (аттестация сборки и `SHA256SUMS`) и открыть
приложение — в [docs/VERIFY.md](docs/VERIFY.md).

## Сборка из исходников

```bash
source scripts/env.sh   # PowerShell: . ./scripts/env.ps1
./scripts/check.sh      # fmt, clippy, тесты; движки не запускаются
```

Подробнее — [docs/BUILD.md](docs/BUILD.md).

## Документация

- [Аудит и концепция 0.9](docs/REIMAGINED-0.9.md)
- [Архитектурные решения (ADR)](docs/adr/README.md)
- [Дорожная карта](docs/ROADMAP.md)
- [Сборка](docs/BUILD.md) · [Тестирование](docs/TESTING.md) · [Совместимость](docs/COMPATIBILITY.md)
- [Git и ревью](docs/GIT-WORKFLOW.md) · [Как помочь проекту](CONTRIBUTING.md)
- [История версий 0.1–0.4](docs/RELEASE_NOTES.md)
- [Сторонние компоненты и лицензии](THIRD_PARTY_NOTICES.md)
- [Правила для ИИ-агентов](AGENTS.md) (на английском)

## Как помочь

Начните с [CONTRIBUTING.md](CONTRIBUTING.md): сборка, правила сетевой безопасности и процесс issue → ветка → PR.
Задачи 0.9 собраны в [эпике #538](https://github.com/endercodezz/BYDLO/issues/538).

## Поддержать нас

Поддержать разработку BYDLO можно переводом **Tether (USDT)** в сети **TRON (TRC-20)** на любой из адресов:

- `TJQ3sBdoZFnT1Zvsgb4DwtibqU2uuHZSdh`
- `THJR1m7gu37LWtz5VqrSjU4jd9xFZ9mCgF`

## Благодарности

BYDLO построен на работе этих проектов:
[Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube),
[bol-van/zapret](https://github.com/bol-van/zapret),
[Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy),
[SagerNet/sing-box](https://github.com/SagerNet/sing-box),
[XTLS/Xray-core](https://github.com/XTLS/Xray-core),
[WireGuard](https://www.wireguard.com),
[AmneziaWG](https://github.com/amnezia-vpn),
[OpenVPN](https://github.com/OpenVPN/openvpn)
и других, перечисленных в [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Спасибо им.

Отдельное спасибо [@yawaflua](https://github.com/yawaflua): когда аккаунт проекта на GitHub временно заблокировали,
его Gitea и раннеры приютили BYDLO — репозиторий, issues и CI.

## Контрибьюторы

Спасибо всем, кто помогает развивать проект ❤️

[![Контрибьюторы](https://contrib.rocks/image?repo=endercodezz/BYDLO&max=100&columns=12)](https://github.com/endercodezz/BYDLO/graphs/contributors)

## Лицензия

BYDLO — Bypass Your Digital Limitations Online<br>
Copyright (C) 2026 endercodezz и участники проекта BYDLO

BYDLO распространяется по [GNU General Public License v3.0 или более поздней](LICENSE).
Сторонние компоненты сохраняют свои лицензии — см. [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Используйте BYDLO в соответствии с законодательством вашей страны. Это клиент для сетей и серверов, которыми вы вправе пользоваться.
