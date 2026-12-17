# BYDLO на NixOS

Flake в корне репозитория собирает приложение 0.9 и helper из ветки `main`, а также содержит модуль NixOS.
Пакеты 0.4 по-прежнему находятся в ветке `legacy/0.4`, а модуль использует то же имя `programs.bydlo`.

Поддерживаются `x86_64-linux` и `aarch64-linux`. Компилятор берётся из `rust-toolchain.toml` через
[rust-overlay](https://github.com/oxalica/rust-overlay), так что версия nixpkgs на него не влияет.

## Запуск без установки

```bash
nix run github:endercodezz/BYDLO
```

Работает режим «Прокси». Режиму «Всё устройство» нужен helper, а его ставит только модуль (см. ниже).

## Модуль NixOS

```nix
# flake.nix системы
{
  inputs.bydlo.url = "github:endercodezz/BYDLO";

  outputs = { nixpkgs, bydlo, ... }: {
    nixosConfigurations.my-pc = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        bydlo.nixosModules.default
        {
          programs.bydlo = {
            enable = true;
            helper.enable = true;   # режим «Всё устройство» (TUN, маршруты, DNS)
            helper.owner = "alice"; # единственный пользователь, которому доступен helper
          };
        }
      ];
    };
  };
}
```

| Опция | По умолчанию | Назначение |
|---|---|---|
| `programs.bydlo.enable` | `false` | Ставит приложение, ярлык и иконки |
| `programs.bydlo.package` | пакет из flake | Свой вариант пакета |
| `programs.bydlo.helper.enable` | `false` | Служба `bydlo-helper.service` от root ([ADR-0004](adr/0004-privileges.md)) |
| `programs.bydlo.helper.owner` | — | Имя пользователя из `users.users`, не `root` |

Модуль объявляет ту же службу, что на других дистрибутивах создаёт `bydlo-helper install`: `/etc` на NixOS
собирается из конфигурации, поэтому записать туда unit во время работы нельзя. Команды `install` и `uninstall`
на NixOS не нужны: helper находит `/etc/NIXOS`, ничего не меняет и подсказывает включить
`programs.bydlo.helper.enable`. Чтобы удалить helper, выключите `helper.enable` и выполните `nixos-rebuild switch`.

UID владельца берётся из `users.users.<имя>.uid`. Если он не задан, UID определяется при старте службы.
Интерфейс BYDLO запускайте от этого пользователя, без `sudo`.

## Что внутри пакета

- `bin/bydlo` — приложение, `libexec/bydlo/bydlo-helper` — helper.
- `libexec/bydlo/components/` — офлайн-комплект движков для helper (sing-box, Xray, zapret2): те же архивы,
  URL и SHA-256, что в `components/components.lock.json`. AmneziaWG и OpenVPN в комплект не входят, потому что для них
  на Linux ещё нет backend helper. Helper сам проверяет их и распаковывает в `/var/lib/bydlo-helper`, из
  сети он ничего не скачивает. Без комплекта: `bydlo.packages.${system}.default.override { withComponents = false; }`.
- Ярлык `bydlo.desktop` и иконки в `share/icons/hicolor`.

Helper проверяет, что его бинарник и все каталоги выше принадлежат root и закрыты для записи. `/nix/store`
доступен на запись группе `nixbld`, но у него есть sticky-бит: никто, кроме root, не может переименовать
или удалить принадлежащие root пути внутри. Такой каталог helper считает доверенным.

## DNS в режиме «Всё устройство»

Helper меняет DNS одним из двух способов ([COMPATIBILITY](COMPATIBILITY.md)): через systemd-resolved для своего
интерфейса или заменой обычного файла `/etc/resolv.conf`. Если `/etc/resolv.conf` — ссылка на другой
менеджер, DNS не трогается.

- **`services.resolved.enable = true`** — рекомендуемый вариант. Helper задаёт DNS только интерфейсу BYDLO через
  D-Bus, ничего в `/etc` не пишет, а остановка службы снимает настройку вместе с интерфейсом.
- **resolvconf (по умолчанию в NixOS).** `/etc/resolv.conf` — обычный файл, который генерирует openresolv.
  Helper заменит его на время сеанса и вернёт прежнее содержимое. Но NetworkManager, dhcpcd и другие клиенты
  при продлении аренды или смене сети вызывают `resolvconf -u` и перезаписывают файл. До конца сеанса DNS
  может снова идти мимо туннеля, а при откате вернётся содержимое на момент подключения. Для режима
  «Всё устройство» включите systemd-resolved.

## Компоненты и данные

Приложение хранит настройки, профили и компоненты, установленные из сети или из архива, в каталоге данных
пользователя (`$XDG_DATA_HOME/bydlo`, обычно `~/.local/share/bydlo`; переопределяется `BYDLO_DATA_DIR`),
а не в `/nix/store`. Офлайн-комплект пакета в `libexec/bydlo/components` использует helper: он проверяет
архивы по SHA-256 из lock-файла и распаковывает их в `/var/lib/bydlo-helper`. Сборка мусора Nix
не затрагивает ни один из этих каталогов.

## Обновление

Приложение не обновляет себя. Обновляйте BYDLO как любой вход flake:
`nix flake update bydlo` в конфигурации системы и `nixos-rebuild switch`. Для `nix run` укажите ревизию или
добавьте `--refresh`.

## Ограничения

- Автозапуск записывает в XDG autostart путь к бинарнику в `/nix/store`. После обновления и сборки мусора
  этот путь пропадает, поэтому автозапуск нужно выключить и включить снова.
- Трею нужен StatusNotifierItem, как и на других дистрибутивах ([COMPATIBILITY](COMPATIBILITY.md)).
- Zapret ищет `nft` по фиксированным путям, на NixOS это `/run/current-system/sw/bin/nft`. Добавьте
  `pkgs.nftables` в `environment.systemPackages`. На Linux Zapret входит в 0.9.0 только после ручной проверки.
- В CI flake только собирается (`nix flake check`). Ни helper, ни движки там не запускаются.
