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
на NixOS не нужны. Чтобы удалить helper, выключите `helper.enable` и выполните `nixos-rebuild switch`.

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

## Ограничения

- Автозапуск записывает в XDG autostart путь к бинарнику в `/nix/store`. После обновления и сборки мусора
  этот путь пропадает, поэтому автозапуск нужно выключить и включить снова.
- Трею нужен StatusNotifierItem, как и на других дистрибутивах ([COMPATIBILITY](COMPATIBILITY.md)).
- Zapret ищет `nft` по фиксированным путям, на NixOS это `/run/current-system/sw/bin/nft`. Добавьте
  `pkgs.nftables` в `environment.systemPackages`. На Linux Zapret входит в 0.9.0 только после ручной проверки.
- В CI flake только собирается (`nix flake check`). Ни helper, ни движки там не запускаются.
