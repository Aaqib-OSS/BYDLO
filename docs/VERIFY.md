# Проверка архивов и первый запуск

Сборки BYDLO **не подписаны** сертификатами разработчика: нет ни Authenticode для Windows, ни Apple Developer ID
для macOS. Платные сертификаты проект не покупает, а самоподписанный не убирает ни одного предупреждения
SmartScreen или Gatekeeper. Поэтому при первом запуске система предупредит, что издатель неизвестен.

Вместо подписи у каждого архива релиза есть проверяемое происхождение: GitHub Actions собирает его из тега
на `main` и публикует [аттестацию сборки](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations)
(Sigstore). Она подтверждает, из какого репозитория, коммита и workflow получен файл.

## Проверка архива

Скачайте архив и `SHA256SUMS` со страницы релиза в один каталог.

```bash
# Происхождение: архив собран workflow этого репозитория (нужен GitHub CLI)
gh attestation verify bydlo-<версия>-linux-x86_64.tar.gz --repo endercodezz/BYDLO

# Целостность: суммы всех архивов релиза
sha256sum --check --ignore-missing SHA256SUMS
```

На macOS вместо `sha256sum` используйте `shasum -a 256 --check --ignore-missing SHA256SUMS`, в PowerShell —
`Get-FileHash bydlo-<версия>-windows-x86_64-setup.exe` (или архив) и сравните сумму со строкой в `SHA256SUMS`.
`SHA256SUMS` тоже аттестован: `gh attestation verify SHA256SUMS --repo endercodezz/BYDLO`.

Если проверка не проходит, не запускайте файл и сообщите в [issues](https://github.com/endercodezz/BYDLO/issues).

## Windows: «Windows защитила ваш компьютер»

SmartScreen показывает это окно для любой неподписанной программы с небольшим числом загрузок.
Нажмите **«Подробнее»** → **«Выполнить в любом случае»**. Делайте это только для установщика или архива, который прошёл проверку выше.
Установщик запрашивает права администратора: он ставит BYDLO в `Program Files` и, если задача не снята,
службу BYDLO Helper.

## macOS: «Не удаётся проверить разработчика»

Gatekeeper блокирует неподписанные программы и установщики `.pkg` из интернета. Есть два способа:

- откройте **«Системные настройки» → «Конфиденциальность и безопасность»** и нажмите **«Всё равно открыть»**
  рядом с сообщением о BYDLO;
- или снимите карантин с распакованного каталога в Терминале: `xattr -dr com.apple.quarantine <каталог BYDLO>`
  (для установщика укажите файл `.pkg`).

Установщик запрашивает пароль администратора: он ставит `BYDLO.app` в `/Applications` и, если пункт не снят,
службу BYDLO Helper.

## Linux: пакеты без подписи

Пакеты `.deb`, `.rpm` и Arch не подписаны ключом GPG, поэтому менеджер пакетов может об этом предупредить.
Проверьте файл, как описано выше, и установите его командой для своего дистрибутива:

```bash
sudo apt install ./bydlo-<версия>-linux-x86_64.deb            # Debian 13, Ubuntu 24.04 и новее
sudo dnf install ./bydlo-<версия>-linux-x86_64.rpm            # Fedora
sudo zypper install --allow-unsigned-rpm ./bydlo-<версия>-linux-x86_64.rpm   # openSUSE
sudo pacman -U ./bydlo-<версия>-linux-x86_64.pkg.tar.zst      # Arch
```

Файлу `.AppImage` нужно право на запуск: `chmod +x bydlo-<версия>-linux-x86_64.AppImage`.

## Антивирусы

Zapret использует драйвер WinDivert для перехвата пакетов, и часть антивирусов считает это угрозой.
Это ложное срабатывание: исходники BYDLO открыты, а каждый компонент закреплён в
[`components/components.lock.json`](../components/components.lock.json) с URL, лицензией и SHA-256,
которые BYDLO проверяет перед распаковкой ([COMPONENTS.md](COMPONENTS.md)). Если антивирус удалил файл:

1. Проверьте архив, как описано выше.
2. Добавьте каталог BYDLO в исключения антивируса или не используйте Zapret: остальные функции WinDivert не нужен.
3. Сообщите о ложном срабатывании производителю антивируса. Для Microsoft Defender — через
   [форму отправки файлов](https://www.microsoft.com/wdsi/filesubmission).
