# Сторонние компоненты

BYDLO распространяется по лицензии GPL-3.0-or-later.

## BYDLO 0.9 (ветка `main`, в разработке)

Версии библиотек Rust закреплены в [Cargo.lock](Cargo.lock).
Каждая новая зависимость добавляется с обоснованием в PR и проверяется `cargo deny`
(см. [`deny.toml`](deny.toml): разрешены только лицензии, совместимые с GPL-3.0-or-later).

Движки и инструменты, которыми будет управлять 0.9, — отдельные upstream-программы, которые BYDLO не переписывает
([ADR-0003](docs/adr/0003-engine-delivery.md)): [sing-box](https://github.com/SagerNet/sing-box),
[Xray-core](https://github.com/XTLS/Xray-core), [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go),
[OpenVPN](https://github.com/OpenVPN/openvpn), [Zapret](https://github.com/bol-van/zapret) со стратегиями
[Flowseal](https://github.com/Flowseal/zapret-discord-youtube).
Их версии, хеши, лицензии и исходники будут перечислены здесь, когда появятся компоненты (#556) и упаковка (#576).

### TgWsProxy

Модуль `bydlo_runtime::tg_ws` содержит порт прямого транспорта
[Flowseal/tg-ws-proxy v1.12.0](https://github.com/Flowseal/tg-ws-proxy/tree/3fc8b9ee984fc36f52d59b2323735dc8d681864d).
Исходный текст лицензии приведён ниже.

~~~text
MIT License

Copyright (c) 2026 Flowseal

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
~~~

## BYDLO 0.4

Полный перечень компонентов 0.4.x, тексты лицензий и состав релизного комплекта — в
[`THIRD_PARTY_NOTICES.md` ветки `legacy/0.4`](https://github.com/endercodezz/BYDLO/blob/legacy/0.4/THIRD_PARTY_NOTICES.md).
Он же поставляется вместе с каждым релизом 0.4.
