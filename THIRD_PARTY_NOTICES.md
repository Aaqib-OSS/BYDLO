# Сторонние компоненты

BYDLO распространяется по лицензии GPL-3.0-or-later.

## BYDLO 0.9 (ветка `main`, в разработке)

Сейчас кодовая база 0.9 не содержит стороннего кода, библиотек и бинарников: Cargo workspace не имеет внешних
зависимостей. Каждая новая зависимость добавляется с обоснованием в PR и проверяется `cargo deny`
(см. [`deny.toml`](deny.toml): разрешены только лицензии, совместимые с GPL-3.0-or-later).

Движки и инструменты, которыми будет управлять 0.9, — отдельные upstream-программы, которые BYDLO не переписывает
([ADR-0003](docs/adr/0003-engine-delivery.md)): [sing-box](https://github.com/SagerNet/sing-box),
[Xray-core](https://github.com/XTLS/Xray-core), [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go),
[OpenVPN](https://github.com/OpenVPN/openvpn), [Zapret](https://github.com/bol-van/zapret) со стратегиями
[Flowseal](https://github.com/Flowseal/zapret-discord-youtube) и [tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy).
Их версии, хеши, лицензии и исходники будут перечислены здесь, когда появятся компоненты (#556) и упаковка (#576).

## BYDLO 0.4

Полный перечень компонентов 0.4.x, тексты лицензий и состав релизного комплекта — в
[`THIRD_PARTY_NOTICES.md` ветки `legacy/0.4`](https://github.com/endercodezz/BYDLO/blob/legacy/0.4/THIRD_PARTY_NOTICES.md).
Он же поставляется вместе с каждым релизом 0.4.
