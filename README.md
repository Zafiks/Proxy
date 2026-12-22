# Proxy

Бесплатные HTTP, SOCKS4 и SOCKS5 прокси. Списки собираются и проверяются автоматически несколько раз в день.

Каждый прокси проверяется на деле: открывает ли он google.com по HTTPS и доходит ли через него пинг до Minecraft-сервера.

## Какой файл брать

| Файл | Что внутри |
|---|---|
| [`stable.txt`](https://raw.githubusercontent.com/Zafiks/Proxy/main/output/stable.txt) | Лучшие из `best.txt`: живы минимум 3 проверки подряд |
| [`best.txt`](https://raw.githubusercontent.com/Zafiks/Proxy/main/output/best.txt) | Прошли все проверки с задержкой до 5 секунд, сверху самые надёжные и быстрые |
| [`site_google.com.txt`](https://raw.githubusercontent.com/Zafiks/Proxy/main/output/site_google.com.txt) | Открывают сайты |
| `mc_http.txt`, `mc_socks4.txt`, `mc_socks5.txt` | Работают с Minecraft |
| `http.txt`, `socks4.txt`, `socks5.txt` | Прошли хотя бы одну проверку, по протоколам |
| `all.txt`, `all_with_proto.txt` | Прошли хотя бы одну проверку, все вместе |
| `results.json` | Подробности: задержка, страна, внешний IP |
| `stats.json` | Время обновления, размеры списков и отдача каждого источника |

`all_working.txt` — копия `all.txt`, оставлена для старых ссылок.

Бесплатные прокси живут недолго. Их владельцы неизвестны, поэтому не вводите через них пароли на сайтах без HTTPS. Прокси, которые подменяют сертификат, в списки не попадают.

## Запуск у себя

Нужен только Python 3.11 или новее.

```bash
python3 proxytool.py run --days 7 --extra --ip -u google.com -m mc.nightworld.ovh
```

Проверить свой список:

```bash
python3 proxytool.py check proxies.txt -u discord.com
```

Все параметры: `python3 proxytool.py run --help`. Тесты: `python3 -m unittest discover tests`.
