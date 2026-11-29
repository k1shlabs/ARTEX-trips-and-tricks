# Teste 01 - Decoder de user agent (web-accesslog-ip irmão)

| Item | Valor |
|---|---|
| Data | 28/11/2026 |
| Ambiente | Manager `wz-srv`, Wazuh v4.14.8 (WAZUH_REVISION rc2) |
| Arquivo | `/var/ossec/etc/decoders/0375-web-accesslog_decoders.xml` (`wazuh:wazuh 0660`, 92 linhas, sha256 `72bc65dd61523cec08755fe596d6abbb9300244b7895597ef22a0a2e3a559924`) |
| `ossec.conf` | `<decoder_exclude>ruleset/decoders/0375-web-accesslog_decoders.xml</decoder_exclude>` no bloco `<ruleset>` (`root:wazuh 0660`) |
| Validação | `wazuh-analysisd -t`: exit code 0 |

## Entrada

```text
127.0.0.1 - - [22/Nov/2026:21:37:39 +0000] "GET /lab-sess.php HTTP/1.1" 200 195 "-" "curl/8.5.0"
```

## Resultado (wazuh-logtest)

| Campo | Antes (decoder nativo) | Tentativa 1 (irmão em arquivo separado) | Final (cópia do 0375) |
|---|---|---|---|
| `srcip` | `127.0.0.1` | `127.0.0.1` | `127.0.0.1` |
| `protocol` | `GET` | `GET` | `GET` |
| `url` | `/lab-sess.php` | `-` (sobrescrito pelo glpi) | `/lab-sess.php` |
| `id` | `200` | `200` | `200` |
| `user_agent` | ausente | ausente | `curl/8.5.0` |
| Campos do glpi (`browser`, `route`, `rcode`...) | ausentes | presentes | ausentes |
| Regra | 31108 (nível 0) | 31108 (nível 0) | 31108 (nível 0) |

Status: aprovado.

## Causa da falha da tentativa 1

`src/analysisd/decoders/decoders_list.c` (v4.14.8) marca o decoder existente de mesmo nome com `get_next=1` e anexa o novo no fim da lista de filhos; `decoder.c` segue o próximo nó da lista. Em arquivo separado, o próximo nó era `web-accesslog-glpi`.
