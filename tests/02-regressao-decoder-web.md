# Teste 02 - Regressão do decoder web

Objetivo: confirmar que a cópia de `0375-web-accesslog_decoders.xml` em `etc/decoders` (com `decoder_exclude` do original) mantém o resultado das regras nativas de web e só acrescenta `user_agent` em linhas no formato combined.

| Item | Valor |
|---|---|
| Data | 29/11/2026 01:34 BRT |
| Máquina | wz-srv (VPS 198.51.100.20) |
| Versão | wazuh-logtest v4.14.8 |
| Decoder | `etc/decoders/0375-web-accesslog_decoders.xml`, sha256 `72bc65dd61523cec08755fe596d6abbb9300244b7895597ef22a0a2e3a559924` |

## Comando

```bash
printf '%s\n' \
'10.0.0.5 - - [28/Nov/2026:20:00:00 +0000] "GET /zzz-nonexistent-xyz123 HTTP/1.1" 404 196 "-" "Mozilla/5.0 (spa-api-recon)"' \
'10.0.0.5 - - [28/Nov/2026:20:00:01 +0000] "GET /index.php?id=1%20union%20select%201,2 HTTP/1.1" 200 512 "-" "sqlmap/1.9.9#stable (https://sqlmap.org)"' \
'10.0.0.5 - - [28/Nov/2026:20:00:02 +0000] "GET /admin.php HTTP/1.1" 404 196' \
| /var/ossec/bin/wazuh-logtest
```

## Resultado

| Linha | Caso | `url` | `user_agent` | Regra | Nível | MITRE |
|---|---|---|---|---|---|---|
| 1 | 404 combined (canário do ARTEX) | `/zzz-nonexistent-xyz123` | `Mozilla/5.0 (spa-api-recon)` | 31101 | 5 | - |
| 2 | SQLi combined, status 200 | `/index.php?id=1%20union%20select%201,2` | `sqlmap/1.9.9#stable (https://sqlmap.org)` | 31106 | 6 | T1190 |
| 3 | 404 common (sem referer e UA) | `/admin.php` | ausente | 31101 | 5 | - |

Nas três linhas: decoder `web-accesslog`, `srcip` `10.0.0.5`, `protocol` `GET`, nenhum campo do `web-accesslog-glpi`.

Linha 2: a URL casa a regra 31103 (SQL injection attempt, nível 7) e, como o status é 200, a filha 31106 (`if_sid` 31103, 31104, 31105 e `<id>^200</id>`, `ruleset/rules/0245-web_rules.xml` da tag v4.14.8, linhas 77-85) é a regra final. Comportamento nativo do ruleset; a previsão de 31103 no plano do teste não considerou a filha.

## Conclusão

Aprovado. A cópia do decoder não altera `url`, `srcip`, `id` nem a cadeia de regras nativas; `user_agent` só aparece nas linhas combined.
