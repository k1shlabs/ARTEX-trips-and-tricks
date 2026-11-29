# ARTEX Compilation - Tips & Tricks

**Compilação defensiva sobre o ARTEX, framework de pentest autônomo com agentes de LLM · emulação no formato Atomic Red Team · detecção comportamental com Wazuh 4.14.x**

> **Atualização (29 de novembro de 2026, UTC-3):** fase 1 (compilação) concluída. Fase 2 (detecção comportamental no Wazuh) em andamento: decoder de `user_agent` testado, alvo Windows Server 2022 preparado com baseline de auditoria 100% conforme e Sysmon, mapeamento de eventos gerados x alertados e lacunas do ruleset nativo. As regras customizadas (faixa 106000 a 106199) entram no repositório só depois de testadas no laboratório.

![wazuh: 4.14.x](https://img.shields.io/badge/wazuh-4.14.x-005571) ![validado em: 4.14.8](https://img.shields.io/badge/validado%20em-4.14.8-005571) ![status: fase 2 em andamento](https://img.shields.io/badge/status-fase%202%20em%20andamento-dbab09) ![ATT&CK: v13.1](https://img.shields.io/badge/ATT%26CK-v13.1-d73a49) ![técnicas: 57](https://img.shields.io/badge/t%C3%A9cnicas-57-d73a49) ![IOCs: 125](https://img.shields.io/badge/IOCs-125-6f42c1) ![atomics: 17](https://img.shields.io/badge/atomics-17-6f42c1) ![decoders: 1](https://img.shields.io/badge/decoders-1-4c1) ![telemetria: access log](https://img.shields.io/badge/telemetria-access%20log-fe7d37) ![telemetria: Sysmon](https://img.shields.io/badge/telemetria-Sysmon-fe7d37) ![telemetria: Windows Security](https://img.shields.io/badge/telemetria-Windows%20Security-fe7d37) ![telemetria: PowerShell](https://img.shields.io/badge/telemetria-PowerShell-fe7d37) ![idioma: PT-BR](https://img.shields.io/badge/idioma-PT--BR-555) ![licença: MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-555)

---

## O que é o ARTEX?

O ARTEX é um framework open source de pentest autônomo com agentes de LLM. Um planner divide o objetivo em intents e vários workers executam ferramentas reais contra o alvo em paralelo. Ele não cria técnicas novas: repete técnicas conhecidas em velocidade de máquina.

- O FBI emitiu o FLASH-20261113-001 em 13/11/2026. Campanhas documentadas: Storm-0940 (cadeia de suprimentos ConnectWise, tentativas em 2.250+ tenants, pico de 2.900 falhas de login por minuto), ator não atribuído contra o setor financeiro da Coreia do Sul (dados de cerca de 67.000 pessoas), VAPOR PANDA (200+ organizações em 14+ países), Storm-3358 e CRAFTY FALCON.
- O repositório original foi removido em 08/10/2026. Forks, builds renomeados, imagens Docker com backdoor e uma versão comercial continuam circulando.
- A detecção mais durável é comportamental: rajadas curtas, ritmo fixo, várias famílias de user agent da mesma origem, Intent IDs (`i<N>`) em artefatos, servidor web gerando shell e aplicações alterando o próprio acesso.

> Material de estudo e defesa. Não contém o ARTEX, exploits nem imagens com backdoor. Os nomes dessas imagens aparecem só como indicadores.

---

## Referências principais

| Recurso | Link |
|---|---|
| FBI FLASH-20261113-001 (13/11/2026) | https://www.ic3.gov/CSA/2026/261113.pdf |
| Microsoft, What defenders need to know about ARTEX (25/11/2026) | https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/ |
| Microsoft, Storm-0940 e ConnectWise (21/10/2026) | https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/ |
| Elastic Security Labs, agentic offensive frameworks (13/11/2026) | https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex |
| Wiz Research, Intent IDs (25/11/2026) | https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn |
| ThreatDefence, agentic-attack-detections | https://github.com/ThreatDefence/agentic-attack-detections |
| Código-fonte (fork) | https://github.com/BaaRai/ARTEX |
| Wazuh, sintaxe de regras | https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html |
| Wazuh, sintaxe de decoders | https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html |
| Atomic Red Team | https://github.com/redcanaryco/atomic-red-team |

Lista completa, com commit e status de leitura de cada fonte, em [docs/fontes.md](docs/fontes.md).

---

## Camadas de detecção

```
Camada 1 - Web (access log)      : rajadas, canário de 404, famílias de user agent,
                                   probes de SQLi/SSTI/XXE/traversal, JWT alg none
Camada 2 - Host Linux (auditd/FIM): servidor web gerando shell, web shell, leitura
                                   de credenciais, conta nova
Camada 3 - Host Windows           : Sysmon, Security (baseline de auditoria) e
                                   PowerShell: descoberta em rajada, tarefa agendada
                                   falsa, binário mascarado, mexida em SACL
Camada 4 - Correlação             : sequência entre camadas e Intent IDs
```

Os limiares publicados estão em [docs/05-sinais-de-deteccao.md](docs/05-sinais-de-deteccao.md). Os achados de laboratório sobre o ruleset nativo do Wazuh 4.14.8 estão em [docs/10-mapeamento-eventos-alvo-windows.md](docs/10-mapeamento-eventos-alvo-windows.md).

---

## Tips & Tricks

- **ATT&CK na versão do Wazuh.** O Wazuh 4.14.x carrega ATT&CK v13.1 (`/var/ossec/var/db/mitre.db`). ID inexistente nessa versão faz o alerta sair sem `rule.mitre`. Os IDs deste repositório foram convertidos para a v13.1 (T1588.007 -> T1588.002, T1555.006 -> T1555, T1213.006 -> T1213, T1567.004 -> T1567).
- **User agent no access log.** O decoder nativo `web-accesslog-ip` não extrai o user agent. Um decoder irmão em arquivo separado quebra o campo `url`: o analysisd segue o próximo nó na ordem de carga, não o irmão. A solução é uma cópia do `0375` com o irmão logo depois do original e `<decoder_exclude>` (ver [tests/01-decoder-user-agent.md](tests/01-decoder-user-agent.md)).
- **SQLi com status 200.** A URL casa a 31103, mas a regra final é a filha 31106. Regra customizada de SQLi precisa tratar as duas.
- **O SCA do Wazuh gera alertas de TTP.** No Windows, a política CIS executa `secedit`, `Remove-Item`, `net user` e scripts com `$env:TEMP` pelo PowerShell de 32 bits, e dispara 92066, 92021, 92031 e 91816 (T1059.001, T1070.004, T1087, T1082) sem nenhum atacante.
- **Event ID não é cobertura.** O mesmo número existe em provedores diferentes: a 60758 casa o 4611, mas é regra do COM+ no canal Application, não do Security.
- **Sysmon 4 e 16 têm nível 0.** Parada do serviço e troca da configuração do Sysmon não geram alerta no ruleset nativo.
- **4907 descartado, 4674 não.** A query recomendada do canal Security descarta o 4907 (SACL alterada). O 4674 com `SeSecurityPrivilege` passa pela query e aparece em rajada quando alguém mexe em SACL.
- **`artex-enrich` sumiu do código.** O enrichment atual usa `Go-http-client/1.1`. Regra baseada só em `artex-enrich/1.0` não pega versões novas.
- **Intent IDs.** `i<N>` crescente em user agents, contas e caminhos (`tasks/<task>/i<N>`) liga incidentes da mesma instalação mesmo com IPs trocando. Exigir prefixo (`artex-`, `pentest-`, `probe`, `canary`) ou o caminho `tasks/`.

---

## Conteúdo

| Documento | Conteúdo |
|---|---|
| [docs/01-visao-geral.md](docs/01-visao-geral.md) | O que é, ficha técnica, forks e variantes |
| [docs/02-arquitetura-e-modus-operandi.md](docs/02-arquitetura-e-modus-operandi.md) | Componentes, loop planner-worker, ferramentas, modus operandi por fase |
| [docs/03-campanhas-e-atores.md](docs/03-campanhas-e-atores.md) | Storm-0940/ConnectWise, Coreia do Sul, VAPOR PANDA, Índia, SCARLET LOOP |
| [docs/04-indicadores.md](docs/04-indicadores.md) | IPs, domínios, hashes, user agents, artefatos, Intent IDs |
| [docs/05-sinais-de-deteccao.md](docs/05-sinais-de-deteccao.md) | Sinais comportamentais com limiares publicados, por fonte de log |
| [docs/06-recomendacoes.md](docs/06-recomendacoes.md) | Mitigações e resposta a incidente |
| [docs/07-laboratorio-de-observacao.md](docs/07-laboratorio-de-observacao.md) | Regras para observar o ARTEX em laboratório isolado |
| [docs/08-emulacao-atomic.md](docs/08-emulacao-atomic.md) | Emulação no formato Atomic Red Team: topologia, ordem de execução e detecção esperada |
| [docs/09-preparacao-alvo-windows-server.md](docs/09-preparacao-alvo-windows-server.md) | Preparação do alvo Windows Server 2022 na AWS: rede, agente, baseline de auditoria e Sysmon, com evidências |
| [docs/10-mapeamento-eventos-alvo-windows.md](docs/10-mapeamento-eventos-alvo-windows.md) | Eventos gerados x alertados, alertas de TTP gerados pelo SCA e lacunas do ruleset nativo |
| [docs/fontes.md](docs/fontes.md) | Fontes, commits, status de leitura e lacunas |
| [attack/](attack/) | 57 técnicas ATT&CK v13.1 (tabela, CSV e camada do Navigator) |
| [iocs/artex-iocs.csv](iocs/artex-iocs.csv) | 125 indicadores com fonte por linha |
| [atomics/](atomics/) | 17 testes em 16 técnicas, no formato oficial do Atomic Red Team |
| [wazuh/decoders/](wazuh/decoders/) | Cópia do `0375-web-accesslog` com extração de `user_agent` (GPLv2) |
| [tests/](tests/) | Evidências de teste e logs de amostra |
| [images/](images/) | Diagramas (Mermaid e PNG) e prints de laboratório |

---

## Diagramas

![Arquitetura](images/diagramas/01-arquitetura-artex.png)

![Cadeia de ataque](images/diagramas/03-cadeia-de-ataque.png)

---

## Laboratório

| Papel | Sistema | Telemetria |
|---|---|---|
| Atacante e origem do ARTEX | Kali Linux | - |
| Alvo web e Linux | Ubuntu com Apache | Access log (combined), auditd, FIM |
| Alvo Windows | Windows Server 2022 (AWS) | Sysmon 15.22, Security (baseline de auditoria), PowerShell/Operational |
| Manager | Wazuh 4.14.8 | - |

Volume alto só no laboratório local. Na AWS, só testes de host e de baixo volume: a política de testes da AWS proíbe flooding e exige formulário prévio para red team. Endereços públicos do laboratório aparecem como endereços de documentação (RFC 5737).

---

## Estrutura

```text
.
├── LICENSE
├── README.md
├── SECURITY.md
├── THIRD_PARTY_NOTICES.md
├── atomics/                (uma pasta por técnica, formato Atomic Red Team)
├── attack/
│   ├── artex-navigator-layer.json
│   ├── mapeamento-attack.csv
│   └── mapeamento-attack.md
├── docs/
│   ├── 01-visao-geral.md ... 10-mapeamento-eventos-alvo-windows.md
│   └── fontes.md
├── images/
│   ├── README.md
│   ├── diagramas/          (PNG; fonte Mermaid em src/)
│   └── prints/             (evidências de laboratório)
├── iocs/
│   └── artex-iocs.csv
├── tests/
│   ├── 01-decoder-user-agent.md
│   ├── 02-regressao-decoder-web.md
│   └── fixtures/
├── tools/
│   ├── build_attack.py
│   └── build_iocs.py
└── wazuh/
    └── decoders/0375-web-accesslog_decoders.xml
```

---

## Regenerar artefatos

```bash
# Mapeamento ATT&CK contra a versão carregada pelo Wazuh 4.14.x (v13.1)
curl -sSLo /tmp/enterprise-attack-v13.1.json \
  "https://raw.githubusercontent.com/mitre/cti/ATT%26CK-v13.1/enterprise-attack/enterprise-attack.json"
python3 tools/build_attack.py /tmp/enterprise-attack-v13.1.json 13.1

# Diagramas (requer @mermaid-js/mermaid-cli)
for f in images/diagramas/src/*.mmd; do
  mmdc -i "$f" -o "images/diagramas/$(basename "$f" .mmd).png" -b white -s 2
done
```

---

## Uso dos indicadores

Endereços de nuvem são reatribuídos, e os agentes trocam user agent e IP em minutos. Confirme qualquer indicador com telemetria atual antes de bloquear e trate serviços legítimos (APIs de LLM, `webhook.site`) como contexto. Uma busca sem resultado não prova ausência de comprometimento.

---

## Créditos

Este material se apoia no trabalho público de FBI, Microsoft Threat Intelligence, CrowdStrike, Huntress, Elastic Security Labs, Wiz Research, ThreatDefence (licença MIT), Arcanum (SpikeStrip), CERT-In, FSC e Zenox.

---

## Licença

MIT. Ver [LICENSE](LICENSE). Dados derivados da ThreatDefence e o decoder do Wazuh (GPLv2): ver [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

**Autor:** Kislley Rodrigues (K1SH)
