# 1. Visão geral do ARTEX

## O que é

ARTEX é uma plataforma open source de teste de intrusão autônomo, escrita em Go, em que agentes de LLM planejam e executam o ataque. O operador descreve o objetivo em linguagem natural; um agente planejador divide o objetivo em "intents" e agentes executores (workers) rodam ferramentas reais contra o alvo até provar o objetivo (FBI FLASH-20261113-001; README do fork BaaRai/ARTEX).

O ARTEX não traz modelo próprio. Integra-se a qualquer provedor compatível com as APIs da Anthropic ou da OpenAI, a revendedores de API e a modelos locais via Ollama. O FBI registra, nas instâncias controladas por atacantes, predominância de modelos chineses, com a família DeepSeek Flash à frente por custo baixo e ausência de guardrails observáveis quando o pedido é enquadrado como pentest.

O ARTEX não cria técnicas novas. Ele roda ferramentas conhecidas (nmap, curl, sqlmap, nuclei, ffuf, hydra, Impacket) e repete variações em velocidade de máquina. A Microsoft descreve a assinatura mais confiável como comportamental: muitas requisições variadas em pouco tempo e repetição de técnicas (Microsoft, 25/11/2026).

## Ficha técnica

| Item | Valor | Fonte |
|---|---|---|
| Autor original | Autumn-27 (também autor do ScopeSentry) | FBI; perfil GitHub Autumn-27 |
| Publicação | Julho de 2026 (26/07/2026 segundo ThreatDefence) | FBI; ThreatDefence |
| Licença | AGPL-3.0 | README BaaRai/ARTEX |
| Remoção do repositório original | 08/10/2026, após relatos de abuso | FBI; declaração do autor no perfil GitHub |
| Stack | Binário Go com UI Next.js embutida, PostgreSQL | README BaaRai/ARTEX |
| Portas padrão | 8787 (console, API, SSE) e 8788 (proxy MITM de gravação) | `cmd/artex/main.go:108-110` |
| Workers simultâneos | 3 por padrão | `server/manager.go` (ThreatDefence, `source-code-signals.md`) |
| CVE | Nenhum. É ferramenta, não vulnerabilidade; não há patch | ThreatDefence |
| Início do uso malicioso | Agosto de 2026 | FBI |
| Consoles expostos | 1.465 (Censys, início de novembro); mais de 1.600 (FBI, início de novembro); 3.754 serviços em 3.273 endereços para ARTEX e AntiFox (ThreatDefence, snapshot Shodan de 25/11/2026) | FBI; ThreatDefence |

## Continuidade após a remoção

A remoção do repositório original não interrompeu a distribuição. O FBI cita forks comunitários, variações localizadas, cópias arquivadas e uma versão comercial (ARTEX PRO). A Microsoft registra que, em novembro de 2026, a ThreatBook afirmou ser dona do ARTEX e passou a oferecer o ARTEX Pro.

| Variante ou fork | Observação | Fonte |
|---|---|---|
| BaaRai/ARTEX | Continuação comunitária ativa; usa a biblioteca de agentes BaaRai/Norma | README do fork |
| AntiFox (AntiFox-AI/antifox) | ARTEX 0.1.1 renomeado e mantido como projeto próprio | ThreatDefence |
| ScopeWeaver, LUCK, Guanlan SEC (观澜SEC), ARTEX MX, ARTEX v2 | Builds renomeados | ThreatDefence; Censys via ThreatDefence |
| Pojun (破军), FORANG, 月落, WSARTEX | Derivados com título de console alterado | ThreatDefence, `source-code-signals.md` |
| ARTEX PRO | Versão comercial | FBI; Microsoft |
| `tomicdd/artex`, `congdonglinux/artex` | Imagens Docker com backdoor no binário do console; 7.946 downloads até 03/11/2026 | BadByte via ThreatDefence |

A ReversingLabs analisou 184 binários de operadores em 11 famílias de forks, e a Cisco Talos associou mais de 2.500 endereços de C2 ao ARTEX (números reportados pela ThreatDefence).

## Por que importa para a defesa

- **Compressão de tempo.** Em várias intrusões do Storm-0940, o intervalo entre o alvo inicial e o acesso privilegiado foi menor que três horas (Microsoft, 21/10/2026).
- **Escala.** O VAPOR PANDA atingiu mais de 200 organizações em pelo menos 14 países em 11 dias (CrowdStrike).
- **Barreira de entrada baixa.** O FBI aponta que atores com pouca experiência técnica conduzem operações multi-alvo simultâneas.
- **Superfície periférica.** O ARTEX encontra e explora portais de parceiros, backends móveis, aplicações de funcionários, sistemas legados e integrações de terceiros (FBI, citando Akamai).
- **Janela de detecção curta.** O tráfego é ruidoso e dispara alertas, mas a velocidade deixa pouco tempo para resposta coordenada (FBI).

## Arquitetura de agentes

Arquitetura descrita pela Microsoft em 25/11/2026 ([What defenders need to know about ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)), ver também o diagrama [01-arquitetura-artex.png](../images/diagramas/01-arquitetura-artex.png): Goals agent, Planner agent, Worker agents, Reporter agent, grafo de conhecimento e condição de parada.

## Fontes

- FBI, FLASH-20261113-001, 13/11/2026: https://www.ic3.gov/CSA/2026/261113.pdf
- Microsoft Threat Intelligence, 25/11/2026: https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- Microsoft Threat Intelligence, 21/10/2026: https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/
- ThreatDefence, advisory: https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting
- ThreatDefence, repositório (commit 12e37af): https://github.com/ThreatDefence/agentic-attack-detections/tree/main/frameworks/artex
- BaaRai/ARTEX (commit 256e16a): https://github.com/BaaRai/ARTEX
- Perfil Autumn-27: https://github.com/Autumn-27
