# 3. Campanhas e atores

![Linha do tempo](../images/diagramas/04-linha-do-tempo.png)

## Resumo

| Ator | Classificação | Período | Alvos | Resultado reportado | Fonte |
|---|---|---|---|---|---|
| Storm-0940 | Alinhado ao Estado chinês, ativo desde 2021 | Set/2026 em diante | Centenas de organizações; tenants Microsoft 365 de clientes ConnectWise | Tentativas em 2.250+ tenants; acesso privilegiado em menos de 3 h em vários casos | Microsoft, 21/10/2026 |
| Não atribuído | Motivação financeira, falante de chinês (confiança moderada) | Fim de set. a início de out./2026 | Instituições financeiras sul-coreanas | Exfiltração de dados pessoais de cerca de 67.000 pessoas | CrowdStrike, 07/10/2026; FBI |
| VAPOR PANDA | China-nexus | A partir de 17/10/2026 (janela de 11 dias) | 200+ organizações em 14+ países | Pós-exploração em 9; password spray em mais 12 | CrowdStrike |
| Storm-3358 | Cibercriminoso (Camboja segundo ThreatDefence) | Out/2026 em diante | Setor financeiro | Upload anônimo e SSRF; WISP, vshell, AdaptixC2 | FBI; ThreatDefence |
| CRAFTY FALCON | Nome do CERT-In/CSIRT-Fin | Out a nov/2026 | BFSI na Índia | Transferências não autorizadas via APIs de pagamento; família ARTEX entre as ferramentas identificadas | CERT-In CIAD-2026-0058 |

A Microsoft cita também Crystal Typhoon e Salt Typhoon como atores que integraram o ARTEX às suas ferramentas, e Onyx Sleet e Pearl Sleet no contexto da adoção de IA (25/11/2026). Não há publicação que ligue os clusters entre si além do uso da mesma ferramenta.

## 3.1 Storm-0940 e a cadeia de suprimentos da ConnectWise

![Storm-0940 e ConnectWise](../images/diagramas/05-storm-0940-connectwise.png)

Atribuição da Microsoft (21/10/2026). A Huntress confirmou acesso não autorizado com telemetria própria e considera seus dados consistentes com a atribuição.

| Data (2026) | Evento | Fonte |
|---|---|---|
| Setembro | Início do uso do ARTEX para automatizar ataques | Microsoft |
| 10 a 14/10 | Password spray cross-tenant a partir de 144.172.64[.]99 contra 327 contas em 8 organizações; nenhum sucesso nessa fase | Microsoft |
| 11/10 | Pico de 2.900 falhas por minuto; mais de 111.000 falhas no dia; 151.000+ falhas na janela; 48 contas com mais de 1.000 falhas | Microsoft |
| 13 e 14/10 | Spray contra 4 tenants de escritórios de advocacia a partir de 144.172.64[.]128 com `curl/7.88.1` | Huntress |
| 15/10 01:58 UTC | Em cerca de 50 tenants, service principals dos apps Cloud Management atribuíram papéis de diretório (principalmente Exchange Administrator) | Huntress |
| 15/10 03:44 a 03:49 UTC | App "ConnectWise Cloud Management - MS Teams" se adicionou a Global Administrator; script `Python-urllib/3.12` fez 9 alterações de credenciais em 2 apps (6 com sucesso); segredos com validade até 2028 | Huntress |
| 15/10 09:25 a 12:35 UTC | Primeira onda contra 16 tenants (políticas públicas, segurança nacional, comércio, minerais críticos) com tokens Graph do app SkyKick | Huntress |
| 16/10 | Acesso não autorizado confirmado em 162 tenants; quase 1.000 tenants Entra com logins a partir de 144.172.64[.]128, mais de 300 com sucesso | Huntress |
| 16/10 | Aviso da ConnectWise; apps desabilitados até 17/10 17:15 ET | Microsoft; Huntress |
| 21/10 | Atribuição pública pela Microsoft | Microsoft |

Pontos técnicos:

- A autenticação usou client assertion do app; a credencial fica no tenant do fornecedor, não no do cliente (Huntress).
- Mais de 200 logins bem-sucedidos em menos de 4 minutos, usando 4 credenciais de aplicação (Microsoft).
- Alterações em apps não registram IP de origem no audit log do Entra, e leituras pelo Graph não geram registro de auditoria (Huntress).
- User agents: `Python-urllib/3.12`, `python-requests/2.31.0`, `python-requests/2.34.2`, `curl/7.88.1`, `azure-toolkit/1.0` (Microsoft). `kiota-dotnet` é usado pelos apps legítimos da ConnectWise e não é indicador (Huntress).

A Wiz, citada pelo The Hacker News, descreve a campanha ampliada contra fornecedores de TI e software: sondagem de fluxos SSO, spray contra Okta e Entra ID, abuso de reset de senha e recuperação de usuário, cadastro com e-mails descartáveis, sessões de 24 a 30 h e troca de IP em minutos após bloqueio.

## 3.2 Setor financeiro da Coreia do Sul

| Item | Detalhe | Fonte |
|---|---|---|
| Período | Fim de setembro a início de outubro de 2026 | CrowdStrike |
| Vítimas citadas | Shinhan Bank (vazamento em 30/09/2026) e KB Kookmin Bank (FSC); Shinhan Bank e Yegaram Savings Bank (The Hacker News) | FSC; The Hacker News |
| Alvos técnicos | Serviço de consulta de andamento de empréstimos usado por corretores; sistema móvel de apoio a funcionários | CrowdStrike |
| Infraestrutura | Backbone em IP de Hong Kong (não divulgado); 38.244.50[.]120 hospedando o ARTEX e diretório aberto com `CLAUDE.md` contendo prompt de pentest em chinês; 9 proxies | CrowdStrike |
| Modelos | DeepSeek v4.1-flash como backend principal, via revendedor `xcai[.]pro`; GLM-5.3 e Grok 4.6 em sessões adicionais de Claude Code | CrowdStrike |
| Dados | Nomes, telefones, renda e limites de crédito; cerca de 67.000 pessoas | Zscaler (imagem); FBI |
| Monetização | O ator pediu ao Claude ajuda para encontrar grupos sul-coreanos de venda de dados no Telegram | CrowdStrike; Zscaler |
| Resposta regulatória | Reunião de emergência da FSC em 02/10/2026; checklists de vulnerabilidade enviados às instituições | FSC |

Após a divulgação, o autor Autumn-27 declarou que o uso malicioso não tem relação com ele e converteu o projeto para código fechado (The Hacker News; perfil GitHub).

## 3.3 VAPOR PANDA

- Adversário China-nexus ativo desde 2021, historicamente focado em governo, think tanks, energia e extração (CrowdStrike). O The Hacker News registra o nome anterior VexatiousTemper e sobreposição com Earth Estries (Trend Micro).
- Primeira campanha do grupo com ferramenta de intrusão orientada por IA; alvos ampliados para farmacêutico, semicondutores, nuclear, defesa e chancelarias.
- Modelos: principalmente DeepSeek, com um segundo LLM comercial não identificado. Os agentes de planejamento consumiram cerca de 1,4 bilhão de tokens de entrada em uma única intrusão.
- Humano no loop: transcrições mostram instruções em chinês, rotuladas como "instrução humana" com horário de Pequim, para escrever web shells, extrair senhas de administrador de domínio e inventariar a cobertura do sensor EDR.

Cadeias documentadas pela CrowdStrike:

1. Farmacêutica dos EUA: SAML não assinado + XXE contra o serviço de metadados, role com comando administrativo sobre milhares de instâncias, escalada até administrador corporativo.
2. Farmacêutica dos EUA: web shells, serviço de orquestração sem autenticação levando a root em contêineres de produção, LAPS e RBCD.
3. Entidade governamental grega: exportação de diretório de 2022 com chaves não rotacionadas, token de administrador forjado, leitura de caixas de correio, configurações de VPN extraídas de e-mails enviados e chave de cliente VPN de um vazamento de maio de 2024.
4. Evasão de EDR: identificação de hosts Windows sem o sensor para concentrar a atividade.

BLOODALCHEMY: binário legítimo do GameHook renomeado `svchost.exe` carrega `graphics-hook-filter64.dll`, que descriptografa `graphics-hook_config.bin`. Implantado em um ministério do interior do Oriente Médio e em uma chancelaria latino-americana. Hashes e C2 em [04-indicadores.md](04-indicadores.md).

## 3.4 Índia: CRAFTY FALCON e APIs de pagamento

- CIAD-2026-0046 (09/10/2026, severidade crítica): exploração de APIs de pagamento e desembolso em BFSI, com transferências fraudulentas a partir da própria infraestrutura autorizada das vítimas. O texto cita ferramentas ofensivas assistidas por IA, sem nomear o ARTEX.
- CIAD-2026-0058 (04/11/2026, crítica): atribui a campanha ao CRAFTY FALCON e identifica a família ARTEX, PentAGI, Cairn e CyberStrikeAI entre as ferramentas. Relata ataques em feriados e fins de semana, reataque após remediação incompleta, abuso de AWS Systems Manager e Lambda, e transações-teste de valor mínimo (Rs. 1) seguidas de transferências altas.

## 3.5 Relatório relacionado: SCARLET LOOP (Brasil)

O relatório SCARLET LOOP (Zenox, 11/09/2026) não menciona o ARTEX. Entra neste repositório como referência de operação agêntica com alvo no Brasil: plataforma de credential stuffing e account takeover operada por grupo de língua portuguesa, com 12.277.358 credenciais testadas, 11.832 válidas e 219 domínios `.br` na lista final de alvos, concentrados em fidelidade, incentivos corporativos e gift cards. Os indicadores comportamentais B1 a B9 do relatório (falhas espalhadas por muitas contas, rajadas curtas seguidas de silêncio, sequência de `/login`, `/signin`, `/wp-login.php` na mesma sessão) se aplicam também à detecção de agentes como o ARTEX.

## Fontes

- Microsoft, 21/10/2026: https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/
- Microsoft, 25/11/2026: https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- Huntress: https://www.huntress.com/blog/vendor-credential-enables-unauthorized-access
- CrowdStrike, Coreia do Sul: https://www.crowdstrike.com/en-us/blog/unknown-threat-actor-uses-artex-to-target-south-korean-finance/
- CrowdStrike, VAPOR PANDA: https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/
- FSC (Coreia do Sul), 02/10/2026: https://fsc.go.kr/no010101/87869
- The Hacker News: https://thehackernews.com/2026/10/china-linked-hackers-use-artex-ai.html, https://thehackernews.com/2026/10/artex-ai-pentesting-tool-used-in-data.html, https://thehackernews.com/2026/10/chinese-hackers-use-ai-powered-artex-to.html
- CERT-In CIAD-2026-0046: https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0046
- CERT-In CIAD-2026-0058: https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0058
- Zenox, SCARLET LOOP: https://public.vydar.net/SCARLET_LOOP_Threat_Report_EN_v2.pdf
- FBI, FLASH-20261113-001: https://www.ic3.gov/CSA/2026/261113.pdf
