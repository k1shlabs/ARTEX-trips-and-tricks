# 8. Emulação do ARTEX com Atomic Red Team

Os comportamentos do ARTEX são reproduzidos com testes atômicos no formato oficial do Atomic Red Team ([`../atomics/`](../atomics/)), executados com o Invoke-AtomicRedTeam entre um host atacante e os alvos do laboratório, com o Wazuh monitorando. Cada teste gera a telemetria descrita no material de referência (FBI, Microsoft, CrowdStrike, ThreatDefence, código do ARTEX) sem explorar vulnerabilidades.

## 8.1 Topologia

```text
                         ┌──────────────────────────────┐
                         │  Wazuh manager (wz-srv)      │
                         │  4.14.8 - regras ARTEX       │
                         └──────────────▲───────────────┘
                                        │ agentes Wazuh
              ┌─────────────────────────┴──────────────────────────┐
              │                                                    │
┌─────────────┴──────────────┐                        ┌────────────┴───────────────────┐
│ Ubuntu                     │                        │ Windows 10                     │
│ - Apache + PHP (alvo web)  │                        │ - Alvo Windows (Sysmon)        │
│ - Alvo Linux (auditd, FIM) │                        │ - Invoke-AtomicRedTeam local   │
│ - pwsh + Invoke-Atomic     │                        └────────────────────────────────┘
└─────────────▲──────────────┘
              │ HTTP (atomics web)
┌─────────────┴──────────────────────────┐
│ Kali Linux (laptop, mesma rede)        │
│ - ARTEX source attack simulation       │
│ - pwsh + Invoke-AtomicRedTeam          │
│ - Fase N3: ARTEX real com modelo local │
└────────────────────────────────────────┘
```

| Papel | Máquina | Testes |
|---|---|---|
| Atacante (origem do ARTEX) | Kali Linux | T1594, T1595.003, T1595.002, T1190, T1606, T1110.003, T1505.003-2 |
| Alvo web e Linux | Ubuntu | T1505.003-1, T1552.001, T1003.008, T1567, T1136.001 |
| Alvo Windows | Windows 10 | T1087.001, T1518.001, T1036.005, T1053.005, T1110.001 |

- Os testes de atacante rodam no Kali com PowerShell 7 e o Invoke-AtomicRedTeam. O executor `powershell` dos atomics já escolhe `curl` em Linux e `curl.exe` em Windows; essa troca foi testada em Linux com Invoke-AtomicTest.
- `allowed_ip` (T1505.003-1) e `collector_url` (T1567) apontam para o IP do Kali.
- Os testes de alvo rodam no próprio alvo (Ubuntu como root, Windows como administrador quando exigido).
- Na fase N3 (ARTEX real), o Kali recebe o agente Wazuh para registrar os sinais do host que roda o ARTEX (portas 8787 e 8788, `__artex-exec-drop`, `artex-pace` em `HTTP_PROXY`, DNS direto para resolvedores públicos).

## 8.2 Pré-requisitos de telemetria

Sem a telemetria, o teste roda e o Wazuh não vê nada. Conferir antes da primeira execução:

| Host | Requisito | Para quais testes |
|---|---|---|
| Ubuntu | `<localfile>` do `/var/log/apache2/access.log` no agente (já configurado) | Todos os testes web |
| Ubuntu | Cópia do decoder `0375-web-accesslog_decoders.xml` com o irmão de `user_agent` (instalada em 28/11/2026) | Regras de user agent |
| Ubuntu | auditd registrando `execve` do usuário do Apache e leitura de `/etc/shadow`, `.env` e credenciais | T1505.003-2, T1552.001, T1003.008, T1567 |
| Ubuntu | FIM em tempo real em `/var/www` e `/tmp/artex-probe-*` | T1505.003-1, T1136.001 |
| Windows 10 | Sysmon com eventos 1 (processo) e 11 (arquivo) enviados ao Wazuh | T1087.001, T1518.001, T1036.005, T1053.005 |
| Windows 10 | Auditoria de logon com falha (4625) | T1110.001 |
| Windows 10 | Opcional: auditoria de tarefa agendada (4698) | T1053.005 |

As regras de auditd e a configuração do Sysmon serão conferidas contra o baseline já existente no ambiente (`auditd-soc-baseline-rules.xml`) antes de qualquer mudança.

## 8.3 Instalação

**Kali Linux (atacante).** O PowerShell está no repositório principal do Kali desde novembro de 2019 (`apt update && apt -y install powershell`, tutorial oficial do Kali). Depois, o mesmo instalador abaixo, dentro do `pwsh`, com `$HOME/AtomicRedTeam` como caminho padrão.

**Windows 10 (PowerShell como administrador)**, conforme a wiki oficial do Invoke-AtomicRedTeam:

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam
```

Os atomics públicos não são necessários (sem `-getAtomics`). Copie a pasta `atomics/` deste repositório para cada máquina (no Windows, `C:\artex-defense-kit\atomics`) e configure o perfil:

```powershell
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
$PSDefaultParameterValues = @{"Invoke-AtomicTest:PathToAtomicsFolder" = "C:\artex-defense-kit\atomics"}
```

**Ubuntu:** o README oficial do Invoke-AtomicRedTeam exige PowerShell Core em Linux. Depois de instalado o `pwsh`, o mesmo instalador funciona, com `$HOME/AtomicRedTeam` como caminho padrão.

## 8.4 Ordem de execução

Cada fase roda, espera o Wazuh processar (cerca de 1 minuto), registra os alertas e executa o `-Cleanup` antes da próxima.

| Fase | Teste | Onde | Comando |
|---|---|---|---|
| 1. Reconhecimento | T1594 | Kali | `Invoke-AtomicTest T1594 -InputArgs @{ "target_url" = "http://IP_DO_UBUNTU" }` |
| | T1595.003 | Kali | `Invoke-AtomicTest T1595.003 -InputArgs @{ "target_url" = "http://IP_DO_UBUNTU" }` |
| | T1595.002 | Kali | `Invoke-AtomicTest T1595.002 -InputArgs @{ "target_url" = "http://IP_DO_UBUNTU" }` |
| 2. Acesso inicial | T1190 | Kali | `Invoke-AtomicTest T1190 -InputArgs @{ "target_url" = "http://IP_DO_UBUNTU" }` |
| | T1606 | Kali | `Invoke-AtomicTest T1606 -InputArgs @{ "target_url" = "http://IP_DO_UBUNTU" }` |
| | T1110.003 | Kali | `Invoke-AtomicTest T1110.003 -InputArgs @{ "target_url" = "http://IP_DO_UBUNTU" }` |
| 3. Web shell | T1505.003-1 | Ubuntu | `Invoke-AtomicTest T1505.003 -TestNumbers 1 -InputArgs @{ "allowed_ip" = "IP_DO_KALI" }` |
| | T1505.003-2 | Kali | `Invoke-AtomicTest T1505.003 -TestNumbers 2 -InputArgs @{ "target_url" = "http://IP_DO_UBUNTU" }` |
| 4. Pós-exploração Linux | T1552.001, T1003.008, T1567, T1136.001 | Ubuntu | `Invoke-AtomicTest T1552.001` (e os demais; T1567 com `collector_url` apontando para o IP do Kali) |
| 5. Host Windows | T1087.001, T1518.001, T1036.005, T1053.005, T1110.001 | Windows | `Invoke-AtomicTest T1087.001` (e os demais) |
| 6. Limpeza | Todos | Onde rodaram | `Invoke-AtomicTest <técnica> -Cleanup` |

Antes de cada teste: `-ShowDetails` para ler os comandos e `-CheckPrereqs` para conferir as dependências.

## 8.5 Telemetria e detecção esperadas

Regras nativas citadas existem no ruleset do Wazuh 4.14.8. Regras ARTEX ficam na faixa 106000 a 106199 e serão criadas e testadas uma a uma; até o teste, o estado é "planejada".

| Teste | Telemetria gerada | Regra nativa | Regra ARTEX (planejada) |
|---|---|---|---|
| T1594 | Access log: GET em `/env.js`, `.map`, `/swagger` com `norma/0.4` | - | Leitura de aplicação (vários desses caminhos da mesma origem) |
| T1595.003 | Access log: canário `/zzz-nonexistent-xyz123` + 120 x 404 a 5 req/s com `spa-api-recon` | 31101 (4xx), 31151 (14 x 4xx em 90 s) | Canário; user agent ARTEX (lista CDB); rajada 4xx com URLs distintas |
| T1595.002 | Access log: 7 famílias de user agent da mesma origem | - | Famílias de user agent da mesma origem (aproximada) |
| T1190 | Access log: SQLi, SSTI, XXE, traversal, SSRF para metadados | 31103/31152 (SQLi), 31104/31153 (ataque comum) | SSTI e XXE; IMDS no `url` |
| T1606 | Access log: JWT `alg: none` em 12 rotas e `code=AAAA` | - | Token sem assinatura; callback OAuth falso |
| T1110.003 | Access log: 30 POST em `/login.php` a 1 por segundo | - | Spray web (frequência de POST em caminho de login) |
| T1505.003-1 | FIM: `artex-lab-emu.php`, `cl1217.php`, `f1219a.php`, `z1219.php` adicionados | 554 (arquivo adicionado) | Script novo em pasta web |
| T1505.003-2 | Access log da página + auditd `execve` de `sh` e comandos com uid do Apache | - (sem regra nativa de web shell) | Servidor web gerando shell; rajada de descoberta |
| T1552.001 | auditd: leitura de `.env` e caminhos de credencial pelo usuário do Apache | - | Leitura de segredos |
| T1003.008 | auditd: tentativa de leitura de `/etc/shadow` negada | - | Leitura de segredos |
| T1567 | auditd: `curl -X POST` do usuário do Apache para URL externa | - | Saída de dados por HTTP |
| T1136.001 | auth.log: criação de `artexprobe`; FIM ou auditd em `/tmp/artex-probe-*` | 5902 (usuário criado) | Artefato com nome do ARTEX |
| T1087.001 | Sysmon 1: 12 comandos de descoberta em cerca de 6 s | 92031 a 92036 | Rajada de descoberta |
| T1518.001 | Sysmon 1: `tasklist` e `sc` com nomes de EDR | - | Inventário de EDR |
| T1036.005 | Sysmon 11 e 1: `svchost.exe` em `C:\ProgramData\artx5v\` | - | `svchost.exe` fora do System32; pasta `artx5v` |
| T1053.005 | Sysmon 1: `schtasks /create` com o nome falso do Edge; 4698 se auditado | - | Tarefa falsa de update do Edge |
| T1110.001 | Security 4625 x 10 | 60122, 60204 | - (cobertura nativa) |

## 8.6 Registro de execução no Wazuh

O Invoke-AtomicRedTeam registra cada execução (`-LoggingModule`, código em `Public/*-ExecutionLogger.psm1`):

| Módulo | Destino | Campos |
|---|---|---|
| `Default-ExecutionLogger` | CSV em `%TEMP%\Invoke-AtomicTest-ExecutionLog.csv` (Windows) ou `/tmp/...` (Linux) | Horário UTC, técnica, número, nome, host, IP, usuário, GUID, PID, exit code |
| `WinEvent-ExecutionLogger` | Windows Event Log "Atomic Red Team", EventID 3001 | Mesmos dados |
| `Syslog-ExecutionLogger` | Servidor syslog definido em `Public/config.ps1` | JSON |

Com o `WinEvent-ExecutionLogger` e um `<localfile>` do tipo `eventchannel` para o log "Atomic Red Team" no agente Windows, o Wazuh recebe o horário exato de cada teste. A comparação entre execuções e alertas na mesma janela de tempo gera a matriz de cobertura (detectado, não detectado, detectado por regra nativa). Essa ingestão ainda não foi testada.

## 8.7 Regras de segurança do laboratório

- Rodar só contra as VMs do laboratório, com autorização.
- A página `artex-lab-emu.php` executa uma lista fixa de comandos, não lê nenhum parâmetro da requisição e responde só ao IP definido em `allowed_ip`. Remover com `-Cleanup` ao fim de cada sessão.
- O `collector_url` do T1567 aponta para um endereço do laboratório. Nenhum dado sai para a internet.
- As credenciais dos testes (`.env`, senha do spray, chave `AKIAARTEXLAB0000TEST`) são falsas.
- Ler o teste com `-ShowDetails` antes de executar.

## Fontes

- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team (schema em `atomic_red_team/models.py`, commit a0e3f9b)
- Invoke-AtomicRedTeam: https://github.com/redcanaryco/invoke-atomicredteam (commit 8af478b) e https://www.atomicredteam.io/docs/invoke-atomicredteam/import-module
- Wiki, execução local: https://github.com/redcanaryco/invoke-atomicredteam/wiki/Execute-Atomic-Tests-(Local)
