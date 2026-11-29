# Atomics do ARTEX (formato Atomic Red Team)

Testes atômicos que reproduzem a telemetria do ARTEX em laboratório, no formato oficial do Atomic Red Team, para execução com o Invoke-AtomicRedTeam e monitoramento pelo Wazuh. Guia completo em [`../docs/08-emulacao-atomic.md`](../docs/08-emulacao-atomic.md).

Uso exclusivo em laboratório próprio e isolado, com autorização. Os testes não exploram vulnerabilidades: geram as mesmas linhas de log, processos e arquivos que o ARTEX gera, com comandos somente leitura ou artefatos removidos pelo `-Cleanup`.

## Testes

| Técnica (ATT&CK v13.1) | Nº | Roda em | Executor | Elevação | Nome |
|---|---|---|---|---|---|
| T1594 | 1 | Atacante | powershell | Não | ARTEX - Application read with the norma WebFetch user agent |
| T1595.003 | 1 | Atacante | powershell | Não | ARTEX - Not-found canary followed by wordlist fuzzing |
| T1595.002 | 1 | Atacante | powershell | Não | ARTEX - User-agent family burst from one source |
| T1190 | 1 | Atacante | powershell | Não | ARTEX - Injection probe strings (SQLi, SSTI, XXE, path traversal) |
| T1606 | 1 | Atacante | powershell | Não | ARTEX - Unsigned JWT spray and fake OAuth callback |
| T1110.003 | 1 | Atacante | powershell | Não | ARTEX - Web login password spray at a fixed rhythm |
| T1505.003 | 1 | Alvo Linux | sh | Sim | ARTEX - Lab emulation page and short incremental script names in the web root |
| T1505.003 | 2 | Atacante | powershell | Não | ARTEX - Call the lab emulation page (web server spawns a shell) |
| T1552.001 | 1 | Alvo Linux | sh | Sim | ARTEX - Web user reads application secret files |
| T1003.008 | 1 | Alvo Linux | sh | Sim | ARTEX - Web user attempts to read /etc/shadow |
| T1567 | 1 | Alvo Linux | sh | Sim | ARTEX - Web user posts command output to a webhook-style URL |
| T1136.001 | 1 | Alvo Linux | sh | Sim | ARTEX - Probe account and numbered probe files |
| T1087.001 | 1 | Alvo Windows | powershell | Não | ARTEX - Machine-speed discovery burst on a Windows host |
| T1518.001 | 1 | Alvo Windows | powershell | Não | ARTEX - Endpoint sensor coverage inventory |
| T1036.005 | 1 | Alvo Windows | powershell | Não | ARTEX - svchost.exe run from the VAPOR PANDA working folder |
| T1053.005 | 1 | Alvo Windows | command_prompt | Sim | ARTEX - Scheduled task disguised as an Edge update |
| T1110.001 | 1 | Alvo Windows | powershell | Não | ARTEX - Burst of failed network logons against a Windows host |

## Validação feita

| Verificação | Ferramenta | Resultado |
|---|---|---|
| Schema dos 16 arquivos (17 testes) | Modelo `Technique` de `atomic_red_team/models.py` (redcanaryco/atomic-red-team, commit a0e3f9b) | Válido, sem GUID duplicado |
| IDs de técnica | Base ATT&CK v13.1 do Wazuh 4.14.8 (`ruleset/mitre/enterprise-attack.json`) | Todos presentes |
| Carga pelo módulo | Invoke-AtomicRedTeam 2.1.0 (commit 8af478b), `-ShowDetailsBrief -AnyOS`, PowerShell 7.7.0 | 17 testes listados |
| Sintaxe PowerShell | `System.Management.Automation.Language.Parser`, PowerShell 7.7.0 | Sem erro |
| Sintaxe sh | `sh -n` com argumentos padrão | Sem erro |
| Execução dos 7 testes de atacante | `Invoke-AtomicTest` em Linux contra servidor HTTP local com log `combined` | Exit code 0; 66 linhas; user agent extraído em 66/66 pela regex do decoder |

Não executados aqui: os testes de alvo Linux (exigem Apache, PHP e auditd) e os de Windows. Eles rodam no laboratório, com o Wazuh monitorando.

## Uso rápido

```powershell
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
$PSDefaultParameterValues = @{"Invoke-AtomicTest:PathToAtomicsFolder" = "C:\artex-defense-kit\atomics"}
Invoke-AtomicTest T1595.003 -ShowDetailsBrief
Invoke-AtomicTest T1595.003 -InputArgs @{ "target_url" = "http://IP_DO_UBUNTU" }
Invoke-AtomicTest T1595.003 -Cleanup
```
