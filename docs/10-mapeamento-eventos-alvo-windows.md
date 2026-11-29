# 10 - Mapeamento de eventos do alvo Windows (preparação)

Mapa dos eventos que geraram alerta no alvo Windows Server 2022 durante a preparação, das regras nativas que dispararam, das falsas atribuições de TTP e das lacunas de detecção para as técnicas de host do ARTEX.

## 10.1 Fonte e escopo

| Item | Valor |
|---|---|
| Arquivo | Relatório do Discover exportado em 29/11/2026 04:43:38 UTC (`tests/fixtures/2026-11-29-alertas-lab-ws2022-preparacao.csv`) |
| Linhas | 509 alertas |
| Host | Um único host: `agent.name` `lab-ws2022` (agente 013) é o mesmo `data.win.system.computer` `EC2AMAZ-24CAREK` (nome Windows da instância EC2). As 509 linhas têm o par `lab-ws2022` / `EC2AMAZ-24CAREK` |
| Período | Preparação do alvo (auditoria, Sysmon, agente, SCA, logons RDP). Nenhuma emulação executada |
| Campos | `rule.description`, `rule.id`, `agent.name`, `data.win.system.channel`, `data.win.system.computer`, `data.win.system.eventID` |
| Ruleset conferido | `wazuh/wazuh` tag v4.14.8 (commit f470ad7), `ruleset/rules` e `ruleset/sca/windows/cis_win2022.yml` |

Limites: o relatório não tem data/hora nem campos `win.eventdata`, e só contém eventos que casaram regra de nível 3 ou mais. Eventos gerados no host sem regra correspondente não aparecem aqui (seção 10.6).

## 10.2 Evento, regra e origem

| Canal | Event ID | Evento | Regra | Nível | MITRE da regra | Qtd. | Origem na preparação |
|---|---|---|---|---|---|---|---|
| Security | 4688 | Criação de processo | 67027 | 3 | - | 228 | Toda execução de processo (auditoria de Process Creation ligada pela baseline) |
| Security | 4673 | Serviço privilegiado chamado, falha | 60107 | 4 | T1078 | 121 | Ruído de sistema; regra genérica |
| Security | 4957 | Firewall não aplicou uma regra | 60104 | 5 | - | 60 | Ruído de sistema; só a regra genérica de AUDIT_FAILURE |
| Security | 4719 | Política de auditoria alterada | 991031 (custom) | - | - | 14 | Aplicação da baseline de auditoria (auditpol) |
| Security | 4674 | Operação em objeto privilegiado, falha | 60104 | 5 | - | 8 | Regra genérica de AUDIT_FAILURE |
| Security | 4672 | Privilégios especiais no logon | 991026 (custom) | 12 | - | 4 | Logon RDP do Administrator |
| Security | 4624 | Logon com sucesso | 92657 | 6 | T1550.002, T1078.002, T1021.001 | 3 | Logon RDP do Administrator a partir de LABDESK |
| Security | 4634 | Logoff | 60137 / 67023 | 3 | - | 3 / 1 | Fim de sessão RDP |
| Security | 4778 / 4779 | Sessão reconectada / desconectada | 60108 | 3 | T1078 | 1 / 1 | RDP |
| Sysmon | 11 | Arquivo criado | 92205 | 9 | T1105 | 11 | PowerShell criando arquivo executável em `Windows\Temp`, `system` ou `syswow64` (ver 10.3) |
| Sysmon | 1 | Processo criado | 92066 | 4 | T1059.001 | 9 | SCA do Wazuh: `powershell secedit /export` (ver 10.3) |
| Sysmon | 1 | Processo criado | 92021 | 3 | T1070.004 | 8 | SCA do Wazuh: `Remove-Item $env:TEMP\secpol.cfg` |
| Sysmon | 1 | Processo criado | 92031 | 3 | T1087 | 4 | SCA do Wazuh: `net user` |
| Sysmon | 7 | Imagem carregada | 92154 | 4 | T1053.005 | 3 | Processo carregando `taskschd.dll` |
| PowerShell | 4104 | Script block | 91816 | 4 | T1082 | 9 | SCA do Wazuh: script com `$env:TEMP` |
| System | 7040 | Tipo de inicialização de serviço alterado | 61104 | 3 | - | 12 | Instalação do agente e do Sysmon |
| System | 7045 | Serviço criado | 61138 | 5 | T1543.003 | 2 | Serviços `Sysmon64` e `SysmonDrv` |
| Application | 1000 | Erro de aplicação | 60602 | 9 | - | 3 | A identificar |
| Application | 16384 | Software Protection agendado | 60642 | 3 | - | 4 | Sistema |

## 10.3 O próprio Wazuh gerando alertas de TTP

O SCA do agente (política `cis_win2022.yml`) executa comandos PowerShell para ler a política de segurança. O agente é 32 bits (`C:\Program Files (x86)\ossec-agent`), então o PowerShell sai de `C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe`.

| Regra | Condição da regra (v4.14.8) | Comando do SCA que casa |
|---|---|---|
| 92066 (T1059.001) | `parentImage` powershell.exe e `image` em `Windows\(SysWOW64\|Temp)...exe` (`0800-sysmon_id_1.xml`) | `powershell secedit /export /cfg $env:TEMP\secpol.cfg` (10 comandos com `secedit` na política) |
| 92021 (T1070.004) | `originalFileName` PowerShell.EXE e `commandLine` com `Remove-Item\|rm\|del...` | `...; Remove-Item $env:TEMP\secpol.cfg` |
| 92031 (T1087) | `originalFileName` net.exe ou net1.exe | `net user` (2 comandos na política) |
| 91816 (T1082) | `scriptBlockText` com `$env:TEMP`, `$env:USERNAME`... (`0915-win-powershell_rules.xml`) | Script block dos comandos acima, com `$env:TEMP` |

Resultado: cada varredura SCA produz alertas mapeados em quatro técnicas (Execution, Defense Evasion, Discovery) sem nenhum atacante. No laboratório, isso se mistura com a emulação do ARTEX e infla a cobertura aparente.

92205 (nível 9, T1105) exige `image` powershell.exe criando arquivo com extensão executável (`.exe`, `.dll`, `.ps1`, `.bat`...) em `Windows\(system|syswow64|temp)`. Hipótese não confirmada: arquivos `.ps1` temporários criados pelo PowerShell em `C:\Windows\Temp` (TEMP da conta SYSTEM) a cada execução do SCA. Confirmação: campo `win.eventdata.targetFilename` dos 11 alertas.

Atribuição ao SCA confirmada pelo texto das regras e da política. Falta conferir `win.eventdata.parentImage` (esperado: `wazuh-agent.exe`) nos alertas para fechar a exceção (10.5).

## 10.4 Lacunas no ruleset nativo v4.14.8

Conferido por busca no `ruleset/rules` da tag v4.14.8.

| Evento ou comportamento | Cobertura nativa | Lacuna |
|---|---|---|
| Sysmon 16 (configuração do Sysmon alterada) | 61644, nível 0 | Troca ou remoção da configuração do Sysmon nunca gera alerta (T1562.001 / T1562.006) |
| 4719 (política de auditoria alterada) | 60112, nível 8 | Coberta. No wz-srv a custom 991031 substitui a nativa |
| 4672 (privilégios especiais) | 67028, nível 3 (exclui S-1-5-18) | No wz-srv a custom 991026 (nível 12) dispara em todo logon de administrador: ruído durante a emulação |
| 4688 (criação de processo) | 67027, nível 3, sem análise de linha de comando | Só contagem. Toda a lógica de processo fica com o Sysmon 1 |
| 4957 e 4674 | Só 60104 (AUDIT_FAILURE genérica), nível 5 | 68 alertas sem valor de detecção; candidatos a nível 0 |
| 4673 | 60107, nível 4 | 121 alertas; ruído de sistema |
| `schtasks /create` (Sysmon 1) | Nenhuma regra com `schtasks` | T1053.005 do ARTEX só aparece por 92154 (taskschd.dll, nível 4) e por 4698 se auditado (60228, nível 4) |
| `tasklist` / `sc query` com nomes de EDR | Nenhuma regra com `tasklist` | T1518.001 sem detecção |
| `svchost.exe` fora de `System32` | Nenhuma regra por caminho da imagem | T1036.005 sem detecção |
| Executável em `C:\ProgramData\<pasta>` | Nenhuma regra com `ProgramData` | Pasta de staging (ex.: `artx5v`) sem detecção |
| Rajada de descoberta (`whoami`, `net`, `nltest`, `systeminfo`...) | 92031 a 92036 isolados, nível 3, sem correlação | Comando isolado é rotina de administrador. A rajada em segundos (padrão do worker do ARTEX) não tem regra de frequência |
| 4625 em sequência (T1110.001) | 60122 e 60204 (8 falhas em 240 s pelo mesmo `ipAddress`, nível 10) | Coberta |

## 10.5 Melhorias propostas para as TTPs de host do ARTEX

Faixa Windows do projeto: 106080 a 106119. São propostas. Cada regra só entra no repositório depois de testada no `wazuh-logtest` e com o atomic correspondente no EC2.

| TTP (v13.1) | Proposta | Fonte |
|---|---|---|
| Higiene do laboratório | Regra nível 0 filha de 92066, 92021, 92031, 92205 e 91816 quando o pai for o agente Wazuh (`parentImage` `ossec-agent\\wazuh-agent.exe`, a confirmar) | Sysmon 1 e 11, PowerShell 4104 |
| T1562.001 | Sysmon 16 com nível alto, exceto o hash da baseline conhecida (`7CCF8957...`) | Sysmon 16 |
| T1087.001 / T1082 | Frequência: 5 ou mais processos de descoberta do mesmo `parentImage` em 60 s (`if_matched_sid` 92031-92036 + `same_field`) | Sysmon 1 |
| T1518.001 | `tasklist` ou `sc query` com nomes de serviços de EDR na linha de comando | Sysmon 1 |
| T1036.005 | `image` termina em `\svchost.exe` (ou outro binário de sistema) e não está em `System32`/`SysWOW64` | Sysmon 1 e 11 |
| T1053.005 | `schtasks /create` com nome de tarefa de update conhecido (Edge, Google) e binário fora do caminho do fabricante; 4698 com o mesmo critério | Sysmon 1, Security 4698 |
| T1110.001 | Coberto por 60204. Correlação opcional: 4625 seguido de 4624 do mesmo IP | Security |
| Redução de ruído | 4957 e 4674 para nível 0 no alvo do laboratório | Security |
| T1087.001 / T1069.001 | 4798 e 4799 em rajada (5 ou mais em 60 s) com `callerProcessName` fora de processos de sistema; correlacionar com a rajada do Sysmon 1 | Security |
| T1053.005 | 4702 (tarefa alterada) com o mesmo critério de nome e caminho do 4698 | Security |
| T1543.003 | 4697 com binário fora de `Program Files` / `System32` | Security |
| T1562.001 / T1562.002 | Sysmon 4 com estado `Stopped`; Security 1100 fora de janela de reinício (sem 4608/6005 na sequência) | Sysmon, Security |
| T1110 | 4776 com status de falha em sequência pela mesma `workstation`; complementa 60204 | Security |
| T1562.002 | Rajada de 4674 Success com `SeSecurityPrivilege` em objeto `Key` ou `File` por processo diferente de `lsass.exe` (centenas em minutos): mexida em SACL. Compensa o 4907, descartado pela query do agente. Referência de volume: aplicação da baseline gerou cerca de 3.000 em menos de 1 h | Security |

## 10.6 Gerado no host x alertado no Wazuh

Contagem por event ID no próprio host, últimas 8 horas, coletada em 29/11/2026 02:01 BRT (`tests/fixtures/2026-11-29-eventos-gerados-lab-ws2022.txt`). Cobertura nativa conferida nos campos `win.system.eventID` e nos grupos `sysmon_event_*` do ruleset v4.14.8.

Linha do tempo que limita a comparação: a instância subiu às 20:09 BRT, o agente foi instalado às 21:05, o Sysmon às 01:09 e os canais Sysmon e PowerShell passaram a ser coletados às 01:19. Eventos anteriores a cada marco existem no host, mas nunca chegaram ao manager.

### Eventos sem nenhuma regra nativa que gere alerta

| Canal | Event ID | Qtd. no host | Evento | Relevância para o ARTEX (ATT&CK v13.1) |
|---|---|---|---|---|
| Security | 4798 | 101 | Associação de grupos locais de um usuário enumerada | T1087.001. Rajada de descoberta do worker (`net user`, `whoami /groups`) gera este evento. Campo `callerProcessName` identifica quem enumerou |
| Security | 4799 | 33 | Membros de grupo local enumerados | T1069.001. Mesmo uso do 4798 (`net localgroup administrators`) |
| Security | 4648 | 15 | Logon com credenciais explícitas | T1078 e movimentação lateral. `net use` e `runas` com usuário informado |
| Security | 4702 | 25 | Tarefa agendada atualizada | T1053.005. A criação (4698) tem a 60228 (nível 4); a alteração não tem regra |
| Security | 4697 | 2 | Serviço instalado (Security) | T1543.003. No canal System o 7045 tem a 61138; no Security, nada |
| Security | 4776 | 11 | Validação de credencial NTLM | T1110. Spray contra contas locais gera 4776 com falha; só o 4625 tem regra |
| Security | 5379 | 70 | Credencial lida do Credential Manager | T1555.004 |
| Security | 4663 / 4657 | 9 / 2 | Acesso a objeto / valor de registro alterado (exigem SACL) | T1552.001 e T1003 em arquivos sensíveis; T1112 em chaves. Depende da seção 3.5 da baseline, ainda não aplicada |
| Security | 1100 | 2 | Serviço de log de eventos desligado | T1562.002. O 1102 (log limpo) tem regra; o 1100 não |
| Security | 5156 / 5158 | 1333 / 1392 | WFP: conexão permitida / bind de porta | T1071, T1567. Maior volume do host, sem regra. Útil para caça (destino de saída), custo alto de ingestão |
| Security | 4957, 4674 | 60, 11 | Regra de firewall não aplicada / operação privilegiada com falha | Sem valor para o ARTEX; só a genérica 60104 |
| Sysmon | 4 | 1 | Estado do serviço Sysmon alterado | T1562.001. Regra base 61606, nível 0 |
| Sysmon | 16 | 1 | Configuração do Sysmon alterada | T1562.001. Regra base 61644, nível 0 |
| Sysmon | 9 | 23 | RawAccessRead (leitura direta de volume) | T1006. Regra base 61611, nível 0, sem filhas |
| Sysmon | 17 | 10 | Pipe nomeado criado | T1559 / C2 por pipe. Regra base 61645, nível 0, sem filhas |
| Sysmon | 22 | 3 | Consulta DNS | T1071.004, enriquecimento de destino. Regra base 61650, nível 0, sem filhas |
| PowerShell | 40961, 40962, 53504 | 32 cada | Console PowerShell iniciado / IPC | Contexto de sessão; sem regra |

### Eventos com regra nativa que não apareceram no relatório

Horários conferidos no host em 29/11/2026 02:13 BRT. O relógio do Windows está em UTC (o `ossec.log` registrou 04:19 UTC para o reinício das 01:19 BRT). Agente instalado às 00:05 UTC.

| Event ID | Qtd. | Primeiro (UTC) | Último (UTC) | Regra nativa | Situação |
|---|---|---|---|---|---|
| 4608 | 3 | 28/11 23:02:17 | 28/11 23:10:12 | 60136 | Antes do agente: inicialização da instância |
| 4907 | 2 | 28/11 23:03:00 | 28/11 23:03:49 | 60112 (nível 8) | Antes do agente |
| 4616 | 6 | 28/11 23:03:15 | 28/11 23:04:52 | 60132 | Antes do agente |
| 4738 | 14 | 28/11 23:03:15 | 28/11 23:10:22 | 60110 (nível 8) | Antes do agente |
| 4735 / 4737 / 4781 | 50 / 2 / 26 | 28/11 23:03:50 | 28/11 23:03:50 | 60113, 60147, 60148, 60110 | Antes do agente, todos no mesmo segundo (configuração inicial da instância) |
| 4625 | 1 | 28/11 23:14:45 | 28/11 23:14:45 | 60105, 60122 | Antes do agente. 20:14 BRT, durante a exposição do RDP, mas local: `LogonType` 2 (interativo), usuário `Administrator`, `IpAddress` `-`, `WorkstationName` `EC2AMAZ-24CAREK`, processo `msedge.exe`, `Status` 0xc000006d / `SubStatus` 0xc000006a (senha incorreta). Senha digitada errada em prompt aberto pelo Edge dentro da sessão; não é tentativa externa |
| 4611 | 2 | 29/11 04:03:59 | 29/11 04:03:59 | Nenhuma | Depois do agente. A 60758 casa o número 4611, mas é regra do COM+ EventSystem (`if_sid` 60749, canal Application), não do Security. 4611 (processo de logon confiável registrado na LSA) não tem regra |

Achado de método: casar só pelo número do event ID superestima a cobertura. O mesmo número existe em provedores diferentes (Security, Application, VIPRE), e a regra só vale para o provedor da sua cadeia `if_sid`.

### Sysmon: gerado x alertado

| Event ID | Gerado | Regras filhas com nível >= 3 no ruleset | Alertas no relatório |
|---|---|---|---|
| 1 (processo) | 75 | 67 | 21 (92066, 92021, 92031) |
| 11 (arquivo) | 107 | 19 | 11 (92205) |
| 7 (imagem carregada) | 72 | 6 | 3 (92154) |
| 3 (rede) | 12 | 3 | 0 |
| 10 (acesso a processo) | 10 | 3 | 0 |
| 13 (registro) | 6 | 2 | 0 |
| 4, 9, 16, 17, 22 | 38 | 0 | 0 |

Parte dos eventos Sysmon é anterior ao início da coleta (01:09 a 01:19).
