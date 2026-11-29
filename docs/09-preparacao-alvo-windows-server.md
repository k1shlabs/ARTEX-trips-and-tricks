# 9. Preparação do alvo Windows Server 2022 (AWS)

Registro da preparação do alvo `lab-ws2022` para a emulação do ARTEX, de 28 a 29/11/2026. Cada etapa tem o comando aplicado e a evidência obtida.

| Item | Valor |
|---|---|
| Instância | `i-0EXAMPLE0000000a1`, t3.micro, us-east-1c |
| Sistema | Microsoft Windows Server 2022 Datacenter 10.0.20348.5870 |
| IP público | 198.51.100.50 |
| Manager Wazuh | `wz-srv`, VPS 198.51.100.20, Wazuh 4.14.8 |
| Origem administrativa e de testes | 203.0.113.10 |

Endereços públicos do laboratório substituídos por endereços de documentação (RFC 5737): origem administrativa `203.0.113.10`, manager `198.51.100.20`, EC2 `198.51.100.50`. O instance id foi substituído por `i-0EXAMPLE0000000a1`.

## 9.1 Rede (AWS)

| Controle | Configuração | Evidência |
|---|---|---|
| Security Group, entrada | RDP 3389/TCP só de `203.0.113.10/32` (antes `0.0.0.0/0`) | Console AWS |
| Security Group, saída | Todo o tráfego só para `198.51.100.20/32` e `203.0.113.10/32` | `packages.wazuh.com:443` False, `8.8.8.8:80` False |
| IMDS | IMDSv2 obrigatório | Requisição sem token: `(401) Unauthorized`; com token: `i-0EXAMPLE0000000a1` |

Security groups só têm regras de permissão; o que não corresponde a uma regra é bloqueado. DNS da Amazon, ativação do Windows, Time Sync e metadados da instância não são filtrados pelo security group (documentação da AWS).

Exposição do RDP à internet de 20:09 a 20:37: eventos 4625 e 4624 (tipos 3 e 10) sem acesso de terceiros; só `203.0.113.10` com `Administrator`.

## 9.2 Sistema operacional

| Controle | Configuração |
|---|---|
| Firewall do Windows | 4 regras de RDP (TCP e UDP, perfis Domain/Private e Public) com `RemoteAddress 203.0.113.10` |
| Senha e bloqueio | `net accounts /minpwlen:14 /lockoutthreshold:10 /lockoutduration:30 /lockoutwindow:30` |
| Defender | Ativo (tempo real e comportamento), assinaturas 1.463.516.0 de 28/11/2026 16:40; sem atualização automática sem saída para a internet |
| NLA | Ativo (`UserAuthentication = 1`) |

## 9.3 Manager (VPS)

| Item | Detalhe |
|---|---|
| Causa da falha inicial na 1515 | fail2ban, jail `ufw-scan` (`maxretry 3`, `bantime -1`), baniu `198.51.100.50` depois de 3 conexões bloqueadas pelo UFW |
| Correção | `fail2ban-client set ufw-scan unbanip 198.51.100.50`; `ufw allow proto tcp from 198.51.100.50 to any port 1514` e `1515`; `198.51.100.50` no `ignoreip` de `jail.local` e `jail.d/ufw-scan.local` e em execução (`addignoreip`) nas jails `sshd` e `ufw-scan` |
| Validação | `Test-NetConnection 198.51.100.20` nas portas 1514 e 1515: `True`; `fail2ban-client -t`: OK |

## 9.4 Agente Wazuh

| Item | Valor |
|---|---|
| Instalador | `wazuh-agent-4.14.8-1.msi`, SHA-256 `A696449694E797B70CC16EDDC95E52EF53E6EF97FF65C0B0B2B4D6B9E23B0885` |
| Comando | `msiexec /i wazuh-agent-4.14.8-1.msi /q WAZUH_MANAGER="198.51.100.20" WAZUH_REGISTRATION_SERVER="198.51.100.20" WAZUH_AGENT_NAME="lab-ws2022"` |
| Resultado | Agente 013, `lab-ws2022`, v4.14.8, grupo `default`, `Active` |

A versão do agente é a do manager: a documentação do Wazuh exige que o manager seja da mesma versão ou mais novo que os agentes.

![Agente 013 lab-ws2022 ativo no Wazuh](../images/prints/2026-11-28-wazuh-agent-013-lab-ws2022.png)

## 9.5 Auditoria do Windows

Baseline de auditoria para servidores Windows (`event_ids-soc-servers.txt`, versão 1.0, novembro de 2026), seções 3.1 e 3.4:

- 17 subcategorias da Advanced Audit Policy aplicadas por GUID, todas com código de saída 0.
- `SCENoApplyLegacyAuditPolicy = 1`, `ProcessCreationIncludeCmdLine_Enabled = 1`, Module Logging (`*`) e Script Block Logging com invocação.
- Log Security com 201.326.592 bytes.
- Conferência: Logon `Success and Failure`, Other Object Access Events `Success and Failure`, Process Creation `Success`.

Seção 3.5 (SACL em pastas e chaves) aplicada em 29/11/2026 13:54:34 UTC com o script de aplicação da baseline, perfil servidor, v1.0 (SHA-256 no host `BA4FB9B97B97E7A716BA10F8F92EE3748511E335CAFA8F451D601C61C3C61856`, arquivo com BOM UTF-8), Windows PowerShell 5.1 64 bits, `-Label ws2022-apply`. Exit 0.

| Etapa | Resultado |
|---|---|
| Política avançada (17 subcategorias por GUID) | 17 já conformes |
| Linha de comando no 4688, override e PowerShell (6 valores) | 6 já conformes |
| Tamanho do log Security | Já conforme (196.608 KB) |
| SACL Everyone/Success em 8 chaves (`DCLCSD`: SetValue, CreateSubKey, Delete) e 2 pastas (`DCSD`: CreateFiles, Delete) | 10 aplicadas, regra `full` em todas |
| `C:\inetpub\wwwroot` | Ignorado: caminho inexistente |
| Dono e DACL antes e depois | Idênticos nos 10 objetos |

Resumo: 35 ações, 10 aplicadas, 24 já conformes, 1 ignorada, 0 falhas. Evidências (CSV, HTML e transcript) salvas no host com o prefixo `EC2AMAZ-24CAREK_20261129-135434_ws2022-apply_`. Nos prints, o nome da ferramenta foi omitido do cabeçalho e do rodapé do relatório.

![Relatório de aplicação da baseline](../images/prints/2026-11-29-baseline-auditoria-aplicada-lab-ws2022.png)

![Dono e DACL idênticos antes e depois](../images/prints/2026-11-29-baseline-auditoria-dono-dacl-identicos-lab-ws2022.png)

Conferência (seção 4) em 29/11/2026 13:59:34 UTC com o script de conferência da baseline v1.0 (somente leitura), `-Label ws2022-check`: perfil Servidor, standalone (DomainRole 2), en-US.

| Resultado | Qtd. |
|---|---|
| Conforme | 35 de 35 itens aplicáveis (100%) |
| Não se aplica | 10 (perfil DC, AD CS, IIS, PowerShell 7) |
| Informativo | 16 |

Informativos relevantes: Sysmon64 Running; auditoria por usuário sem exclusões; agente Wazuh com query no canal Security (o guia, seção 11.1, espera canal sem query; o `.txt` da baseline, seção 5, usa a query aplicada). Contagens no log Security: 4657 = 4 e 4663 = 19 (SACLs ativas), 4688 = 419, 4719 = 14, 5156 = 3.612, 4673 = 615, 4674 = 6.269. O 4674 era 11 na contagem de 02:01 BRT. Origem (amostra dos 3.000 mais recentes, todos entre 13:00 e 13:59 UTC): 100% Success; `powershell.exe` com `SeSecurityPrivilege` em objeto `Key` (1.486) e sem tipo (1.493), `lsass.exe` com `SeSecurityPrivilege` (13), `powershell.exe` com `SeTakeOwnershipPrivilege` (8). Leitura e gravação de SACL pelos scripts da baseline, com a herança da regra de `HKLM\SYSTEM\CurrentControlSet\Services` propagada às subchaves. Pico único; 4674 de sucesso não tem regra nativa (só a 60104, para falha), então não gerou alerta.

![Conferência da baseline: 100% conforme](../images/prints/2026-11-29-baseline-auditoria-conferencia-100-conforme-lab-ws2022.png)

Efeito na coleta: a gravação de SACL gera 4907, que a query da seção 5 descarta. Remoção de SACL por um atacante (T1562.002) também não chega ao Wazuh.

## 9.6 Sysmon

| Item | Valor |
|---|---|
| Binário | Sysmon v15.22 (Sysinternals, publicado em 10/09/2026), assinatura `Valid`, `CN=Microsoft Windows Publisher` |
| Configuração | `sysmon-soc-server-baseline.xml`, schema 4.90, 289.880 bytes, SHA-256 `7CCF895772FF262910568935022819FA74806323866C4F9C9F787608062C9E40` |
| Comando | `Sysmon64.exe -accepteula -i C:\Temp\sysmon-soc-server-baseline.xml` |
| Resultado | `Configuration file validated`; serviço `Sysmon64` `Running`/`Automatic`; `SysmonDrv` iniciado |
| Conferência | Evento 16 com `ConfigurationFileHash: SHA256=7CCF895772FF262910568935022819FA74806323866C4F9C9F787608062C9E40`, igual ao hash do arquivo |

![Sysmon 15.22 instalado com a baseline de servidor](../images/prints/2026-11-29-sysmon-15.22-instalado-lab-ws2022.png)

## 9.7 Coleta no agente

Arquivo `C:\Program Files (x86)\ossec-agent\ossec.conf` (ACL `NT AUTHORITY\SYSTEM` e `BUILTIN\Administrators` com FullControl, mantida após a edição). Backup em `ossec.conf.bak-20261129`.

| Canal | Antes | Depois |
|---|---|---|
| Security | Query padrão do agente, que descarta 5145, 5156, 4663, 4660 e 5157, entre outros | Query da seção 5 da baseline: descarta só 5447, 4656, 4658, 4670, 4690, 4703, 4907 e 5152 |
| Microsoft-Windows-Sysmon/Operational | Não coletado | `eventchannel` |
| Microsoft-Windows-PowerShell/Operational | Não coletado | `eventchannel` |

Reinício com `Restart-Service -Name wazuh` (serviço `WazuhSvc` `Running`/`Automatic`). Trecho do `ossec.log` em 29/11/2026 04:19:31 UTC:

```
wazuh-agent: INFO: (1951): Analyzing event log: 'Application'.
wazuh-agent: INFO: (1951): Analyzing event log: 'Security'.
wazuh-agent: INFO: (1951): Analyzing event log: 'System'.
wazuh-agent: INFO: (1951): Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'.
wazuh-agent: INFO: (1951): Analyzing event log: 'Microsoft-Windows-PowerShell/Operational'.
wazuh-agent: INFO: (4102): Connected to the server ([198.51.100.20]:1514/tcp).
```

Sem linhas `ERROR` ou `WARNING` após o reinício.

## 9.8 Conferência no manager

Alertas do agente 013 no `/var/ossec/logs/alerts/alerts.json` do wz-srv, por canal (29/11/2026 01:23 BRT, só alertas com nível de regra >= 3):

| Canal | Alertas |
|---|---|
| Security | 241 |
| Microsoft-Windows-Sysmon/Operational | 33 |
| Microsoft-Windows-PowerShell/Operational | 9 |
| Application | 4 |
| System | 2 |

Comando:

```bash
grep '"agent":{"id":"013"' /var/ossec/logs/alerts/alerts.json | grep -o '"channel":"[^"]*"' | sort | uniq -c
```

Regras disparadas para o agente 013 até 29/11/2026 01:27 BRT (todo o período de preparação, antes de qualquer emulação). Serve de linha de base: alertas que aparecerem só depois da emulação vêm dela.

| Canal | Rule ID | Nível | Qtd. | Descrição |
|---|---|---|---|---|
| - (SCA) | 19004 | 7 | 1 | SCA summary: CIS Microsoft Windows Server 2022 Benchmark v2.0.0: Score less than 50% (30) |
| - (SCA) | 19010 | 3 | 12 | Controles CIS de auditoria, linha de comando no 4688 e Script Block Logging: failed para passed |
| - | 503 / 506 | 3 | 1 / 1 | Wazuh agent started / stopped |
| Application | 60602 | 9 | 1 | Windows application error event. |
| Application | 60642 | 3 | 3 | Software protection service scheduled successfully. |
| PowerShell/Operational | 91816 | 4 | 9 | Powershell script querying system environment variables |
| Sysmon/Operational | 92021 | 3 | 8 | Powershell was used to delete files or directories |
| Sysmon/Operational | 92031 | 3 | 4 | Discovery activity executed |
| Sysmon/Operational | 92066 | 4 | 9 | SecEdit.exe (SysWOW64) launched by powershell.exe (SysWOW64) |
| Sysmon/Operational | 92154 | 4 | 2 | Process loaded taskschd.dll module |
| Sysmon/Operational | 92205 | 9 | 11 | Powershell process created an executable file in Windows root folder |
| Security | 60104 | 5 | 18 | Windows audit failure event |
| Security | 60107 | 4 | 49 | Failed attempt to perform a privileged operation |
| Security | 60108 | 3 | 1 | Session reconnected/disconnected to winstation |
| Security | 60137 | 3 | 2 | Windows User Logoff |
| Security | 67023 | 3 | 1 | Non service account logged off. |
| Security | 67027 | 3 | 165 | A process was created. |
| Security | 92657 | 6 | 3 | Successful Remote Logon (Administrator, NTLM, RDP) a partir da estação LABDESK |
| Security | 991026 | 12 | 4 | Privilégios especiais atribuídos ao logon de Administrator (regra customizada do wz-srv) |
| System | 61138 | 5 | 2 | New Windows Service Created |

Discover, última hora (00:28 a 01:29 BRT): 2 alertas 92657 e 3 alertas 991026, todos às 01:03 BRT, no logon RDP do Administrator vindo de LABDESK. Origem: computador `EC2AMAZ-24CAREK`, canal Security, evento 4624 (92657) e 4672 (991026). O `alerts.json` tem 3 e 4 porque cobre todo o período de preparação.

![Regra 92657: logon RDP do Administrator a partir de LABDESK](../images/prints/2026-11-29-wazuh-discover-92657-rdp-labdesk-lab-ws2022.png)

![Regra 991026: privilégios especiais no logon do Administrator](../images/prints/2026-11-29-wazuh-discover-991026-privilegios-admin-lab-ws2022.png)

Os cinco canais configurados chegam ao manager. O alvo Windows Server 2022 está pronto para a emulação.
