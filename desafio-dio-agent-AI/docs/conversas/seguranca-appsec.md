# Registro da conversa: análise AppSec e hardening do servidor

Este documento reúne as mensagens desta conversa relacionadas à análise defensiva do código de autenticação e à configuração do servidor Ubuntu. O código atual está em [`agent/app.py`](../../agent/app.py).

Antes de publicar este arquivo em um repositório público, revise os detalhes operacionais. As observações do Security Group foram marcadas pelo usuário como simuladas; os demais dados do servidor não foram explicitamente classificados como simulados.

## 1. Revisão inicial de `app.py`

**Usuário:**

> Atue como um Especialista em AppSec. Leia o arquivo app.py nesta pasta. Identifique se existe alguma vulnerabilidade crítica, explique como um atacante poderia explorá-la, cite a técnica correspondente no MITRE ATT&CK e reescreva o código corrigindo a falha de forma segura.

**Assistente:**

> Não encontrei `app.py` na pasta raiz do projeto. Há um arquivo com esse nome em `hermes_platform/resolver/app.py`; você quer que eu analise e corrija esse, ou pode indicar o caminho correto?

**Usuário:**

> desculpe ele esta em algum lugar dentro da pasta do projeto

A busca encontrou `agent/app.py`. O trecho original montava a consulta SQL por interpolação direta de `usuario` e `senha`, permitindo injeção SQL e potencial desvio da autenticação.

**Assistente:**

> Encontrei uma **injeção SQL** em `agent/app.py`: o código interpolava `usuario` e `senha` diretamente na consulta. Um atacante poderia enviar uma entrada como `' OR 1=1 -- ` para alterar a condição do login e, dependendo dos dados retornados, contornar a autenticação.
>
> **MITRE ATT&CK: T1190 — Exploit Public-Facing Application**, caso essa função esteja acessível por uma aplicação exposta. O impacto depende da exposição e dos privilégios associados à conta do banco.
>
> Reescrevi o arquivo usando parâmetros SQL (`?`) e valores separados, além de garantir o fechamento da conexão. A ferramenta confirmou a edição e passou sua verificação de lint.
>
> **Limitação:** a validação funcional não foi executada porque o comando de teste foi bloqueado. Além disso, o código ainda compara senhas em texto simples; antes de usar em produção, será necessário migrar para hashes de senha, como Argon2id ou bcrypt.

## 2. Armazenamento seguro de senhas e nova varredura

**Usuário:**

> pode gerar um novo código porem seguro?

**Assistente:**

> Atualizei `agent/app.py` com uma versão mais segura. Ela usa consultas parametrizadas, armazena senhas com PBKDF2-HMAC-SHA256 e salt aleatório, compara hashes em tempo constante e retorna a mesma mensagem para logins inválidos.
>
> Para usar o novo fluxo, inicialize o banco com `inicializar_banco()` e cadastre contas com `criar_usuario()`. **Atenção:** isso cria a estrutura nova (`username`, `password_hash`), mas não migra automaticamente uma tabela antiga com senhas em texto puro. Faça uma migração ou redefina as senhas antes de usar contas existentes. Restrinja também o acesso ao arquivo do banco.
>
> A verificação de lint passou; não executei testes funcionais.

**Usuário:**

> legal, o arquivo foi atualizado. Podem fazer uma nova varredura e verificar s eo problema foi resolvido?

**Assistente:**

> Sim. A nova varredura não encontrou consultas SQL montadas com dados do usuário. O teste funcional passou: login válido aceito, senha incorreta e tentativas de injeção nos campos de usuário e senha rejeitadas; a senha foi armazenada como hash PBKDF2, não em texto puro. A falha associada à técnica MITRE ATT&CK T1190 foi corrigida neste caminho de login.
>
> Ainda falta migrar o banco antigo, se ele tiver a coluna `password` com senhas em texto puro: o código novo espera `password_hash` e não faz essa migração automaticamente. Também recomendo implementar limitação de tentativas no serviço que chama o login. `agent/app.py` aparece como arquivo não rastreado no Git.

## 3. Avaliação defensiva do servidor Ubuntu

**Usuário:**

> Quero analisar uma vulnerabilidade.
>
> Tenho um servidor Ubuntu exposto na internet. Não sei por onde começar.

**Assistente:**

> Comece por um inventário defensivo, sem tentar explorar o servidor. Rode estes comandos no próprio Ubuntu e remova IPs, domínios ou nomes sensíveis antes de compartilhar os resultados:
>
> ```bash
> lsb_release -a
> sudo ss -lntup
> sudo ufw status verbose
> sudo systemctl --failed
> sudo apt update
> apt list --upgradable
> ```
>
> Eles mostram a versão do sistema, serviços escutando, estado do firewall, serviços com falha e atualizações disponíveis. Compare as portas abertas com o que você espera oferecer publicamente. Confira também as regras de firewall do provedor — elas são separadas do firewall do Ubuntu.
>
> Não atualize nem altere o SSH às cegas: faça backup e mantenha acesso pelo console do provedor para evitar se bloquear. Se suspeitar que o servidor já foi comprometido, preserve logs e tire um snapshot antes de mudanças.

**Usuário:**

> O servidor precisa oferecer apenas um site em HTTPS (porta 443), redirecionamento de HTTP (porta 80) e SSH (porta 22) restrito para administração, sem banco de dados nem painéis expostos na internet.
>
> Versão do sistema (`lsb_release -a`):
> Distributor ID: Ubuntu; Description: Ubuntu 24.04.1 LTS; Release: 24.04; Codename: noble.
>
> Portas e serviços ouvindo (`sudo ss -lntup`):
> tcp LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1140,fd=6)); tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=1140,fd=7)); tcp LISTEN 0 511 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=890,fd=3)); tcp LISTEN 0 128 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=1320,fd=5)).
>
> Firewall do SO (`sudo ufw status verbose`): ativo; logging on (low); default deny (incoming), allow (outgoing), disabled (routed); 22/tcp, 80/tcp e 443/tcp permitidos de qualquer origem.
>
> Serviços com falha (`sudo systemctl --failed`): `unattended-upgrades.service loaded failed failed Unattended Upgrades Shutdown`.
>
> Atualizações pendentes (`apt list --upgradable`): openssh-server 1:9.6p1-3ubuntu13.5; libssl3t64 3.0.13-0ubuntu3.4; postgresql-16 16.4-0ubuntu0.24.04.2.
>
> Observações adicionais (simuladas): no painel do provedor, o Security Group libera 22, 80, 443 e 5432 para 0.0.0.0/0; ainda não foram feitos snapshot nem backup de `/etc/ssh/sshd_config`.

**Assistente:**

> Há dois problemas prioritários:
>
> - SSH (`22/tcp`) está aberto para qualquer origem no Security Group e no UFW, embora devesse ser restrito à administração.
> - PostgreSQL está escutando em todas as interfaces (`0.0.0.0:5432`) e o Security Group libera a porta publicamente. O UFW, pelo estado informado, parece bloquear conexões de entrada na 5432; então não está comprovado que o PostgreSQL seja acessível pela internet. Ainda assim, remova a regra pública do Security Group — não dependa de uma única camada de firewall.
>
> Faça as mudanças nesta ordem:
>
> 1. No Security Group, remova a liberação da porta 5432 para `0.0.0.0/0` e para IPv6, se houver. Restrinja a porta 22 ao IP ou CIDR de saída usado pela administração. Não compartilhe esse IP publicamente.
> 2. Antes de alterar o SSH ou instalar atualizações, crie um snapshot/backup. Adicione primeiro a regra restrita de SSH no UFW; teste uma segunda conexão SSH sem fechar a atual; só então remova as regras `22/tcp` abertas para `Anywhere`, inclusive as IPv6, se existirem. Confira `sudo ufw status numbered` antes de apagar regras.
> 3. Como você não precisa de PostgreSQL, confirme que nenhum componente do site depende dele e então pare e desabilite o serviço:
>
>    ```bash
>    sudo systemctl disable --now postgresql
>    sudo ss -lntup
>    ```
>
>    A porta 5432 não deve mais aparecer.
> 4. Instale as atualizações pendentes em uma janela de manutenção, mantendo acesso ao console do provedor:
>
>    ```bash
>    sudo apt-get update
>    sudo apt-get install --only-upgrade openssh-server libssl3t64 postgresql-16
>    ```
> 5. Investigue a falha do `unattended-upgrades`; o estado “Shutdown” sozinho não prova que as atualizações automáticas estejam quebradas:
>
>    ```bash
>    sudo systemctl status unattended-upgrades.service --no-pager
>    sudo journalctl -u unattended-upgrades.service -b --no-pager
>    ```
>
> Em resumo: a exposição pública do SSH está confirmada; a do PostgreSQL é uma configuração insegura, mas o UFW informado parece bloquear a entrada. Depois das mudanças, verifique se apenas 80/443 estão públicos e se 22 está acessível somente pela rede administrativa.

## Observações

- O teste local da função de login foi feito com banco temporário: login válido, senha inválida, payloads de injeção nos dois campos e armazenamento como hash passaram.
- Os comandos de hardening do Ubuntu foram recomendações; não foram executados neste ambiente.
- Não foram incluídos endereços IP, credenciais ou chaves privadas neste registro.
