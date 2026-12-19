# Projeto DIO Agent — Análise AppSec e Correção de Vulnerabilidades

Este projeto documenta uma atividade prática de segurança defensiva no **DIO Agent**. O trabalho começou com a revisão de uma função de login em Python, evoluiu para a correção da injeção SQL e do armazenamento de senhas e terminou com uma avaliação de configuração de um servidor Ubuntu. O histórico e as capturas de evidência estão incluídos no repositório[cite: 7].

> **Aviso:** este é um projeto de estudo e documentação. `agent/app.py` é um exemplo de autenticação com SQLite, não uma aplicação web pronta para produção. A conversa sobre o servidor contém recomendações; não comprova que mudanças tenham sido executadas nele[cite: 7].

## Objetivos

- Identificar como entradas não confiáveis podem alterar consultas SQL
- Corrigir o login com consultas parametrizadas
- Armazenar senhas com *hash* e *salt*, em vez de texto puro
- Validar o comportamento corrigido com testes locais
- Registrar uma análise defensiva de exposição de serviços em um servidor Ubuntu
- Organizar as conversas e evidências visuais para revisão e aprendizado[cite: 7]

## O que existe neste repositório

- `agent/app.py` — exemplo didático de cadastro e login em SQLite; usa parâmetros SQL, PBKDF2-HMAC-SHA256 com *salt* aleatório, comparação de *hash* em tempo constante e mensagens genéricas de falha
- `agent/knowledge/security-basics.md` — fundamentos sobre vulnerabilidade, ameaça, risco, pilares CIA e codificação defensiva
- `skills/vulnerability-analysis/` — roteiro que orienta o agente a mapear o contexto, localizar falhas, estimar severidade e recomendar mitigação defensiva
- `AGENTS.md`, `CLAUDE.md` e `agent/persona.md` — instruções, identidade e tom do DIO Agent
- `skills/` — demais habilidades do agente para aprendizagem, pesquisa e orientação
- `docs/conversas/seguranca-appsec.md` — registro das conversas sobre o código e o servidor
- `Evidencias/` — capturas de tela que documentam etapas da análise e da correção[cite: 7]

## Caso 1 — Autenticação e injeção SQL

A versão inicial de `fazer_login` inseria `usuario` e `senha` diretamente no texto da consulta SQL. Isso permitia que uma entrada especialmente construída alterasse a lógica da consulta e pudesse contornar a autenticação. A análise relacionou o cenário à técnica MITRE ATT&CK **T1190 — Exploit Public-Facing Application** somente se a função estiver acessível por uma aplicação exposta; o impacto depende da exposição e dos privilégios do banco[cite: 7].

A implementação atual evita essa classe de injeção usando parâmetros vinculados (`?`) e também[cite: 7]:

- Armazena apenas `password_hash`, gerado com PBKDF2-HMAC-SHA256 e *salt* aleatório
- Compara os *hashes* com `hmac.compare_digest`
- Valida tipo e tamanho de usuário e senha
- Retorna a mesma mensagem para credenciais inválidas
- Fecha as conexões SQLite[cite: 7]

A validação local registrada na conversa cobriu login válido, senha incorreta, tentativas de injeção nos campos de usuário e senha e confirmação de que o banco guarda o *hash*, não a senha original[cite: 7].

### Compatibilidade com bancos antigos

`inicializar_banco()` cria a nova estrutura para contas com `username` e `password_hash`; não migra automaticamente uma tabela antiga que use `password`. Faça backup e migração controlada ou redefina as senhas antes de usar contas existentes. Não armazene nem publique um arquivo de banco com dados reais[cite: 7].

## Caso 2 — Revisão de exposição do servidor Ubuntu

A conversa descreveu um servidor que deveria oferecer HTTP para redirecionamento, HTTPS para o site e SSH apenas para administração. A saída informada também mostrava PostgreSQL escutando em `5432`, SSH liberado para qualquer origem no firewall do sistema e atualizações pendentes. As regras públicas do Security Group foram explicitamente identificadas como observações simuladas[cite: 7].

A recomendação foi revisar o Security Group e o UFW, restringir o SSH ao IP/CIDR administrativo, remover a regra pública de PostgreSQL, confirmar que nenhum componente depende do banco antes de desativá-lo, criar backup/snapshot e investigar as atualizações pendentes. A porta `5432` parecia bloqueada pelo UFW informado, então a conversa não concluiu que o serviço estava comprovadamente acessível pela internet[cite: 7].

> **Importante:** as orientações foram discutidas, não executadas neste trabalho. Os dados restantes do servidor não foram explicitamente classificados como simulados. Revise e anonimize o registro e as capturas antes de publicar este repositório publicamente[cite: 7].

## Conversa e evidências

O registro textual está em [`docs/conversas/seguranca-appsec.md`](docs/conversas/seguranca-appsec.md). As imagens originais estão preservadas na pasta `Evidencias/`[cite: 7]:

| Evidência | Arquivo | O que documenta |
| :--- | :--- | :--- |
| Código de login em uma etapa intermediária | [`app_py.png`](Evidencias/app_py.png) | Consulta parametrizada; a captura não representa, sozinha, a versão final com hash de senha |
| Primeira análise AppSec | [`analise_hermes.png`](Evidencias/analise_hermes.png) | Diagnóstico da injeção SQL e ressalva sobre senha em texto puro |
| Melhorias de armazenamento | [`detalhes_melhoria.png`](Evidencias/detalhes_melhoria.png) | PBKDF2, salt, comparação de hash e observação sobre migração do banco |
| Segunda análise e resultado | [`app_py_segunda_analise_resultado.png`](Evidencias/app_py_segunda_analise_resultado.png) | Verificação da versão com `password_hash` e relato dos testes funcionais |
| Pergunta e resposta sobre segurança | [`pergunta_e_resposta_de_segurança_hermes.png`](Evidencias/pergunta_e_resposta_de_segurança_hermes.png) | Inventário defensivo inicial do servidor |
| Informações fornecidas pelo usuário | [`minha_resposta.png`](Evidencias/minha_resposta.png) | Serviços esperados e observação simulada sobre o Security Group |
| Recomendações de hardening | [`nova_resposta_hermes.png`](Evidencias/nova_resposta_hermes.png) | Prioridades para SSH, PostgreSQL, atualizações e verificação[cite: 7] |

### Destaque visual

![Segunda análise da correção de app.py](Evidencias/app_py_segunda_analise_resultado.png)[cite: 7]

## Como explorar o código

O módulo usa apenas a biblioteca padrão do Python. As funções principais são[cite: 7]:

- `inicializar_banco()` — cria a tabela de usuários para novas contas
- `criar_usuario(usuario, senha)` — gera e armazena o *hash* da senha
- `fazer_login(usuario, senha)` — consulta o usuário e verifica o *hash*[cite: 7]

O banco padrão fica ao lado de `agent/app.py`. O `.gitignore` exclui arquivos de banco e ambientes locais; mantenha essa proteção e não inclua dados reais no repositório[cite: 7].

## Limites do exemplo

Este módulo não implementa servidor HTTP, sessões, MFA, limitação de tentativas, recuperação de conta nem autorização para recursos. Em um sistema real, esses controles precisam ser projetados e testados no contexto da aplicação. A função de login não deve ser exposta diretamente à internet sem uma camada de aplicação e controles complementares[cite: 7].

## Preparação para publicação

- Revise as imagens e o registro da conversa para retirar informações operacionais reais
- Confirme a licença e a origem dos materiais: esta cópia não inclui arquivo `LICENSE` nem histórico Git
- Não adicione `.env`, credenciais, bancos de dados reais ou backups ao repositório
- O diretório `Evidencias/` usa essa capitalização; mantenha-a nos links, especialmente em ambientes Linux sensíveis a maiúsculas e minúsculas[cite: 7]

## Estrutura resumida

```text
.
├── README.md
├── AGENTS.md
├── CLAUDE.md
├── agent/
│   ├── app.py
│   ├── persona.md
│   └── knowledge/
├── docs/
│   └── conversas/seguranca-appsec.md
├── Evidencias/
└── skills/
    └── vulnerability-analysis
