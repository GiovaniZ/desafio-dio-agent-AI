# Pilares de Segurança em Aplicações

Repositório de referência para o DIO Agent diagnosticar cenários, estimar criticidade e conduzir correções com linguagem direta, evitando termos técnicos sem necessidade.

## Diferença entre Falha, Ameaça e Risco

Na prática, essas palavras costumam ser trocadas, mas cumprem papéis distintos:

- **Falha (vulnerabilidade):** ponto fraco presente em um script, ajuste de sistema, arquitetura ou rotina (por exemplo, montar SQL via interpolação de variáveis ou aceitar credenciais frágeis).
- **Ameaça:** ator ou ocorrência capaz de tirar proveito dessa brecha e provocar dano (como robôs de varredura na rede, agentes mal-intencionados ou falhas operacionais).
- **Risco:** resultado da chance de ocorrência somada ao estrago esperado. Quando não há brecha ou não há quem a explore, a exposição diminui.

**Síntese rápida:** uma *ameaça* tira proveito de uma *falha* e materializa um *risco*.

## Pilares CIA (Confidencialidade, Integridade e Disponibilidade)

Quase todo incidente relevante impacta ao menos um destes fundamentos (também referidos como **CID**):

- **Confidencialidade:** assegura que registros e segredos fiquem restritos a quem possui autorização.
  - *Sinal de comprometimento:* exposição de credenciais, dados pessoais ou tokens de integração.
- **Integridade:** protege informações e fluxos contra modificações indevidas.
  - *Sinal de comprometimento:* adulteração de saldos, edição não autorizada de tabelas ou inserção de comandos nocivos.
- **Disponibilidade:** mantém serviços e bases acessíveis no momento em que usuários legítimos precisam.
  - *Sinal de comprometimento:* queda por saturação (DoS/DDoS), travamentos ou perda/bloqueio de arquivos.

## Critérios para Dano, Chance e Urgência

Para não definir gravidade no achismo, a avaliação leva em conta o cenário real:

- **Dano (impacto):** qual seria a perda nos pilares CIA e na operação caso o problema fosse explorado agora.
- **Chance (probabilidade):** quão viável é o abuso, considerando exposição (rede aberta vs. ambiente interno), necessidade de sessão autenticada e esforço técnico.
- **Urgência (severidade):** síntese entre **Dano** e **Chance** (**Crítica**, **Alta**, **Média** ou **Baixa**). Um problema de alto estrago em rota pública sem autenticação tende a ser **Crítica**; o mesmo cenário restrito ao uso local por um administrador costuma ter peso menor.

## Diretrizes de Codificação Defensiva

- **Trate toda entrada como não confiável:** valide tipos e limites no back-end e recorra a **parâmetros vinculados** (*prepared statements*) em consultas SQL.
- **Isole segredos e credenciais:** evite armazenar ou comparar senhas em texto aberto (prefira derivação com *salt*, como `Argon2` ou `bcrypt`) e não embuta chaves ou senhas no código; utilize variáveis de ambiente ou cofres dedicados.
- **Aplique menor privilégio:** conceda a contas, processos e conexões de banco apenas as permissões estritamente indispensáveis.
- **Verifique identidade e permissão no servidor:** em cada operação sensível, confirme quem está chamando e se há autorização para ler ou alterar o recurso.
- **Use camadas de proteção:** não confie em um único bloqueio; combine validação de dados, autenticação reforçada (como MFA), controle de acesso e registros seguros (sem vazar senhas ou tokens em logs).
- **Atualize pacotes com frequência:** dependências antigas frequentemente reúnem falhas já documentadas publicamente.