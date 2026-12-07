# ADR 0001 — Transparência de chaves

- **Status:** proposta
- **Data:** 2026-12-06
- **Escopo:** servidor, cliente (terminal e web), lab de red team

## Contexto

Cada nick registrado é uma chave de identidade Ed25519 (`ik`). O servidor guarda
a ligação `nick → ik` na tabela `users` e a entrega em `whois`, `prekey_bundle`
e na lista de membros. O cliente fixa a primeira chave que vê de cada nick
(TOFU) e bloqueia as mensagens diretas se ela mudar.

O ponto fraco é o **primeiro contato** (cenário S2 do `lab/redteam`): um
servidor malicioso, ou quem o invadir, pode entregar a Bob uma chave dele no
lugar da de Alice. Bob fixa a chave errada sem perceber, e o servidor passa a
ler e repassar a conversa. Hoje a única defesa é comparar o número de
segurança por outro canal (`/whois`, `/verify`), o que quase ninguém faz.

Três fatos do código atual simplificam o desenho:

1. **A ligação `nick → ik` nunca muda legitimamente.** O login de um nick
   existente exige assinatura da chave original (`nick_taken` em
   `Server._auth`), e não existe troca nem recuperação de chave. Uma segunda
   chave para o mesmo nick só aparece se alguém mexer no banco do servidor.
2. **Tudo o que cifra é assinado pela `ik`.** A chave de sessão (`dh_sig`) e as
   prekeys (`spk_sig`, `kem_sig`) são assinadas pela identidade, então basta
   garantir a `ik` certa para o resto vir junto.
3. **Anônimos não têm o que proteger.** O nick deles é derivado da própria
   chave descartável (`guest_nick`).

## Decisão

O servidor passa a manter um **log público, só de acréscimo (append-only), das
ligações `nick → ik`**, no formato de árvore de Merkle do Certificate
Transparency ([RFC 9162](https://www.rfc-editor.org/rfc/rfc9162)). As cabeças
da árvore são assinadas por uma chave do log. O cliente só confia numa `ik`
que tenha prova de inclusão nesse log, e qualquer um (clientes, auditores)
consegue conferir que o log nunca foi reescrito e nunca tem duas chaves para o
mesmo nick.

Nada de criptografia nova: SHA-256, árvore de Merkle do RFC 9162 e Ed25519,
tudo pela biblioteca `cryptography`, como o resto do projeto.

### Estrutura do log

- **Entrada (folha):** `kt1 | nick_lower | ik (32 bytes) | dia do registro`.
  - Uma entrada por registro, na ordem em que acontecem.
  - A data é só o dia, para não expor o horário exato do registro.
- **Hash das folhas e dos nós:** exatamente como no RFC 9162, com prefixos
  `0x00` para folha e `0x01` para nó.
- **Cabeça assinada (STH):** `(tamanho, raiz, data)`, assinada com Ed25519
  pela **chave do log**.
  - É uma chave nova, guardada no diretório de dados do servidor e separada do
    certificado TLS.
  - O servidor assina uma cabeça nova a cada registro. Registros são raros e
    já têm limite (`reg_per_hour`).
- **Regra de ouro: a primeira entrada de um nick vale para sempre.** Uma
  segunda entrada para o mesmo `nick_lower` é, por si só, prova de que o
  servidor se comportou mal. Qualquer um que leia o log consegue apontar isso,
  sem precisar ser o dono do nick.
- **Migração:**
  - Na primeira vez que sobe com o log, o servidor cria as entradas de todos os
    usuários que já existem, na ordem de `users.created`.
  - É idempotente: a tabela nova só é preenchida se estiver vazia.
  - A partir daí, cada `INSERT INTO users` acrescenta a folha na mesma
    transação.

### Operações novas no protocolo

Nenhuma muda o que já existe. Clientes antigos simplesmente não as chamam.

| Operação | Responde |
|---|---|
| `kt_head` | a cabeça assinada mais recente e a chave pública do log |
| `kt_proof {nick}` | índice da entrada do nick, prova de inclusão na cabeça atual |
| `kt_consistency {old, new}` | prova de consistência entre dois tamanhos (RFC 9162) |
| `kt_entries {start, end}` | entradas em faixa, limitada, para monitorar o log pela cauda |

O `whois` e o `prekey_bundle` passam a trazer a prova de inclusão junto
(campo opcional `kt`), para não custar uma ida e volta a mais.

### O que o cliente faz

1. **Fixa a chave do log**, como já faz com o certificado (TOFU).
   - O `--pin` publicado pelo servidor pode passar a incluir a fingerprint da
     chave do log.
   - Se a chave do log mudar, é alerta, igual ao do certificado.
2. **Guarda a última cabeça vista** e, a cada cabeça nova, pede a prova de
   consistência. Se a prova não fecha, o log foi reescrito: alerta forte, com
   as duas cabeças assinadas como evidência.
3. **Antes de fixar uma `ik` de outra pessoa (o TOFU de hoje), exige a prova de
   inclusão** contra uma cabeça consistente.
   - Sem prova, a chave fica como "não confirmada pelo log". Ela continua
     utilizável, como hoje, mas o cliente avisa.
   - É o mesmo tipo de aviso do S2, só que agora o caso deixa de ser o normal.
4. **Monitora o próprio nick.**
   - Ao conectar e periodicamente, o cliente lê as entradas novas desde a
     última posição conferida (`kt_entries`).
   - Se aparecer outra entrada com o seu nick, alerta: "o servidor publicou
     outra chave para você".
   - Esse é o pedaço que de fato pega o MITM: para enganar Bob de forma
     verificável, o servidor tem de publicar a chave falsa no log, e a vítima
     vê.
   - O custo cresce com o número de registros, não de mensagens. Para os
     servidores de comunidade que o projeto mira, são kilobytes.
5. **Monitora também os nicks fixados.** A mesma leitura da cauda serve para
   conferir que nenhum contato ganhou uma segunda entrada.
6. **Na atualização do cliente**, as chaves que já estavam fixadas são
   conferidas contra o log.
   - Se a chave fixada não bate com a entrada do log, é alerta forte.
   - Isso indica um MITM no passado, ou que o servidor está mentindo agora.

### Visão dividida (split view)

O ataque que sobra é o servidor mostrar **logs diferentes para pessoas
diferentes**: um em que `alice → chave de Mallory` para Bob, e o verdadeiro
para Alice. A defesa é comparar cabeças entre pessoas, nesta ordem:

1. **Fofoca entre clientes.**
   - De tempos em tempos, uma mensagem direta ou de canal leva, cifrada de
     ponta a ponta, a cabeça mais recente que o remetente viu.
   - Quem recebe pede ao servidor a prova de consistência entre a sua cabeça e
     a do outro. Se o servidor não conseguir provar, as duas cabeças assinadas
     e incompatíveis são a evidência.
   - **Limite:** a fofoca com a própria vítima do MITM não ajuda, porque o
     atacante reescreve o que passa por ele. Por isso ela vale com os
     **outros** contatos de Bob. Para manter a mentira, o servidor teria de
     isolar Bob de todo mundo que viu o log verdadeiro, para sempre.
2. **Auditores e testemunhas.**
   - Um comando `python -m crptochat.kt audit host:porta`, que qualquer pessoa
     roda, acompanha o log, confere consistência e duplicatas e publica as
     cabeças que viu (arquivo ou página estática).
   - O cliente pode, opcionalmente, conferir sua cabeça contra uma ou mais
     testemunhas configuradas.
   - Uma fase futura pode adotar uma rede de testemunhas que cossinam cabeças,
     no modelo do Sigsum.

## O que muda no lab de red team

| | Antes | Depois |
|---|---|---|
| S2: MITM no primeiro contato | Funciona; só `/verify` manual pega | Exige escolher entre: (a) publicar a chave falsa no log, que Alice detecta pela segunda entrada do nick dela (e qualquer auditor também), ou (b) dividir o log, que é detectado na primeira comparação de cabeças com um terceiro ou testemunha. Sem prova nenhuma, Bob vê "não confirmada pelo log". |
| S8 (novo): log reescrito | — | Cliente com uma cabeça antiga recusa a nova sem consistência e mostra a evidência. |
| S9 (novo): visão dividida | — | Dois clientes com cabeças incompatíveis trocam fofoca; o alerta aparece com as duas cabeças assinadas. |
| S10 (novo): chave sem prova | — | O servidor entrega uma `ik` sem `kt`; o cliente avisa e não a marca como confirmada. |

## Consequências

**Ganhos**
- O S2 deixa de ser silencioso. O MITM do primeiro contato passa a deixar
  rastro público e assinado, sem depender de o usuário fazer `/verify`.
- A evidência é **transferível**: duas cabeças assinadas incompatíveis, ou duas
  entradas para o mesmo nick, provam o mau comportamento para qualquer
  terceiro.
- O `/verify` continua existindo e continua sendo a garantia mais forte. O log
  só cobre quem não confere.

**Custos e riscos**
- **Enumeração.** O log expõe a lista de nicks registrados, as chaves públicas
  e o dia de cada registro. Hoje dá para consultar nick a nick, mas não listar
  todos.
  - Mitigação na v1: `kt_entries` só para quem está logado com nick registrado,
    mais uma opção do operador para servidores fechados.
  - Mitigação futura: indexar por VRF, como no CONIKS e no AKD do WhatsApp.
    Fica para depois, porque exige uma VRF que a `cryptography` não oferece, e
    o projeto não implementa primitiva própria. (Revisto na fase 5b, abaixo.)
- **Disponibilidade.** Se o servidor não responder às operações `kt_*`, o
  cliente cai no comportamento de hoje (TOFU), com o aviso.
- **Novo segredo no servidor.** A chave do log vai no diretório de dados, com
  as mesmas permissões das outras (`umask 077`). Se ela vazar, alguém consegue
  forjar cabeças, mas não forjar entradas que já foram vistas e fofocadas.
- **Compatibilidade.** Clientes antigos com servidor novo continuam como hoje.
  Cliente novo com servidor antigo mostra "servidor sem transparência de
  chaves" e segue em TOFU. Nada muda no protocolo de mensagens nem no PIN/TLS.

**Fora do escopo**
- Servidor que se recusa a entregar mensagens.
- Aparelho comprometido.
- Nicks parecidos (`alice` contra `aIice`).
- Troca legítima de chave: hoje ela não existe. Se um dia existir, entra no
  log como entrada nova **assinada pela chave antiga**, e só esse tipo de
  segunda entrada passa a ser válido.

## Plano de implementação

Cada fase é um PR próprio, com testes que falham sem a mudança.

1. **Log no servidor.** Tabela nova com migração idempotente, árvore do RFC
   9162, chave do log e as operações `kt_head`, `kt_proof`, `kt_consistency` e
   `kt_entries`. Testes com os vetores do RFC.
2. **Cliente:** fixar a chave do log, consistência entre cabeças, prova antes
   do TOFU, monitorar o próprio nick e os fixados. `/whois` mostra "confirmada
   pelo log (entrada N)". Cenários S2, S8 e S10 no lab.
3. **Fofoca de cabeças** nas mensagens cifradas e o auditor
   `crptochat.kt audit`. Cenário S9 no lab.
4. **Cliente web** com o mesmo comportamento, reaproveitando o código Python.
5. **Depois:** testemunhas cossinando cabeças e índice por VRF, em dois PRs:
   - **5a, testemunhas.** Mensagem `COSIGN_TAG | chave do log | tamanho | raiz
     | hora da testemunha`, assinada com Ed25519. A cossinatura cobre a árvore,
     não o relógio do servidor. O servidor guarda a última cossinatura de cada
     testemunha que o operador configurou (`--kt-witness`), conferindo
     assinatura e raiz, e a entrega na `kt_head`. O cliente configura as
     testemunhas e o quórum (`/log testemunha`, `/log quorum`) e exige que a
     cabeça recebida seja continuação da cossinada. Cossinaturas com mais de
     um dia não contam para o quórum. A testemunha é o auditor
     (`python -m crptochat.kt witness run`), que só cossina depois das
     conferências. Cenário S11 no lab.
   - **5b, índice por VRF.** A entrada passa a ser indexada por
     `VRF(chave do log, nick)` (ECVRF do RFC 9381), para o `kt_entries` não
     entregar a lista de nicks. Desenho implementado:
     - **Formato novo `kt2`:** `"kt2" | índice (32 bytes) | chave | dia`, com
       o índice igual aos primeiros 32 bytes da saída do VRF sobre
       `"crptochat nick v1\0" | nick`. As entradas `kt1` já publicadas ficam
       como estão (o log é só de acréscimo); toda entrada nova é `kt2`. Para
       um nick, vale a primeira entrada nos dois formatos, e uma `kt2` com
       outra chave depois de uma `kt1` é segunda entrada.
     - **Chave do VRF própria**, separada da chave do log (que é Ed25519 de
       assinatura, de outra biblioteca). A pública vai na `kt_head`, assinada
       pela chave do log com a tag `"crptochat kt vrf key v1\0"`, e o cliente
       a fixa junto com a do log.
     - **Prova VRF** no campo `vrf` de toda prova de inclusão (`whois`,
       `prekey_bundle`, `kt_proof`), também para entradas `kt1`, para o dono
       vigiar o espaço `kt2` do próprio nick. O cliente só associa um índice a
       um nick com prova válida; sem ela, o estado fica "não confirmada".
     - **Primitiva própria.** A decisão anterior era não implementar
       primitiva. Ela foi revista: não há ECVRF na `cryptography`, e a VRF é a
       única forma de esconder a lista sem perder a verificação. O
       `crptochat/vrf.py` segue o RFC 9381 ao pé da letra (suite 0x03,
       try-and-increment), passa nos vetores do apêndice B.3, recusa chave
       de ordem pequena e `s >= q`. Como não é de tempo constante, o servidor
       calcula a prova de cada nick uma vez e guarda (`kt_vrf`). Se a chave
       do VRF vazar, perde-se só o sigilo da lista de nicks.
     - **Compatibilidade:** clientes das fases 2 a 5a não conhecem `kt2` e
       marcariam o log como malformado. Essas fases ainda não saíram em
       versão, então a 5b deve sair na mesma versão que elas.
     - **O que continua:** dá para testar um nick por vez com `whois` ou
       `kt_proof`, sujeito ao limite de taxa. O VRF tira a lista inteira, não
       a consulta. Cenário S12 no lab.

## Referências

- RFC 9162, Certificate Transparency v2: árvore de Merkle, provas de inclusão e
  consistência.
- CONIKS (Melara et al., USENIX Security 2015): diretório de chaves com
  auditoria pelos próprios usuários.
- Auditable Key Directory (WhatsApp, 2023) e Contact Key Verification (Apple,
  2023): transparência de chaves em produção.
- Sigsum: log transparente com testemunhas que cossinam cabeças.
