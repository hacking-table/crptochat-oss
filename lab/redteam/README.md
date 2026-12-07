# Laboratório de red team (local)

O servidor e a rede no papel de atacante, contra o cliente de verdade. Tudo roda
em `127.0.0.1`, com servidores, identidades e certificados descartáveis num
diretório temporário. Nenhum host de fora é contatado.

```sh
python3 lab/redteam/attacks.py          # todos os cenários
python3 lab/redteam/attacks.py s2 s5    # só alguns
```

**Não aponte nada daqui para um servidor de produção.** O lab não lê
`deploy.env`, não usa `--pin` real e só conecta em `127.0.0.1`.

## Cenários e resultado esperado

| | Ataque | Resultado |
|---|---|---|
| S1 | Operador grava todos os frames e procura texto em claro | Nenhum segredo nos frames. Ele vê metadados: quem, para quem, quando, tipo de frame, tamanho em faixa. |
| S2 | MITM no **primeiro contato**: o servidor entrega a chave dele no lugar das duas e repassa | **Funciona**: é o limite do TOFU. A conversa direta abre com o aviso "ainda não foi conferido". Comparando o número de segurança (`/whois`, `/verify`) por outro canal, os números diferem e o MITM aparece. |
| S3 | Trocar a chave **depois** do primeiro contato | Recusado; aviso de chave trocada; mensagens bloqueadas até `/verify`. |
| S4 | Proxy TLS com outro certificado | Com `--pin`: não conecta. Sem `--pin`, na primeira conexão: conecta e fixa o certificado do proxy (o cliente avisa e mostra a fingerprint), mas o proxy só vê blobs cifrados. |
| S5 | Alterar um bit / reenviar uma mensagem direta | Alterada: descartada. Reenviada: exibida uma vez, antes e depois da primeira resposta (corrigido na 1.21.1; antes disso, enquanto o outro não respondia, o envelope v1 podia ser reenviado). |
| S6 | Remover a prekey pós-quântica antes do **primeiro** recado offline | Limite do primeiro contato: o recado sai só com X25519, e o cliente avisa. Depois de ver a prekey ML-KEM uma vez, ele recusa (`tests/test_pq.py`). |
| S7 | Reenviar uma mensagem de canal (aberto e privado) | Exibida uma vez. |
| S2b | O MITM do S2 num servidor só, com o log de chaves: a chave falsa de bob não é a do log | Recusado (`kt_conflict`): mensagens bloqueadas até `/verify`. Se o servidor publicar a chave falsa no log para ela passar, o próprio bob recebe o alerta de outra chave para o nick dele. |
| S8 | Reescrever uma entrada já publicada do log e continuar assinando | O cliente que já tinha uma cabeça recusa a nova (sem prova de consistência), para de usar o log e guarda as duas cabeças como evidência. |
| S9 | Visão dividida: mostrar a alice um log próprio (assinado pela chave do log) com a chave falsa de bob, e o verdadeiro para os outros | Sozinha, alice não percebe. Na primeira mensagem de carol, que leva cifrada a cabeça que ela viu, alice compara e acusa a visão dividida, com as duas cabeças assinadas como prova. |
| S10 | Entregar a chave sem a prova do log (sessão anônima) | A chave fica "não confirmada" e o cliente avisa. |
| S11 | A visão dividida do S9 contra quem confia numa testemunha | Alice recusa na hora: a cabeça dela não é continuação da que a testemunha cossinou. Não precisa de mensagem de terceiro. |
| S12 | Uma conta registrada lê o log inteiro para tirar dele a lista de usuários | Nenhuma entrada tem nick legível, só o índice VRF. Palpites só um por vez, consultando o servidor (como o `whois`). |

O S2 continua funcionando porque usa **dois servidores**, um para cada lado, e
o atacante repassa as mensagens: a cabeça que viaja dentro delas passa por ele,
que a troca. Comparar cabeças só pega a visão dividida com **outras** pessoas
(o S9) ou com um auditor (`python -m crptochat.kt audit`); veja a
[ADR 0001](../../docs/adr/0001-transparencia-de-chaves.md). Num servidor só, o
mesmo ataque é o S2b, que o log já bloqueia.

"Funciona" em S2, S4 (sem `--pin`) e S6 não é bug escondido: é o modelo de
confiança no primeiro uso, o mesmo do Signal sem conferir o número de segurança.
A defesa é conferir: `--pin` publicado no site, e `/verify` com quem importa.
