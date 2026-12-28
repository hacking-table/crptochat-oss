# crptochat no navegador (prova de conceito)

O **mesmo** cliente de terminal (o pacote `crptochat`, com a mesma
criptografia, o mesmo protocolo e a mesma interface Textual) rodando dentro do
navegador. O Python roda em WebAssembly (Pyodide), a interface é desenhada num
xterm.js e a conexão com o servidor usa a entrada WebSocket
(`crptochat-server --ws-port`, veja o README principal).

> **Prova de conceito.** Serve para medir e decidir. Não publique para
> usuários: ainda falta o que está em *Próximos passos*, principalmente a
> parte de integridade de quem serve a página.

## Como funciona

| Peça | Onde |
|---|---|
| Python 3.14 + `cryptography` 47 em WebAssembly | `vendor/pyodide/` (Pyodide 314.0.8) |
| Textual, Rich e dependências (wheels puros) | `vendor/wheels/`, entregues já compilados em `py/site.zip.gz` |
| Python pré-compilado (bytecode) | `py/` no `dist/`, gerado por `precompile.mjs` |
| Terminal na página | `vendor/xterm/` (xterm.js 6) |
| Driver do Textual para o xterm.js | `py/crptoweb/driver.py` |
| ML-KEM-768 (camada pós-quântica) | `kem.js` no `dist/`, `py/crptoweb/pq.py` |
| Conexão por WebSocket no lugar do TCP | `py/crptoweb/net.py` |
| Login (abre ou cria a chave) e início | `py/crptoweb/boot.py`, `src/main.js` |
| Chaves e preferências | IndexedDB (sistema de arquivos `/data` do Pyodide, sincronizado a cada 3 s e ao sair) |

- **Nada vem de CDN em tempo de execução.** `fetch_vendor.py` baixa tudo uma
  vez e confere cada arquivo contra `vendor.lock.json`: tarballs do npm pelo
  sha512, wheels do PyPI pelo sha256, e os pacotes compilados do Pyodide pelo
  sha256 do `pyodide-lock.json`, que vem do tarball do npm já conferido.
  O `loadPackage` do Pyodide confere de novo o sha256 de cada pacote dele.
- **CSP rígida** na página:
  - `script-src 'self' 'wasm-unsafe-eval'`, então não roda script inline,
    `eval` nem script de outra origem;
  - `connect-src` limitado a `wss:` (e `ws://localhost` para testes);
  - nada de analytics nem fontes externas.
  - Exceção: `style-src` precisa de `'unsafe-inline'`, porque o xterm.js
    aplica estilos inline. Estilo não executa código.
  - **O host precisa mandar cabeçalhos HTTP.** Algumas proteções não valem
    num `<meta>`: o navegador ignora `frame-ancestors` ali. Para a página não
    poder ser embutida noutro site (clickjacking), quem serve o `dist/` precisa
    responder com:

    ```
    Content-Security-Policy: frame-ancestors 'none'
    X-Frame-Options: DENY
    ```

    Vale também mandar a CSP inteira por cabeçalho, além do `<meta>`.
- **Sem pin de certificado no navegador.** O terminal fixa o certificado do
  servidor na primeira conexão (TOFU, `--pin`, `--reset-pin`). O navegador não
  deixa a página fazer isso: o `wss://` é conferido só contra as CAs públicas
  em que o navegador confia, então o servidor precisa de um certificado de CA
  pública. Quem conseguir um certificado válido para o domínio (uma CA
  comprometida, o próprio host) pode se pôr no meio da conexão. Vê os
  **metadados** (quem conecta, quando, tamanhos), mas **não o conteúdo**: a
  cifra de ponta a ponta continua valendo, e uma troca da chave de um contato
  aparece como mudança de fingerprint. Na interface aparece "TLS" para
  `wss://`.
- **`build.py`** gera `dist/`, que é o site estático. O Python chega **já
  compilado**: `precompile.mjs` roda o próprio Python do Pyodide no Node,
  então é a mesma versão e o mesmo bytecode da página. Os `.pyc` são "unchecked
  hash" (PEP 552), sem data e sem conferir a fonte, e não vai fonte junto
  (tracebacks ficam sem as linhas de código):
  - `py/python_stdlib.zip`: só a parte da stdlib que a página importa antes do
    login (1,9 MB em vez de 4,5);
  - `py/site.zip.gz`: Textual, Rich…, `crptochat/` (sem os módulos do servidor)
    e `crptoweb/`;
  - `py/stdlib-rest.zip.gz` e `py/later.zip.gz` (Pygments, só para colorir
    código): baixados em segundo plano enquanto a pessoa digita. O chat só começa
    depois que chegaram, então nunca falta módulo.
  
  Os `.zip.gz` são zips sem compressão interna e comprimidos inteiros. Ficam
  menores e o navegador descomprime nativamente (`DecompressionStream`), sem
  depender de o host comprimir `.zip`.
- **Build determinístico; reprodutível ainda a provar:** datas, ordem e
  bytecode fixos. O CI (`.github/workflows/web.yml`, check "web") builda duas
  vezes no mesmo runner e compara o `SHA256SUMS`, e roda `smoke.mjs`, que
  carrega o `dist/` como a página faz. Isso prova **determinismo** (nada de data,
  ordem ou acaso no resultado), **não** que outra máquina chega aos mesmos bytes.
  Para que isso seja verificável, a toolchain está fixada:
  - Python 3.12.8 e Node 22.12.0 no CI;
  - Pyodide e cada pacote por hash no `vendor.lock.json`;
  - `ws` no `package-lock.json`.
  
  O job imprime o `SHA256SUMS`. Quem quiser conferir builda o mesmo commit com
  as mesmas versões e compara. O bytecode vem do Python do Pyodide (wasm), não
  do Python da máquina, o que ajuda, mas só uma segunda máquina prova.
- **Cada build no seu caminho:** tudo menos `index.html` e `sw.js` fica em
  `b/<id do build>/`, e o id é o hash de todos os arquivos. Uma página só pede
  arquivos do próprio build, então nunca mistura builds: no pior caso recebe
  404, se o host já trocou de build. Os arquivos de `b/` nunca mudam e podem ir
  com cache longo (`Cache-Control: immutable`); `index.html` e `sw.js` não.
- **Service worker (`sw.js`):** guarda os arquivos **deste build** num cache
  com o id do build. Da segunda visita em diante a página abre sem baixar nada,
  e funciona até offline. Um build novo traz um `sw.js` novo, que assume na
  hora e apaga o cache antigo. A página aberta do build antigo:
  - **recarrega** se estiver parada na tela de login (sem senha digitada);
  - senão, mostra "há uma versão nova", e segue no build dela.
  
  Depois que o chat abre, a página não precisa de mais nada da rede. Só
  arquivos do build passam pelo cache; o WebSocket não.
- **Navegador antigo:** sem `DecompressionStream` (Safari antes do 16.4),
  `WebAssembly` ou `IndexedDB`, a página diz qual falta e a versão mínima, em
  vez de quebrar depois.
- **Sem threads no navegador.** `asyncio.to_thread` roda em linha, então o
  scrypt de canal com senha trava a tela por um instante.

## Modo sensível

A caixa **modo sensível** na tela de login é opt-in (desligada por padrão e
lembrada na próxima visita). Ela reduz o que fica no contexto da página:
cada conversa guarda no máximo **200 linhas** decifradas em vez de 3000, o
histórico do campo de texto guarda no máximo **20 linhas**, e ao sair da aba por
mais de 15 s (ou ao fechar/navegar) a interface apaga as linhas, o histórico,
o texto em edição e as mensagens às quais ainda dava para responder/editar.
No mesmo gatilho, o xterm.js limpa o próprio buffer e o scrollback: limpar só
o Textual deixaria as mensagens na rolagem acima da tela. A conexão e o estado
cifrado continuam: só some o que a interface mantinha para desenhar a tela.

O motivo é que a cifra de ponta a ponta protege o fio e o servidor, **não o
contexto onde a mensagem aparece**. Para ser exibida, a mensagem precisa estar
em claro na memória do navegador: nos buffers do Textual e no buffer/DOM do
xterm.js. **Não é o IndexedDB** — ali ficam só chaves e preferências; as
mensagens descriptografadas não são gravadas lá. Foi justamente lendo
`window.crptoTerm.buffer` que se confirmou o plaintext na tela. Qualquer script
que rode naquela página — ou uma extensão com acesso a ela — pode fazer o mesmo.
Antes, o xterm.js era exposto como `window.crptoTerm`, o que tornava essa leitura
trivial; o objeto não é mais publicado. Isso não impede leitura por depurador ou
código que já roda na página: apenas encurta a janela e remove o atalho. Não use
o cliente web numa origem de que você não confie.

`CRPTOCHAT_SENSITIVE=1` ativa o modo fora da página, e `CRPTOCHAT_LOG_LINES`
ajusta o limite (50 a 3000) para quem quiser outro valor no cliente de terminal.
O modo sensível não apaga cópias que outra pessoa tenha, nem o que o servidor
guarda cifrado.

## Chaves e cofres de senha

O navegador não roda `pass`, `secret-tool` nem `vault` como o terminal. A
integração passa então pelo que os cofres já fazem no navegador:

- **Senha da chave no gerenciador de senhas.** O formulário segue o que os
  gerenciadores procuram: nick como usuário (`autocomplete="username"`),
  senha da chave como senha (`current-password` / `new-password` ao criar), e —
  quando a chave ainda não está neste navegador — o campo **chave cifrada
  (JSON)** (`name="crptochat_identity"`) para o blob do terminal ou do anexo no
  1Password. O JSON fica cifrado; a página só o grava no navegador depois de
  conferir a senha, e apaga o campo ao importar (não vai para
  `localStorage`). No 1Password: item *Login* com usuário = nick, senha = frase
  da chave, e campo personalizado ou nota com o JSON (o mesmo de
  `identities/nick.json` ou `pass show crptochat/NICK`). **Pedir para guardar** a
  senha (Credential Management API, só no Chromium) é **opt-in**: a caixa
  "pedir ao navegador para guardar esta senha" vem desmarcada. Senha e backup da
  chave no mesmo gerenciador deixam o gerenciador como a única proteção. O
  navegador ou a extensão também podem oferecer por conta própria; a página
  avisa que basta recusar.
- **A chave no cofre, para backup e para levar entre aparelhos.** "Exportar /
  backup" dá o **mesmo blob** que o terminal guarda no cofre: a semente Ed25519
  já cifrada com a senha (scrypt + ChaCha20-Poly1305, presa ao nick). Ele é
  baixado como arquivo ou copiado, e vai no gerenciador como nota segura ou
  anexo, ou no `pass insert -m crptochat/NICK`. "Importar chave" aceita
  esse blob, o arquivo `~/.config/crptochat/NICK.json` do terminal ou a saída
  de `pass show crptochat/NICK`. A senha é conferida no navegador antes de
  guardar. Uma chave diferente para o mesmo nick só é substituída se a pessoa
  marcar "substituir" **e** confirmar num segundo passo, que diz que a chave
  atual será apagada de vez e oferece exportá-la antes. Se a chave importada
  for a mesma que já está aqui, nada é apagado e não há confirmação.
- **Backup obrigatório ao criar uma chave:** antes de abrir o chat aparece o
  painel de backup, porque a chave existe só naquele navegador. No iPhone o
  Safari pode apagar os dados do site.

Quem pegar o blob ainda precisa da senha. Guardar os dois no mesmo cofre deixa
o cofre como a única proteção, igual a usar `--pass-cmd` no terminal.

Ainda não: desbloquear com Face ID ou digital (passkey com a extensão PRF do
WebAuthn), e mover a chave por dentro do chat (o "Mover minha chave" do menu
chama programas locais e não funciona no navegador).

## Rodar localmente

```sh
python3 web/fetch_vendor.py          # baixa e confere web/vendor/ (~19 MB)
(cd web && npm ci)                   # o build roda o Pyodide no Node (precisa do Node 18+)
python3 web/build.py                 # gera web/dist/ (build de produção, reprodutível)
node web/smoke.mjs                   # opcional: confere o build (Pyodide no Node)
node web/e2e.mjs                     # opcional: ponta a ponta no Chromium (precisa do crptochat instalado)

# servidor com a entrada WebSocket, aceitando a página servida em localhost:8123
crptochat-server --no-tls --ws-port 7778 --ws-origin http://localhost:8123

# servir web/dist (precisa do tipo certo para .mjs e .wasm; o http.server do Python 3.13 já serve)
python3 -m http.server 8123 --bind 127.0.0.1 --directory web/dist
```

**Build local no Windows.** Lá o wheel de `cryptography` aborta quando o
Pyodide roda no Node, e o `build.py` para na pré-compilação. Com
`WEB_PRECOMPILE_BROWSER=1` a mesma pré-compilação (`precompile-core.mjs`) roda
no Chromium do Playwright (`precompile-browser.mjs`), onde o wheel carrega:

```sh
(cd web && npm ci && npx playwright install chromium)   # o Chromium do Playwright
set WEB_PRECOMPILE_BROWSER=1                             # PowerShell: $env:WEB_PRECOMPILE_BROWSER = "1"
python web/build.py
```

Serve só para testar localmente. O CI e a release não usam essa opção, e o
resultado não é byte a byte igual ao do Node (o `py/site.zip.gz` muda, e com
ele o id do build), então não publique um `dist/` gerado assim.

Para iterar sem esperar pela pré-compilação (muda `.py`, roda de novo), use o
build de desenvolvimento:

```sh
python3 web/build_dev.py             # gera web/dist-dev/, sem precompile.mjs (precisa do npm ci)
python3 -m http.server 8124 --bind 127.0.0.1 --directory web/dist-dev
```

Ele entrega o Python em fonte, com a stdlib inteira: é maior e mais lento, e o
resultado não é reprodutível. Serve só para desenvolvimento local — não publique
`dist-dev/`. Ele grava apenas em `web/dist-dev/` (incluído no `.gitignore`) e
nunca apaga nem substitui `web/dist/`, que continua sendo o build de produção
gerado por `build.py` (com `SHA256SUMS` e bytecode pré-compilado). O
`dist-dev/` também tem `SHA256SUMS` e um `sw.js` com a lista de arquivos do
build, para o service worker trocar de build quando o código muda.

Abra `http://localhost:8123`, informe `ws://localhost:7778`, um nick e uma
senha. Em produção o endereço é `wss://`, com certificado de CA pública.

## O que a PoC mostrou

Testado com Chromium headless (Playwright), contra um servidor local:

| | Resultado |
|---|---|
| Carregamento no desktop (sem limitação) | **~1,5 s** até o botão "entrar" (era ~5 s antes do bytecode pré-compilado) |
| Login até ONLINE | < 1 s |
| DM navegador → terminal e terminal → navegador | **funciona**, cifrada de ponta a ponta, decifrada pelo cliente de terminal de verdade |
| Chave no IndexedDB | sobrevive a recarregar; senha errada é recusada; a mesma chave é aceita pelo servidor |
| Memória | ~80 MB de memória do WebAssembly + ~20 MB de heap JS |
| Transferido até poder entrar | ~11 MB com gzip (o wasm é 3,5 MB); mais ~4 MB em segundo plano |
| Celular emulado (Pixel 7, CPU 4× mais lenta), **sem limitar a rede** | **22,8 s → 7,2 s** |
| Celular emulado, CPU 4× + **4G de 9 Mbit/s**, primeiro acesso | **42 s → 14,5 s** (agora limitado pela banda) |
| Idem, **visitas seguintes** (service worker) | **33 s → 6,1 s**, sem baixar nada |
| Layout em tela de celular | resolvido no PR da TUI estreita (#21) |

De onde veio o ganho, no perfil com CPU 4× (`imports` é o `import` do
crptochat e do Textual):

| Fase | Antes | Depois |
|---|---|---|
| iniciar o Python | 10,5 s | 3,1 s (stdlib já compilada) |
| imports | ~10 s | ~2,2 s (bytecode pronto) |
| pacotes | 2,9 s | 1,0 s (só o `cryptography`; o resto vem no `site.zip.gz`) |

## Camada pós-quântica

O `cryptography` do Pyodide tem o módulo ML-KEM, mas o OpenSSL dele não tem o
algoritmo. A página traz o ML-KEM-768 do `@noble/post-quantum` (`kem.js`, o mesmo da
página p2p, 18 KB) e o `py/crptoweb/pq.py` o entrega ao cliente com a interface do
`cryptography`. O protocolo é o mesmo do terminal: as conversas diretas e os recados
offline entre navegador e terminal saem protegidos sem ninguém atualizar nada.

- **Sem ele o chat não abre.** Se o `kem.js` não carregar, ou não passar num teste de
  resposta conhecida (FIPS 203) antes de conectar, a página avisa e para, em vez de
  seguir só com o X25519.
- O custo é pequeno: ~2 ms por troca de chaves num computador, e só acontece no começo
  de cada conversa e a cada pacote de recados.
- JavaScript não garante tempo constante como o OpenSSL. O segredo dele entra junto
  com o do X25519, nunca no lugar: uma falha aqui não deixa a conversa pior do que
  estava sem a camada.

## Conversa sem servidor (`p2p/`)

Uma segunda página, separada do cliente acima: **sem Python, sem
servidor de chat, ~43 KB comprimida** (HTML, CSS e JavaScript em `p2p/`,
publicada em `dist/p2p/`). Não fala com o servidor do crptochat nem com o protocolo dele:
é uma conversa direta entre navegadores, por WebRTC, combinada por links.

**Como se usa:** quem começa diz se a outra pessoa está *na mesma rede* ou *em
outro lugar, pela internet*, clica em *criar convite* e manda o link (ou mostra
o QR code). Quem recebe abre, aceita e devolve o link de resposta; quem convidou
abre esse link no mesmo navegador (a aba do convite recebe por
`BroadcastChannel`) ou usa *colar resposta e conectar*. Pessoalmente, os dois
passos funcionam só com a câmera do celular. O convite serve para uma pessoa e
vale 1 hora. Os links vão no fragmento (`#`), que o navegador não manda para
quem serve a página; a página o apaga da barra de endereço assim que o lê.

**Grupo:** qualquer pessoa da conversa pode convidar mais alguém (*convidar
mais alguém*; um convite por pessoa). Quem entra é apresentado aos outros por
quem convidou, e cada par abre sua própria ligação direta (malha completa,
até 12 pessoas): a combinação dessas ligações passa por quem convidou, mas as
mensagens vão direto de cada um para cada um. Quem sai avisa os outros; a
conversa continua enquanto houver duas pessoas.

**Fotos e arquivos** (até 25 MB cada): vão pela mesma ligação e com a mesma cifra das
mensagens, direto para cada pessoa, e só depois que ela clica em *receber*. *Mandar foto*
desenha a imagem de novo (até 2048 px) e manda um JPEG novo: a localização, a data e o
aparelho que a câmera grava no arquivo ficam para trás. *Mandar arquivo* manda o original, sem mudar nada.

**Segurança:**

- **Duas camadas de cifra.** Dentro do DTLS do WebRTC, a página cifra outra vez
  (`p2p/crypto.js`), sem modo mais fraco: P-256 efêmero (WebCrypto) + um ML-KEM-768
  em cada sentido, juntos por HKDF-SHA256, uma chave AES-256-GCM por mensagem numa cadeia HMAC que
  não volta, e mensagens completadas até múltiplos de 256 bytes, para o tamanho
  não dizer o que foi dito. Tráfego gravado hoje continua fechado se as curvas
  elípticas caírem (as duas partes teriam que cair).
- **A chave se renova** a cada 50 mensagens ou 10 minutos (P-256 + ML-KEM-768 novos,
  misturados à chave anterior): quem copiou o estado de um aparelho uma vez, e
  depois só escuta, perde o acesso na renovação seguinte.
- **Seis emojis por pessoa** (36 bits), para conferir por voz ou pessoalmente. Saem
  das chaves, de números aleatórios dos dois lados e dos certificados DTLS que cada
  lado vê (via `getRemoteCertificates()` onde existe). Quem oferece se compromete
  com a sua chave (um hash) antes de ver a do outro; por isso um código curto
  basta: quem está no meio não consegue procurar uma combinação que bata, tem uma
  chance em 2^36 por conexão. As chaves ML-KEM dos dois lados entram nos emojis, então a
  autenticação também é pós-quântica. *São diferentes* corta a ligação na hora. No grupo,
  quem apresentou os outros poderia se pôr no meio deles; os emojis denunciam.
- Quem só repassa o handshake por dentro de um DTLS interceptado é cortado sem
  ninguém conferir nada: os certificados entram nas chaves.
- **O SDP de um estranho não chega ao navegador** (`p2p/signal.js`). O link é um
  formato binário curto (~160 a 300 caracteres, com verificação contra cópia
  cortada) só com endereços, credenciais ICE e fingerprint; quem recebe escreve o
  próprio SDP num molde fixo. Endereço de loopback, multicast ou nulo é recusado.
- **O que isto não faz:** sem conferir os emojis, a primeira conexão vale tanto
  quanto o caminho por onde os links passaram. Quem controla um aparelho durante a
  conversa lê a conversa. Não há defesa contra o próprio site servir um
  JavaScript trocado (compare com o `SHA256SUMS` do build). O protocolo é próprio
  e não passou por auditoria externa.
- **Seu IP vai para quem conversa com você** (é uma ligação direta). O STUN
  (`stun.l.google.com`) vem **desligado** (*na mesma rede*): assim só funciona na
  mesma rede (ou com IP acessível), e os links levam só endereços locais. Com *pela
  internet*, funciona de longe, mas **o seu IP público vai dentro do link do convite e da
  resposta**, e qualquer um que vir o link o vê, não só quem foi convidado; o
  Google também vê o seu IP (não o conteúdo). Não há servidor TURN, então
  algumas redes (NAT simétrico, CGNAT) não conseguem se ligar.
- CSP sem `connect-src` (nenhum `fetch`/WebSocket), sem `eval`, sem estilos ou
  scripts inline, com Trusted Types; a página não roda dentro da moldura de outro
  site; tudo o que vem de outra pessoa é mostrado como texto.
- Limites contra quem entra para atrapalhar: tamanho de cada link e mensagem;
  quem inunda é cortado; no máximo 24 nomes conhecidos, e nomes anunciados que não
  se ligam em 30 s somem; nome repetido ganha um número (`ana (2)`); apelidos e
  mensagens sem caracteres de controle, de direção (bidi) ou invisíveis; cada
  mensagem fica numa linha só, sem corridas de espaços, e o que não cabe na
  largura continua recuado (não dá para forjar a fala de outra pessoa).
- Arquivos de outra pessoa (`p2p/files.js`): sem aceite, nada além do nome e do tamanho
  chega, e quem empurra bytes é cortado; cada pedaço tem que ter o tamanho exato; o nome
  perde pastas e caracteres invisíveis e mostra sempre a extensão; o arquivo nunca abre na página, só
  é salvo (como `application/octet-stream`). A foto só aparece se for um JPEG que declara até
  2048×2048 px, conferido antes de o navegador a abrir. No máximo 200 MB ficam
  na memória: passando disso, sai o que já foi salvo, e o que não foi segura o próximo. **Não há antivírus**: o que você salvar é por sua conta.
- Scripts e estilo ficam em `p2p/a/<hash>/`: o cache do navegador nunca mistura a
  página de um build com o código de outro.
- Nenhuma mensagem fica guardada: fechar a aba encerra a conversa. No
  `localStorage` do site ficam só `p2p.nick` (o último apelido usado) e
  `p2p.stun` (a escolha da rede). *Sair e apagar* avisa os outros e recarrega a
  página, o que descarta as chaves e o texto.
- Duas dependências chegam à página, com versão exata e hash no `package-lock.json`:
  `@noble/post-quantum` (ML-KEM-768; também usado pelo chat) e `uqr` (QR code). O `build.py` junta cada uma
  num arquivo (`kem.js`, `qr.js`); o código da página é publicado como está escrito.

**Para hospedar:** são arquivos estáticos; sirva `.webmanifest` como
`application/manifest+json` e, se puder, mande também os cabeçalhos
`Content-Security-Policy` (o mesmo da página, mais `frame-ancestors 'none'`),
`Referrer-Policy: no-referrer` e `X-Content-Type-Options: nosniff`.
Funciona instalada como app (manifesto e ícones, gerados por `icons.py`).

**Testes:** `node --test p2p-unit.mjs` (sem navegador: handshake, renovação da chave, alguém no meio,
um bit trocado em cada campo, repetição e reordenação, ML-KEM contra o OpenSSL, 20
mil convites adulterados) e `p2p-e2e.mjs` (depois do build, e também dentro do
`e2e.mjs`): conversa a dois, grupo de três, quem convidou sai e os outros seguem,
fotos e arquivos (aceitar, recusar, parar no meio, bytes sem aceite, foto-bomba), membro hostil, mensagem sem cifra, inundação, emojis diferentes, 200 respostas
aleatórias, convite vencido e inválido. O `p2p-safari.mjs` roda num Mac do CI (`safari.yml`):
Safari do macOS e do iPhone simulado, cada um com o Chromium, convidando e sendo convidado, com QR code,
mensagens, arquivo e foto nos dois sentidos.

## Limitações conhecidas

- No cliente completo, transferência P2P de arquivos e mensagens de voz não funcionam (precisam de
  socket e de ffmpeg); arquivos pelo servidor devem funcionar, mas não testei.
- `/update` não se aplica: quem atualiza é o site.
- Não testado num iPhone de verdade (câmera, tela bloqueada, rede do celular). A página p2p é
  testada em Chromium, Firefox, Safari do macOS e do iPhone simulado; o cliente completo, só em Chromium.

## Próximos passos

1. **Velocidade** (o que falta): medir num celular de verdade. Se ainda pesar,
   os próximos passos são o snapshot de memória do Pyodide (API privada,
   experimental; carregaria o Python já inicializado, guardado no aparelho
   depois da primeira visita) e diminuir o primeiro download, que hoje é
   limitado pela banda.
2. ~~Layout estreito na TUI~~: PR #21.
3. **Publicação** (só com isto pronto):
   - ~~build reproduzível no CI~~ (`web.yml`);
   - manifesto assinado na release;
   - hospedagem fora do servidor do chat;
   - monitor externo comparando o que é servido com a release;
   - página "verificar esta instalação".
4. Aviso de "adicione à tela inicial" no iOS antes de criar a chave, e
   desbloqueio por passkey (PRF) como atalho opcional.
