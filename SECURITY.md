# Política de segurança

## Como reportar uma vulnerabilidade

Não abra issue pública para falhas de segurança.

Use o **Private Vulnerability Reporting** do GitHub: na aba **Security** deste
repositório, clique em **Report a vulnerability**, ou vá direto a
<https://github.com/hacking-table/crptochat-oss/security/advisories/new>. O relato
fica visível só para o mantenedor até a correção sair.

Inclua, se puder: versão (`crptochat --version`), passos para reproduzir,
impacto esperado e uma prova de conceito.

## O que esperar

- **Confirmação de recebimento em até 7 dias.**
- **Avaliação inicial** (se é falha, gravidade e próximos passos) em até 14 dias.
- **Correção** publicada numa release assinada em até 90 dias depois da
  confirmação; falhas críticas têm prioridade sobre qualquer outro trabalho.
  Se o prazo não puder ser cumprido, quem reportou é avisado e combinamos a
  divulgação.
- O aviso de segurança (GitHub Security Advisory) sai junto com a correção. O
  crédito vai para quem reportou, se quiser.

## Escopo

Cliente, servidor, protocolo e criptografia (`crptochat/`), o instalador e o
mecanismo de atualização assinada (`crptochat/update.py`, `packaging/`), e os
workflows de CI/release.

As releases oficiais são assinadas com a chave do mantenedor. Forks devem
gerar a própria chave (`python -m crptochat.update genkey`); um fork não
consegue publicar atualização para quem usa os binários oficiais.

---

# Security policy (English)

## Reporting a vulnerability

Do not open public issues for security problems.

Use GitHub's **Private Vulnerability Reporting**: in this repository's
**Security** tab, click **Report a vulnerability**, or go straight to
<https://github.com/hacking-table/crptochat-oss/security/advisories/new>. The
report stays visible only to the maintainer until a fix is released. Reports in English or
Portuguese are welcome.

If you can, include the version (`crptochat --version`), steps to reproduce,
expected impact and a proof of concept.

## What to expect

- **Acknowledgement within 7 days.**
- **Initial assessment** (whether it is a vulnerability, severity, next steps)
  within 14 days.
- **A fix** in a signed release within 90 days of acknowledgement; critical
  issues take priority over all other work. If that deadline cannot be met,
  the reporter is told and disclosure is agreed with them.
- A GitHub Security Advisory is published with the fix. The reporter is
  credited if they wish.

## Scope

Client, server, protocol and cryptography (`crptochat/`), the installer and the
signed update mechanism (`crptochat/update.py`, `packaging/`), and the CI and
release workflows.

Official releases are signed with the maintainer's key. Forks must generate
their own key (`python -m crptochat.update genkey`); a fork cannot publish
updates to users of the official binaries.
