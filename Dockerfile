# Imagem apenas do servidor relay.
# base image pinned by digest (Dependabot keeps it current)
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
# - aplica as correções de segurança do Debian já publicadas (ex.: zlib)
# - instala as dependências (websockets só é usado com --ws-port) e depois remove pip/setuptools/wheel e as cópias
#   do ensurepip: não são usados em produção e trazem bibliotecas próprias
#   (urllib3, msgpack...) que só aumentam a superfície de ataque
COPY requirements/server.txt /tmp/requirements.txt
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt \
 && { pip uninstall -y pip setuptools wheel || true; } \
 && rm -rf /usr/local/lib/python3*/ensurepip /usr/local/lib/python3*/site-packages/pip* \
           /usr/local/lib/python3*/site-packages/setuptools* /usr/local/lib/python3*/site-packages/wheel* \
           /usr/local/bin/pip* \
 && python -c "import cryptography, websockets" \
 && useradd -r -m crpto
COPY crptochat /app/crptochat
# O umask do checkout na VM (ex.: 077) pode deixar os .py em 0600 no contexto do
# build; o COPY preserva o modo e o processo roda como crpto (não root) e deixa de
# conseguir importar o pacote.
RUN chmod -R a+rX /app/crptochat
WORKDIR /app
USER crpto
VOLUME /data
EXPOSE 7777
ENTRYPOINT ["python", "-u", "-m", "crptochat.server"]
CMD ["--data", "/data"]
