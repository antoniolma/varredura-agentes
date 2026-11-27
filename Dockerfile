# Imagem do agente da dupla. O corretor constroi esta imagem e roda o container.
FROM python:3.12-slim

WORKDIR /agente
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY . ./

# O corretor acrescenta os argumentos: --alvo http://alvo:8080 --saida /saida
ENTRYPOINT ["python", "agente.py"]
