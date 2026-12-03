FROM python:3.12-slim-bookworm

# Prevenir prompts interativos no apt
ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# Instalação das dependências periciais de sistema (cURL, Tor, ExifTool, tcpdump, ca-certificates, tzdata)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    tor \
    libimage-exiftool-perl \
    tcpdump \
    ca-certificates \
    tzdata \
    libatomic1 \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copiar arquivo de dependências e instalar
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Instalar Playwright Chromium e dependências de sistema
RUN python -m playwright install --with-deps chromium

# Copiar código-fonte da aplicação
COPY . .

# Criar diretório para persistência de relatórios de evidências
RUN mkdir -p /app/reports

ENTRYPOINT ["python", "main.py"]
CMD ["--help"]
