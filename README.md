# WKrawler - DFIR & Dark Net Forensic Support Tool (ISO/IEC 27037:2012 Guidelines)

O **WKrawler** é uma ferramenta de suporte técnico para investigação forense digital (DFIR) e inteligência cibernética de fontes abertas (OSINT), projetada para operar em ambientes da **Surface Web, Deep Web e Dark Net (redes Tor `.onion`)** sob as diretrizes técnicas da norma **ISO/IEC 27037:2012** (*Guidelines for identification, collection, acquisition and preservation of digital evidence*).

---

## Nota de Enquadramento Pericial e Validade Jurídica

> 
> O **WKrawler** foi desenvolvido como um **instrumento técnico auxiliar** para a coleta automatizada e preservação de evidências digitais. Conforme estabelecido pelas boas práticas periciais e pelo direito processual (CPP Art. 158-A a 158-F - Cadeia de Custódia):
> 
> 1. **Nenhum software garante "100% de validade jurídica automática" por si só**: A validade legal da evidência em tribunal depende do cumprimento estrito da **Cadeia de Custódia**, do laudo pericial devidamente assinado por perito oficial/assistente técnico nomeado e do respeito às garantias do devido processo legal.
> 2. **Alinhamento com a ISO/IEC 27037:2012**: A norma rege o **procedimento humano pericial** (Identificação, Coleta, Aquisição e Preservação). O WKrawler fornece as salvaguardas técnicas (hashes cruzados, logs de trace reais, assinatura digital assimétrica Ed25519 e carimbo de tempo RFC 3161) para que a evidência coletada possa ser auditada e reproduzida em juízo.

---

## Aviso de Uso Legal e Ético

O WKrawler coleta conteúdo de redes públicas e de serviços `.onion` e extrai dados potencialmente sensíveis (documentos civis, carteiras de criptoativos, e-mails, hashes de senha). Use-o **somente** em alvos que você tenha autorização legal para investigar, como perícias e investigações formalmente autorizadas, pesquisa acadêmica em ambiente controlado ou os seus próprios sistemas. O laboratório em `tests/lab/` usa apenas dados sintéticos. Respeite a legislação aplicável (incluindo a LGPD) e os termos de uso dos serviços acessados. Os autores não se responsabilizam pelo uso indevido da ferramenta.

---

## Recursos Principais

- **Motor Pericial Nativo (`native` / cURL)**:
  - Utiliza exclusivamente o binário `/usr/bin/curl` com `--trace-ascii` e `--trace-time` para auditoria real da camada de rede sem geração de logs sintéticos.
  - Roteamento estrito via SOCKS5h (`socks5h://`) com resolução DNS remota no Tor para prevenir vazamentos de DNS (DNS Leak).
  - Download isolado de anexos garantindo roteamento SOCKS5h Tor ativado para evitar vazamentos de IP real da estação pericial.
- **Teste Mandatório de Pre-Flight de Anonimato e Egress IP**:
  - Consulta automática prévia à API Tor (`check.torproject.org/api/ip`) via SOCKS5h antes do início do rastreamento, comprovando nos metadados que o IP real não foi exposto.
- **Fixação Visual no Motor Nativo (`--capture-screenshot`)**:
  - Captura opcional de prints de tela full-page das páginas periciadas (`req_XXXX_screenshot.png`) para respaldo probatório em juízo, sem alterar o log bruto de trace de rede do cURL.
- **Rastreamento Incremental de Integridade em Memória (O(1))**:
  - Cálculo instantâneo de hashes SHA-256 e SHA-512 na gravação de cada evidência, eliminando gargalos de I/O em investigações extensas.
- **Verificação de Integridade em Três Etapas (Auditabilidade Independente)**:
  - **Etapa 1 (Física)**: Validação automática de 100% dos hashes SHA-256 dos arquivos físicos da pasta de evidências contra o manifesto `integrity.sha256`.
  - **Etapa 2 (Criptográfica)**: Verificação matemática da assinatura digital assimétrica **Ed25519** em formato PEM (`integrity.sha256.sig`), com suporte opcional a confronto com chave pública confiável do perito (`--trusted-pubkey`).
  - **Etapa 3 (Temporal PKI)**: Verificação do carimbo do tempo RFC 3161 (TSA) e da cadeia de certificados X.509 da autoridade emissora.
- **Carimbo do Tempo Criptográfico RFC 3161 (TSA)**:
  - Requisição de token de carimbo do tempo (`integrity.sha256.tsr`) junto a uma Autoridade de Carimbo do Tempo (TSA) externa para comprovação temporal auditável.
- **Checagem de Proveniência do Relógio (NTP)**:
  - Verificação e registro em `metadata.json` do status de sincronismo do relógio do SO com servidores NTP de hora oficial (`timedatectl` / `chrony`).
- **Validação de Magic Bytes**:
  - Leitor de assinaturas binárias (PDF, PNG, JPG, ZIP, ELF) que impede a injeção acidental de payloads binários no parser HTML.
- **Captura Opcional de Pacotes Brutos de Rede (`--pcap`)**:
  - Integração assíncrona com `tcpdump` para gravação de arquivos de tráfego bruto `.pcap` na pasta de evidências.
- **Proveniência de Execução Completa & Contexto do Caso**:
  - Registro em `metadata.json` do comando CLI exato (`sys.argv`), dados do caso (`--case-id`), dados do perito (`--investigator-name`, `--badge-id`, `--agency`), hash SHA-256 do código-fonte do WKrawler, versões do Python, cURL, ExifTool, Tor, tcpdump e SO.
- **Análise Forense de Anexos (ExifTool Bruto)**:
  - Extração integral de metadados via ExifTool (`exiftool -j -g`), salvando arquivos `.exif.json`.
- **Extração OSINT & Criptoativos Abrangentes**:
  - Carteiras **Bitcoin (BTC)**, **Ethereum (ETH)**, **Solana (SOL)**, **Dogecoin (DOGE)**, **Monero (XMR)**, **Tron / USDT-TRC20 (TRX)**, **Litecoin (LTC)** e **Ripple (XRP)**.
- **Extração de Artefatos Críticos da Dark Net**:
  - Blocos de **Chaves Públicas PGP/GPG**, endereços **Onion v3** (56 caracteres), endereços **IPv4/IPv6**, **Chaves Públicas SSH** e **Hashes de Senhas** (bcrypt, sha512crypt, sha256crypt, md5crypt, NTLM).
- **Arquitetura Paralela Multithread em 4 Estágios (Alta Performance & ISO/IEC 27037)**:
  - **Estágio 1 (Coleta de Rede)**: Aquisição das páginas HTML e traces cURL sem bloqueio por tarefas de processamento de CPU.
  - **Estágio 2 (Extração de Artefatos & Links)**: Execução paralela de parsing DOM Selectolax, expressões regulares e validação de nomes civis e identificações em thread pool dedicada.
  - **Estágio 3 (Download & EXIF de Anexos)**: Download concorrente com isolamento Tor e deduplicação de URLs, executando `exiftool -j -g` e gerando `.exif.json`.
  - **Estágio 4 (Integridade Criptográfica em Streaming)**: Fila assíncrona calculando SHA-256 e SHA-512 continuamente assim que os arquivos são gravados, mantendo 100% de conformidade com a ISO/IEC 27037:2012 e a Cadeia de Custódia.
- **Extração OSINT & Documentos de Identificação Civil (Nacional & Internacional)**:
  - **Brasil**: CPF (com validação matemática oficial Módulo 11 contra ruídos) e CNPJ.
  - **Estados Unidos**: Social Security Number (SSN) com validação de regras de área/grupo/serial.
  - **Espanha**: DNI e NIE com cálculo oficial da letra de controle.
  - **Itália**: Codice Fiscale (16 caracteres alfanuméricos).
  - **Reino Unido**: National Insurance Number (NINO) segundo as regras da HMRC.
  - **Rússia**: СНИЛС (SNILS) com soma ponderada e ИНН (INN) de 10 e 12 dígitos com verificação de pesos.
- **Engenharia de Planilhas Excel (.xlsx) Sem Limite de Células e Sem Perda de Dados**:
  - Saneamento prévio de caracteres de controle incompatíveis com OpenXML (`[\x00-\x08\x0b\x0c\x0e-\x1f]`).
  - Reestruturação da aba "Geral" em um dashboard quantitativo de métricas e contagens periciais.
  - Particionamento automático em linhas vinculadas (*Multi-row Chunking* - `Parte 1/N`, `Parte 2/N`) para textos que excedam 30.000 caracteres (como milhares de URLs em *Repetições*, metadados brutos em *Anexos & EXIF*, e blocos PGP em *Artefatos*), garantindo que **100% da informação seja preservada na planilha sem truncamentos**.
- **Relatório Excel Multi-Aba & TXT**:
  - Exportação em relatório TXT e Planilha Excel (.xlsx) com 5 abas (Geral, Repetições, Rastreabilidade de Cliques, Anexos & EXIF, Artefatos & Dark Net).

---

## Como Usar

### Pré-requisitos (Instalação Direta)
- **Tor**: `sudo apt install tor` (Linux) ou `brew install tor` (Mac).
- **ExifTool**: `sudo apt install libimage-exiftool-perl` (Linux) ou `brew install exiftool` (Mac).
- **tcpdump** (opcional para PCAP): `sudo apt install tcpdump` (Linux).
- **Python 3.11+**

### Instalação Direta
```bash
# 1. Criar e ativar o ambiente virtual (recomendado)
python3 -m venv .venv
source .venv/bin/activate

# 2. Instalar as dependências do projeto
pip install -r requirements.txt
```

---

## Execução Via Container Docker Imutável (Ambiente Isolado)

Para garantir 100% de isolamento e reprodutibilidade pericial em qualquer ambiente sem necessidade de instalar dependências locais:

```bash
# 1. Construir a imagem Docker pericial
docker build -t wkrawler .

# 2. Executar coleta na Dark Net (.onion) montando o volume de relatórios local
docker run --rm -v $(pwd)/reports:/app/reports wkrawler http://v2c7...onion 2 --tor --case-id "IPL-2026/001" --investigator-name "Perito Criminal" --badge-id "12345" --agency "Polícia Científica" --capture-screenshot
```

---

## Exemplos de Execução CLI (Nativo)

**1. Coleta na Dark Net (.onion) com Assinatura Ed25519, Carimbo TSA, Metadados Periciais e Screenshot:**
```bash
python main.py http://v2c7...onion 2 --tor --case-id "IPL-2026/001" --investigator-name "Perito Fulano" --badge-id "98765-PC" --agency "Polícia Científica" --capture-screenshot --keywords "fraude,drogas,armas"
```

**2. Coleta de Alta Performance em Fóruns Extensos com Paralelização Personalizada do Pipeline:**
```bash
python main.py http://v2c7...onion 3 --tor --concurrency 8 --parser-concurrency 6 --download-concurrency 8 --hasher-concurrency 4 --capture-screenshot
```

**3. Coleta com Captura de Tráfego de Rede Bruto (.pcap) via tcpdump:**
```bash
python main.py https://exemplo.com 2 --pcap --pcap-interface eth0
```

**4. Renderização de Aplicação JS / SPA com Carimbo TSA Customizado:**
```bash
python main.py https://exemplo.com 2 --engine spa --tsa-url http://timestamp.digicert.com
```

**5. Verificação Independente do Caso (Auditoria Forense de Integridade):**
```bash
# Validação direta:
python verify_case.py reports/exemplo_com_2026-08-13_12-00-00

# Validação confrontando com chave pública confiável externa do perito:
python verify_case.py reports/exemplo_com_2026-08-13_12-00-00 --trusted-pubkey /caminho/minha_chave_publica.pem
```

---

## Estrutura do Caso de Evidências (ISO/IEC 27037)

Cada investigação gera um diretório autônomo em `reports/<dominio_timestamp>/`:
- `metadata.json`: Proveniência da execução CLI, dados do perito/caso, status Pre-flight Tor, hash do código-fonte e status NTP.
- `extracted_entities.txt`: Relatório estruturado das evidências, criptoativos e artefatos extraídos.
- `investigation_report.xlsx`: Planilha Excel com 5 abas detalhadas (Geral, Repetições, Rastreabilidade, Anexos/EXIF, Artefatos & Dark Net).
- `evidence/`:
  - `req_XXXX_body.html`: Corpo HTML bruto capturado.
  - `req_XXXX_trace.txt`: Log de trace nativo de rede do cURL com marcação temporal real (`--trace-time`).
  - `req_XXXX_screenshot.png`: Fixação visual da página periciada (quando `--capture-screenshot` ativo).
  - `capture.pcap`: Captura bruta de pacotes de rede (quando ativado `--pcap`).
  - `integrity.sha256`: Manifesto de integridade SHA-256 de todas as evidências.
  - `integrity.sha512`: Manifesto de integridade SHA-512 de todas as evidências.
  - `integrity.sha256.sig`: Selo de Assinatura Digital Assimétrica Ed25519 em Base64/JSON.
  - `integrity.sha256.tsr`: Token binário de Carimbo do Tempo RFC 3161 fornecido pela TSA.
  - `ed25519_public.pem`: Chave pública para verificação independente da assinatura.
  - `files/`: Anexos baixados via cURL Tor e arquivos de metadados brutos `req_XXXX_filename.exif.json`.
- `cookies/`:
  - `cookies.txt`: Cookie jar no formato oficial Netscape HTTP Cookie File.

---

## Configuração de Ambiente (.env.example)

A configuração de variáveis de ambiente via arquivo `.env` é **totalmente opcional**, uma vez que todos os parâmetros periciais do WKrawler podem ser informados diretamente via argumentos de linha de comando (CLI) ou possuem valores forenses seguros predefinidos.

Caso deseje pré-definir termos de busca e palavras-chave adicionais para contagem e rastreamento pericial permanente:

1. Copie o arquivo modelo:
   ```bash
   cp .env.example .env
   ```

2. Ajuste as variáveis desejadas no `.env`:
   ```env
   # Termos de busca e palavras-chave adicionais separados por vírgula para contagem e análise forense
   TERMOS_BUSCA="investigacao,fraude,contato,documento"
   ```

---

## Homologação e Execução dos Testes

O WKrawler possui uma suíte rigorosa de testes automatizados voltada à validação de conformidade com as diretrizes técnicas da norma **ISO/IEC 27037:2012**, integridade da cadeia de custódia e proteção contra adulterações (*anti-tampering*).

### 1. Preparação do Ambiente Virtual & Dependências
Para homologar a ferramenta ou executar os testes em ambiente isolado:

```bash
# 1. Criação do ambiente virtual
python3 -m venv .venv

# 2. Ativação do ambiente
source .venv/bin/activate  # Linux / macOS
# ou: .venv\Scripts\activate  # Windows

# 3. Instalação das dependências
pip install -r requirements.txt
```

### 2. Validação Pericial e Integridade com Pytest
Execute a suíte completa de testes automatizados para verificar se todos os módulos criptográficos, coletores de rede e parsers estão em conformidade:

```bash
# Executar toda a suíte de testes
pytest

# Executar com saída detalhada
pytest -v
```

> **Garantias Validadas pela Suíte de Testes**:
> - **Anti-Tampering & Quebra de Custódia (`tests/test_tampering.py`)**: Valida se modificações arbitrárias em arquivos de evidência (`body.html`, `trace.txt`, imagens), divergências no manifesto `integrity.sha256` ou corrupção de assinaturas Ed25519 disparam alertas imediatos de quebra de custódia.
> - **Extração Multilíngue & Artefatos Dark Net (`tests/test_blind_multilingual.py`)**: Valida a extração e conferência documental de dados civis internacionais (CPF, SSN, DNI/NIE, Codice Fiscale, NINO, SNILS/INN) e artefatos de redes Tor (Onion v3, PGP, carteiras de criptoativos).
> - **Pipeline Pericial Concorrente (`tests/test_pipeline.py`)**: Valida a arquitetura multithread em 4 estágios, integridade assíncrona SHA-256 / SHA-512 e integridade da geração do relatório pericial em planilha Excel (.xlsx).

### 3. Verificação Independente da Cadeia de Custódia (`verify_case.py`)
Qualquer caso pericial gerado pelo WKrawler pode ser auditado e homologado de forma autônoma e independente por peritos, assistentes técnicos ou autoridades judiciais:

```bash
python verify_case.py <caminho_do_relatorio>
```

Veja a seção *Exemplos de Execução CLI* para as opções (incluindo `--trusted-pubkey`). A verificação ocorre em 3 etapas: hashes físicos SHA-256, assinatura Ed25519 e carimbo TSA RFC 3161.

---

## Licença

Distribuído sob a licença MIT. Veja o arquivo [LICENSE](LICENSE).
