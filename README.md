# WKrawler

🇧🇷 Português | 🇺🇸 [English](README.en.md)

Um coletor de evidências web para perícia digital (DFIR) e inteligência de fontes abertas (OSINT), pensado para páginas da web comum, da deep web e de serviços `.onion` na rede Tor.

A ideia é simples: você aponta o WKrawler para um alvo que tem autorização para investigar, e ele volta com uma pasta de caso que **qualquer outra pessoa consegue conferir depois**. Cada página, cada anexo e cada trace de rede entram num manifesto de hashes, o manifesto é assinado com Ed25519 e recebe um carimbo do tempo RFC 3161. No meio do caminho, ele também extrai o que costuma interessar a quem investiga: documentos civis, carteiras de criptoativos, e-mails, telefones, chaves PGP/SSH, hashes de senha, endereços `.onion` e mais.

O trabalho segue as diretrizes da **ISO/IEC 27037:2012** (identificação, coleta, aquisição e preservação de evidência digital). Isso não faz dele um "certificado de validade jurídica": veja a nota logo abaixo.

<p align="center">
  <img src="assets/screenshots/term_crawl.png" alt="Execução do WKrawler contra o laboratório local" width="85%">
</p>

---

## Antes de usar: duas notas importantes

Quanto à validade jurídica, o WKrawler é um instrumento técnico auxiliar. Nenhum software garante, sozinho, que uma evidência será aceita em juízo. Isso depende da cadeia de custódia (CPP, arts. 158-A a 158-F), do laudo de um perito habilitado e do respeito ao devido processo legal. O que a ferramenta faz é entregar as salvaguardas técnicas (hashes, trace real do cURL, assinatura, carimbo do tempo, metadados de proveniência) para que a coleta possa ser auditada e reproduzida.

Quanto ao uso responsável, o WKrawler coleta conteúdo de redes públicas e de serviços `.onion` e extrai dados potencialmente sensíveis. Use-o apenas em alvos que você tenha autorização legal para investigar: perícias e investigações formalmente autorizadas, pesquisa acadêmica em ambiente controlado ou os seus próprios sistemas. Respeite a LGPD e os termos de uso dos serviços acessados. Os autores não se responsabilizam pelo uso indevido.

---

## Sumário

- [O que ele faz](#o-que-ele-faz)
- [Instalação](#instalação)
- [Primeira coleta](#primeira-coleta)
- [Exemplos de uso](#exemplos-de-uso)
- [Opções da linha de comando](#opções-da-linha-de-comando)
- [O que sai de uma coleta](#o-que-sai-de-uma-coleta)
- [Verificando um caso](#verificando-um-caso)
- [O que ele extrai](#o-que-ele-extrai)
- [Fórum Experimental WKrawler (FEWK)](#fórum-experimental-wkrawler-fewk)
- [Resultados medidos](#resultados-medidos)
- [Limitações conhecidas](#limitações-conhecidas)
- [Arquitetura e funcionamento interno](#arquitetura-e-funcionamento-interno)
- [Testes](#testes)
- [Reproduzindo as medições](#reproduzindo-as-medições)
- [Licença](#licença)

---

## O que ele faz

A coleta com trace real é obtida pelo motor padrão (`native`), que usa o binário `curl` do sistema com `--trace-ascii` e `--trace-time`. O log de rede que vai para a pasta do caso é o que o cURL de fato escreveu, não um texto montado depois. Para sites que só mostram conteúdo depois de rodar JavaScript, existe o motor `spa`, baseado em Chromium (Playwright).

O uso do Tor sem vazamento de DNS é garantido pela opção `--tor`: o WKrawler sobe várias instâncias do Tor, usa SOCKS5h (a resolução de nomes acontece do lado do Tor) e gira os circuitos durante a coleta. Antes de começar, ele faz um teste de saída consultando a API do Tor Project e grava o resultado em `metadata.json`, para mostrar que o IP real da estação não foi exposto.

A integridade é protegida em três camadas. Primeiro, os hashes SHA-256 e SHA-512 de cada arquivo são calculados enquanto ele é gravado. Depois, o manifesto `integrity.sha256` recebe uma assinatura **Ed25519**. Por fim, ele ganha um carimbo do tempo **RFC 3161** de uma autoridade externa (TSA), que prova *quando* o manifesto existia. A chave privada gerada pelo WKrawler é gravada **fora** da pasta de evidências, para que quem recebe o pacote não receba a chave junto.

A proveniência da coleta fica registrada em `metadata.json`, que guarda o comando exato executado, os dados do caso e do perito (se você informar), o hash SHA-256 do código-fonte do WKrawler, as versões do Python, cURL, ExifTool, Tor e tcpdump, e o estado de sincronização NTP do relógio.

Em campo, também é possível tirar screenshots de página inteira (`--capture-screenshot`) para registro visual e capturar pacotes brutos com o `tcpdump` (`--pcap`). Os anexos são baixados junto com os metadados completos do ExifTool (`.exif.json`), e os arquivos binários que chegam disfarçados de página HTML (PDF, imagens, ZIP, GZIP, ELF, TIFF) são rejeitados. Os relatórios saem em TXT e em Excel (`.xlsx`) com 5 abas.

---

## Instalação

### Direto na máquina

O WKrawler foi desenvolvido e testado em **Linux**. Você precisa de **Python 3.11+** e de alguns programas do sistema (para Windows, veja a seção própria mais abaixo):

```bash
# Debian / Ubuntu
sudo apt install tor curl libimage-exiftool-perl tcpdump   # tcpdump só para --pcap

# macOS
brew install tor exiftool
```

Depois, o ambiente Python:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# só se for usar --engine spa ou --capture-screenshot
python -m playwright install --with-deps chromium
```

### Com Docker

Se preferir um ambiente isolado e reproduzível, sem instalar nada além do Docker:

```bash
docker build -t wkrawler .

docker run --rm -v "$(pwd)/reports:/app/reports" wkrawler \
  http://exemplo1234567890abcdef.onion 2 --tor \
  --case-id "IPL-2026/001" --investigator-name "Perito Fulano" \
  --badge-id "12345" --agency "Polícia Científica" --capture-screenshot
```

A imagem já traz cURL, Tor, ExifTool, tcpdump e o Chromium do Playwright. Lembre que a chave privada gerada fica dentro do container, a menos que você monte um volume e use `--key-dir` (veja [Guarda da chave](#guarda-da-chave-privada)).

### No Windows

O caminho mais tranquilo no Windows é usar o mesmo ambiente Linux em que a ferramenta foi testada, de duas formas. A primeira é o **Docker Desktop** com o backend WSL2: depois de `docker build -t wkrawler .`, o comando de coleta é o mesmo da seção anterior, só mudando a montagem do volume para a sintaxe do seu terminal (`-v "${PWD}/reports:/app/reports"` no PowerShell, `-v "%cd%/reports:/app/reports"` no `cmd`). A segunda é instalar o **WSL2 com Ubuntu** e seguir os passos de Debian/Ubuntu acima, dentro dele. Nos dois casos, o `--pcap` e a conferência dos carimbos do tempo funcionam como no Linux.

Também dá para tentar rodar direto no Windows, mas isso **não foi testado**. O código chama `curl`, `tor`, `openssl` e `exiftool` pelo nome, então em princípio basta tê-los no `PATH`: o Windows 10/11 já traz o `curl.exe`, o Tor pode vir do Tor Expert Bundle, o ExifTool do site oficial (exiftool.org) e o OpenSSL, por exemplo, do Git for Windows. O ambiente Python é criado com `py -m venv .venv` e ativado com `.venv\Scripts\activate`, e o restante da instalação é igual. Há limitações já conhecidas nesse modo: o `--pcap` depende do `tcpdump`, que não existe no Windows; a checagem de sincronismo do relógio usa `timedatectl` e `chronyc`, então `metadata.json` registrará o estado como não verificado; e a etapa 3 do `verify_case.py` procura o pacote de certificados em caminhos de Linux, de modo que, fora do Linux (o que vale também para o macOS), ela pode não achar a cadeia de certificados da TSA. A chave privada gerada vai para `%LOCALAPPDATA%\WKrawler\keys`, ou para o diretório de `--key-dir`. Para uma perícia em que a verificação completa importa, prefira o Docker ou o WSL2.

---

## Primeira coleta

O jeito mais seguro de experimentar é contra o laboratório sintético que vem no repositório (nada de dados reais, nada de rede externa):

```bash
# terminal 1: sobe o fórum de teste em http://127.0.0.1:8099
python benchmarks/lab/run_lab.py --port 8099 --no-tor

# terminal 2: coleta, com profundidade 2 e screenshots
python main.py http://127.0.0.1:8099/ 2 --capture-screenshot
```

Ao final, a pasta `reports/127_0_0_1_8099_<data>/` terá tudo o que está descrito em [O que sai de uma coleta](#o-que-sai-de-uma-coleta). Para conferi-la:

```bash
python verify_case.py reports/127_0_0_1_8099_<data>
```

<p align="center">
  <img src="assets/screenshots/term_verify.png" alt="Saída do verify_case.py: três etapas aprovadas" width="85%">
</p>

---

## Exemplos de uso

**Serviço `.onion` com metadados do caso e screenshots**
```bash
python main.py http://exemplo1234567890abcdef.onion 2 --tor \
  --case-id "IPL-2026/001" --investigator-name "Perito Fulano" \
  --badge-id "98765-PC" --agency "Polícia Científica" \
  --capture-screenshot --keywords "fraude,documento,contato"
```

**Fórum grande, com mais paralelismo**
```bash
python main.py http://exemplo1234567890abcdef.onion 3 --tor \
  --concurrency 8 --parser-concurrency 6 --download-concurrency 8 --hasher-concurrency 4
```

**Site que depende de JavaScript**
```bash
python main.py https://exemplo.com 2 --engine spa --tsa-url http://timestamp.digicert.com
```

**Com captura de tráfego bruto** (precisa de permissão para rodar `tcpdump`)
```bash
python main.py https://exemplo.com 2 --pcap --pcap-interface eth0
```

### Guarda da chave privada

Quando você não passa `--sign-key`, o WKrawler gera uma chave Ed25519 e grava a parte privada fora da pasta de evidências, em `<caso>_ed25519_private.pem` (permissão 0600, sem sobrescrever arquivo existente). O diretório é escolhido nesta ordem:

1. `--key-dir`
2. variável de ambiente `WKRAWLER_KEY_DIR`
3. diretório de dados do usuário: `$XDG_DATA_HOME/wkrawler/keys` (ou `~/.local/share/wkrawler/keys`) no Linux e macOS; `%LOCALAPPDATA%\WKrawler\keys` no Windows.

Em perícia real, o recomendado é manter a chave em mídia removível ou dispositivo criptográfico e informá-la com `--sign-key`:

```bash
python main.py https://exemplo.com 2 --key-dir /media/perito/token/chaves
```

---

## Opções da linha de comando

Uso: `python main.py URL [profundidade] [opções]`. A profundidade padrão é 2.

| Opção | Para que serve |
| :--- | :--- |
| `--engine {native,curl,spa}` | Motor de captura. `native` (padrão, igual a `curl`) usa o cURL do sistema; `spa` usa Chromium. |
| `--tor` | Sobe instâncias do Tor, usa SOCKS5h e faz rotação de circuito. Necessário para `.onion`. |
| `--profile {desktop,mobile,bot}` | Perfil de User-Agent e cabeçalhos. O perfil `bot` imita rastreadores de buscadores; use só onde permitido. |
| `--keywords "a,b,c"` | Palavras-chave para contar e localizar. Se vazio, usa `TERMOS_BUSCA` do `.env`. |
| `--capture-screenshot` | Screenshot de página inteira de cada página coletada. |
| `--pcap`, `--pcap-interface IF` | Captura de pacotes com `tcpdump` (interface padrão: `any`). |
| `--sign-key CAMINHO` | Usa uma chave privada Ed25519 sua (PEM) em vez de gerar uma. |
| `--key-dir DIR` | Onde gravar a chave privada gerada. |
| `--tsa-url URL` | Autoridade de carimbo do tempo RFC 3161 (padrão: `http://timestamp.digicert.com`). |
| `--case-id`, `--investigator-name`, `--badge-id`, `--agency` | Dados do caso e do perito, gravados em `metadata.json`. |
| `--concurrency N` | Requisições de rede simultâneas (padrão: 5). |
| `--parser-concurrency N` | Workers de análise de HTML (padrão: 4). |
| `--download-concurrency N` | Workers de download e EXIF de anexos (padrão: 4). |
| `--hasher-concurrency N` | Workers de hash (padrão: 2). |
| `--screenshot-concurrency N` | Navegadores simultâneos para screenshots (padrão: 4). |
| `--timeout S` | Tempo limite por requisição, em segundos (padrão: 60). |
| `--regex-only` | **Só para experimento:** desliga os validadores e deixa apenas as expressões regulares. Não use em perícia. |

Variáveis de ambiente:

| Variável | Efeito |
| :--- | :--- |
| `TERMOS_BUSCA` | Palavras-chave padrão (veja `.env.example`). Totalmente opcional. |
| `WKRAWLER_KEY_DIR` | Diretório da chave privada gerada. |
| `WKRAWLER_JITTER=off` | Desliga o atraso aleatório entre requisições. **Existe só para medir desempenho**; contra alvos reais, deixe ligado. |

---

## O que sai de uma coleta

Cada execução cria `reports/<dominio>_<data-hora>/`:

```
reports/exemplo_com_2026-08-13_12-00-00/
├── metadata.json              proveniência: comando, caso, perito, Tor, NTP, hash do código
├── extracted_entities.txt     relatório em texto com tudo o que foi extraído
├── investigation_report.xlsx  planilha com 5 abas
├── cookies/
│   └── cookies.txt            cookie jar no formato Netscape
└── evidence/
    ├── req_0001_body.html           HTML bruto
    ├── req_0001_trace.txt           trace do cURL, com horário
    ├── req_0001_screenshot.png      (com --capture-screenshot)
    ├── capture.pcap                 (com --pcap)
    ├── files/                       anexos baixados + req_XXXX_nome.exif.json
    ├── integrity.sha256             manifesto SHA-256
    ├── integrity.sha512             manifesto SHA-512
    ├── integrity.sha256.sig         assinatura Ed25519
    ├── integrity.sha256.tsr         carimbo do tempo RFC 3161
    └── ed25519_public.pem           chave pública (a privada nunca fica aqui)
```

A planilha tem as abas **Geral** (contagens), **Repetições**, **Rastreabilidade** (caminho de cliques até cada página), **Anexos & EXIF** e **Artefatos & Dark Net**. Textos maiores que cerca de 30 mil caracteres são divididos em linhas encadeadas (`Parte 1/N`, `Parte 2/N`) para não estourar o limite de célula do Excel, sem perder nada.

---

## Verificando um caso

O `verify_case.py` existe para que **outra pessoa** (assistente técnico, outro perito, a defesa, um juiz) confira a coleta sem confiar em quem a fez. A verificação acontece em três etapas. Na primeira, ele recalcula o SHA-256 de tudo o que está em `evidence/` e compara com o manifesto, acusando também arquivos extras ou faltando. Na segunda, confere a assinatura Ed25519 do manifesto. Na terceira, confere o token RFC 3161 e a cadeia de certificados da TSA.

```bash
# conferência direta
python verify_case.py reports/exemplo_com_2026-08-13_12-00-00

# conferindo contra uma chave pública que você recebeu por outro canal
python verify_case.py reports/exemplo_com_2026-08-13_12-00-00 --trusted-pubkey minha_chave_publica.pem
```

Vale notar que, sem `--trusted-pubkey`, a etapa 2 confia na chave pública que vem *dentro* do pacote. Isso detecta alterações acidentais, mas quem refizesse o pacote inteiro com outra chave passaria despercebido. Por isso, em uso sério, **entregue a chave pública por um canal separado** e use `--trusted-pubkey`. Os testes em `tests/test_tampering.py` cobrem 8 tipos de adulteração, incluindo o caso do manifesto refeito e da chave trocada.

---

## O que ele extrai

| Tipo | Classes | Como é validado |
| :--- | :--- | :--- |
| **Criptoativos** | BTC, ETH, SOL, DOGE, XMR, TRX (USDT-TRC20), LTC, XRP | Checksum: Base58Check, Bech32, EIP-55 (Keccak-256), estrutura do endereço Monero, ponto na curva Ed25519 para Solana |
| **Dark net** | Onion v3, chaves PGP/GPG, chaves SSH, IPv4/IPv6, hashes de senha (bcrypt, sha512crypt, sha256crypt, md5crypt) | Onion v3 com checksum SHA3-256 |
| **Documentos civis** | CPF e CNPJ (Brasil), SSN (EUA), DNI/NIE (Espanha), Codice Fiscale (Itália), NINO (Reino Unido), СНИЛС e ИНН (Rússia) | Dígitos verificadores, faixas e regras de cada país |
| **Contato** | E-mails, telefones, usernames | Padrões e regras de formato |
| **Texto** | Nomes de pessoas, endereços físicos | Heurística (veja as limitações) |

Os endereços físicos cobrem inglês, português, espanhol, francês, italiano, alemão e russo, no formato "tipo de via + nome + número". Os nomes são conferidos numa tabela compacta (`src/extractors/data/name_flags.tsv.gz`, 1,5 MiB e cerca de 440 mil nomes comuns) gerada a partir do World Names Dataset por `scripts/build_name_data.py`. O pacote `names-dataset` (cerca de 1,9 GB de RAM) só é necessário se você quiser **regenerar** a tabela, não para usar o WKrawler.

---

## Fórum Experimental WKrawler (FEWK)

Para medir a ferramenta sem tocar em dados reais, o repositório traz o **FEWK**, um fórum sintético, em `benchmarks/lab/corpus/`, servido por um servidor local. Ele tem páginas estáticas, uma página que só preenche os dados depois de rodar JavaScript (para testar o motor `spa`), seis anexos (PDF, DOCX, XLSX, imagens, ZIP) e uma página de **iscas**: valores que *parecem* um CPF, uma carteira ou um nome, mas não passam na validação. Todo valor esperado está listado em `benchmarks/lab/corpus/ground_truth.json`, e é com ele que as métricas são calculadas.

Tudo no FEWK é sintético: os nomes são inventados, os e-mails usam domínios fictícios (alguns podem existir), e os documentos e as carteiras são exemplos públicos de teste ou valores gerados só para passar nos dígitos verificadores, sem pertencer a uma pessoa real.

<p align="center">
  <img src="assets/screenshots/fewk_index.png" alt="Página inicial do FEWK, com carteiras, documentos, contatos e hashes sintéticos" width="85%">
</p>

A página dinâmica do FEWK é a que separa os dois motores: e-mails, usernames e carteiras DOGE/XRP só aparecem depois que o navegador executa o JavaScript.

<p align="center">
  <img src="assets/screenshots/fewk_spa.png" alt="Página dinâmica do FEWK, com dados injetados por API" width="85%">
</p>

Para subir o laboratório (com ou sem um serviço `.onion` de teste):

```bash
python benchmarks/lab/run_lab.py --port 8080              # HTTP + serviço onion (precisa de tor)
python benchmarks/lab/run_lab.py --port 8080 --no-tor     # só HTTP
```

---

## Resultados medidos

Os números abaixo vêm da execução de 6 de dezembro de 2026 no FEWK (5 páginas, 6 anexos, 340 iscas), com 30 repetições por ferramenta para tempo e memória. As figuras são geradas por `benchmarks/metrics/charts.py` a partir dos arquivos de medição, nunca de números digitados à mão.

### Cobertura da coleta

Todas as ferramentas comparadas adquirem as 5 páginas e os 6 anexos do FEWK. A diferença está no que vem junto: só o WKrawler faz a extração, a assinatura e o carimbo do tempo, e só os motores com navegador (WKrawler `spa` e Browsertrix) enxergam o conteúdo gerado por JavaScript.

<p align="center">
  <img src="assets/figures/fig_cobertura.png" alt="Cobertura de páginas e anexos: todas as ferramentas atingem 100%" width="90%">
</p>

### Tempo e memória

Mediana de 30 execuções. A medição do WKrawler inclui extração, selamento e um carimbo RFC 3161 **real** (DigiCert). As outras ferramentas medem só a coleta. A série "sem jitter" desliga o atraso aleatório anti-bloqueio (`WKRAWLER_JITTER=off`) para comparar a coleta em igualdade de condições; a série normal é o comportamento operacional.

<p align="center">
  <img src="assets/figures/fig_tempo_memoria.png" alt="Tempo e pico de memória do WKrawler, Wget, Scrapy e Browsertrix" width="85%">
</p>

| | Tempo (mediana) | Memória (mediana) |
| :--- | ---: | ---: |
| WKrawler cURL | 7,95 s (2,64 s sem jitter) | 180 MB |
| WKrawler SPA | 18,7 s (14,4 s sem jitter) | 1301 MB |
| Browsertrix | 10,6 s | 347 MB |
| Scrapy | 0,85 s | 77 MB |
| Wget (WARC) | 0,02 s | 6,5 MB |

Em outras palavras: o WKrawler é mais lento e mais pesado que as ferramentas que só baixam. O custo é o que ele faz a mais (extração validada, hashes, assinatura, carimbo do tempo) e, na série operacional, o atraso aleatório proposital. A memória não é medida do mesmo jeito em todas as ferramentas (PSS da árvore de processos no WKrawler, RSS no Wget e no Scrapy, memória anônima do container no Browsertrix), então os valores são próximos, não idênticos.

### Qualidade da extração

Precisão (P), revocação (R) e F1 por classe, para os dois motores. No cURL, o F1 micro-médio é 0,96 (P 0,97 e R 0,95); a diferença entre os motores está nas entidades que só existem depois do JavaScript.

<p align="center">
  <img src="assets/figures/fig_heatmap_classes.png" alt="Mapa de calor de precisão, revocação e F1 por classe, para cURL e SPA" width="75%">
</p>

### O que os validadores acrescentam

Para isolar o efeito da validação, a mesma coleta foi refeita com `--regex-only` (os mesmos padrões, sem checksums nem dígitos verificadores). A revocação não muda; a precisão despenca em várias classes. Das 340 iscas, o WKrawler completo aceita 1; só com regex, aceita 122.

<p align="center">
  <img src="assets/figures/fig_baseline_regex.png" alt="Precisão do WKrawler completo contra só expressões regulares" width="70%">
</p>

### Comparação com o bulk_extractor

O `bulk_extractor` foi rodado sobre o espelho do Wget. Ele cobre apenas e-mails e telefones (entre as classes do FEWK). Nos e-mails ele acerta tudo; nos telefones, ele devolve o número truncado, o que derruba o F1 para 0,00 (0,63 se o número truncado for aceito).

<p align="center">
  <img src="assets/figures/fig_extracao_bulk_extractor.png" alt="F1 em e-mails e telefones: WKrawler cURL, WKrawler SPA e bulk_extractor" width="70%">
</p>

> Todos esses resultados vêm de **um corpus sintético escrito pelos próprios autores**. Eles mostram que o pipeline funciona e como cada parte contribui, mas não substituem a avaliação em dados reais e diversos.

---

## Limitações conhecidas

Os endereços físicos são o ponto mais fraco: no FEWK, a precisão foi de 0,54 e a revocação de 0,51, porque o reconhecimento é feito só pelo formato "via + nome + número", sem dicionário nem geocodificação. Os nomes de pessoas têm revocação alta (1,00), mas precisão baixa (0,62), já que alguns termos capitalizados que não são nomes ainda passam pela tabela; por isso, a lista de nomes deve ser tratada como pista, não como achado. A revocação também fica abaixo de 1,00 nos hashes de senha (0,82) e no SSN (0,83) nos dois motores, e nos e-mails (0,82) e usernames (0,90) no motor cURL, sendo que estes dois últimos são recuperados pelo `spa` por serem injetados via JavaScript.

Validar o dígito verificador também não prova que o documento existe: um CPF ou uma carteira "válidos" podem ser sequências que só passam na conta, então o WKrawler filtra ruído, mas não confirma identidades. O motor `spa` usa bastante memória (cerca de 1,3 GB com os navegadores) e não é recomendado para máquinas pequenas. Por fim, toda a avaliação foi feita em um corpus sintético, como explicado na seção anterior.

---

## Arquitetura e funcionamento interno

A coleta é um pipeline assíncrono de quatro estágios, com filas entre eles, para que a rede nunca fique esperando o processador.

No primeiro estágio, o WKrawler baixa as páginas e grava o HTML e o trace. No segundo, ele faz o parsing do DOM com o Selectolax, roda as expressões regulares e os validadores e descobre novos links. O terceiro estágio baixa os anexos com isolamento Tor, sem repetir URLs, e roda o ExifTool sobre eles. No quarto, os hashes SHA-256 e SHA-512 são calculados conforme os arquivos são gravados.

Quando existem screenshots, um grupo à parte de workers com navegadores isolados cuida deles sem atrapalhar o trace do cURL.

Onde mexer, se você quiser ler ou estender o código:

| Pasta | Conteúdo |
| :--- | :--- |
| `src/core/` | Orquestração do pipeline (`crawler.py`) e parsing (`parser.py`) |
| `src/engines/` | Motores de captura: cURL nativo e Playwright |
| `src/extractors/` | Padrões, validadores de documentos e de carteiras, nomes e endereços |
| `src/forensics/` | Integridade, assinatura, carimbo do tempo, auditoria, proveniência, PCAP, guarda da chave |
| `src/exporters/` | Relatórios TXT e Excel |
| `src/utils/` | Tor, proxies, cookies, anexos, segurança |
| `benchmarks/` | Laboratório FEWK e todo o código de medição |
| `tests/` | Testes unitários e de integração |

---

## Testes

```bash
pytest          # 131 testes
pytest -v       # com detalhes
```

Os testes cobrem, entre outras coisas, a adulteração de casos (`test_tampering.py`): alterar um byte do HTML ou de um anexo, injetar ou apagar arquivos, refazer o manifesto, corromper a assinatura, trocar a chave confiável e forjar o carimbo do tempo, sendo que cada caso precisa ser detectado na etapa certa. Há também testes de extração multilíngue às cegas (`test_blind_multilingual.py`), de documentos civis (`test_civil_ids.py`), de validadores de carteiras (`test_crypto_validators.py`) e de endereços (`test_address_patterns.py`). O pipeline completo, incluindo o relatório Excel, é exercitado em `test_pipeline.py`, e a guarda da chave e a chave do jitter têm os seus próprios testes (`test_key_store.py` e `test_jitter_switch.py`).

---

## Reproduzindo as medições

Todo o código de medição está em `benchmarks/`. Um único comando roda os testes, o benchmark por classe, o baseline só com regex, a medição de tempo e memória (com e sem jitter), a comparação com as outras ferramentas e gera as figuras:

```bash
bash benchmarks/run_full_measurement.sh 30      # 30 repetições (padrão)
```

Tudo é gravado em `measurements/<data-hora>/`. As figuras saem em português por padrão; use `--lang en` ao chamar `benchmarks.metrics.charts` para gerá-las em inglês. Para a comparação com Wget, Scrapy, Browsertrix e bulk_extractor, você precisa de:
- um ambiente separado `.venv-compare` (com Scrapy, matplotlib e afins);
- Docker, com a imagem `webrecorder/browsertrix-crawler` e a imagem do bulk_extractor construída a partir de `benchmarks/compare/bulk_extractor.Dockerfile`.

Se algum desses faltar, o script avisa e pula essa etapa. Durante a medição de tempo, evite usar a máquina: o script espera a carga baixar entre as execuções, e qualquer coisa rodando atrapalha os resultados.

---

## Licença

[LICENSE](LICENSE)
