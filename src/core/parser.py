import json
import os
import re
from typing import Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

from dotenv import load_dotenv
from selectolax.parser import HTMLParser as SelectoParser

from src.models.schemas import PageData

load_dotenv()

_ND_INSTANCE = None


def get_nd():
    global _ND_INSTANCE
    if _ND_INSTANCE is None:
        try:
            from names_dataset import NameDataset
            _ND_INSTANCE = NameDataset()
        except Exception:
            return None
    return _ND_INSTANCE


class HTMLParser:
    EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
    PHONE_REGEX = re.compile(
        r"\+?\d{1,3}[-.\s]?\(?\d{2,3}\)?[-.\s]?\d{4,5}[-.\s]?\d{4}"
    )
    CNPJ_REGEX = re.compile(r"\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}")
    USERNAME_REGEX = re.compile(
        r"(?<=[\s/])@[a-zA-Z0-9._-]+\b|(?<=^)@[a-zA-Z0-9._-]+\b"
    )

    # Cryptocurrency Wallets Regexes (CyberOne DFIR Standards)
    BTC_REGEX = re.compile(r"\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b")
    ETH_REGEX = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
    SOL_REGEX = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b")
    DOGE_REGEX = re.compile(r"\bD[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}\b")
    XMR_REGEX = re.compile(r"\b[48][1-9A-HJ-NP-Za-km-z]{94}(?:[1-9A-HJ-NP-Za-km-z]{11})?\b")
    TRX_REGEX = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
    LTC_REGEX = re.compile(r"\b(?:[LM][1-9A-HJ-NP-Za-km-z]{26,33}|ltc1[a-z0-9]{39,59})\b")
    XRP_REGEX = re.compile(r"\br[1-9A-HJ-NP-Za-km-z]{24,34}\b")

    # Dark Net & Forensic Artifacts Regexes
    PGP_KEY_REGEX = re.compile(r"-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]+?-----END PGP PUBLIC KEY BLOCK-----")
    ONION_V3_REGEX = re.compile(r"\b[a-z0-9]{56}\.onion\b", re.IGNORECASE)
    IPV4_REGEX = re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")
    IPV6_REGEX = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:|:(?::[0-9a-fA-F]{1,4}){1,7}\b")
    SSH_KEY_REGEX = re.compile(r"\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{40,}(?:\s+[\w@.-]+)?\b")
    PASSWORD_HASH_REGEXES = [
        re.compile(r"\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}"),  # bcrypt
        re.compile(r"\$6\$(?:rounds=[0-9]+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}"),  # sha512crypt
        re.compile(r"\$5\$(?:rounds=[0-9]+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{43}"),  # sha256crypt
        re.compile(r"\$1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}"),  # md5crypt
    ]

    # URL Username Patterns (Forums, XenForo, vBulletin, WordPress)
    URL_USERNAME_REGEX = re.compile(
        r"/(?:members?|users?|u|profiles?|authors?|accounts?|user-profile)/([a-zA-Z0-9._-]+?)(?:\.html|\.php|\.asp|/|\?|#|$)",
        re.IGNORECASE
    )

    # Social Media Specific Username Extraction Patterns
    SOCIAL_MEDIA_REGEXES = [
        re.compile(r"https?://(?:www\.)?instagram\.com/([a-zA-Z0-9._]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?linkedin\.com/in/([a-zA-Z0-9._-]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?linkedin\.com/company/([a-zA-Z0-9._-]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?(?:twitter|x)\.com/([a-zA-Z0-9_]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?facebook\.com/(?:profile\.php\?id=)?([a-zA-Z0-9._-]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?github\.com/([a-zA-Z0-9._-]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?youtube\.com/(?:@|user/|c/)?([a-zA-Z0-9._-]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?tiktok\.com/@([a-zA-Z0-9._]+)/?", re.IGNORECASE),
        re.compile(r"https?://t\.me/([a-zA-Z0-9_]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?pinterest\.com/([a-zA-Z0-9._]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?medium\.com/@([a-zA-Z0-9._]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?reddit\.com/(?:user|u)/([a-zA-Z0-9._-]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?twitch\.tv/([a-zA-Z0-9._]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?steamcommunity\.com/(?:id|profiles)/([a-zA-Z0-9._-]+)/?", re.IGNORECASE),
    ]

    SOCIAL_RESERVED = {
        "p", "reel", "reels", "stories", "explore", "accounts", "share", "sharer",
        "intent", "privacy", "terms", "policies", "groups", "sharearticle", "legal",
        "learning", "features", "pricing", "orgs", "watch", "playlist", "embed",
        "login", "signup", "in", "company", "user", "channel", "u", "id", "profiles",
        "home", "about", "contact", "help", "settings", "search", "explore"
    }

    RESERVED_USERNAMES = {
        "login", "register", "admin", "search", "list", "index", "help", "edit",
        "settings", "all", "anonymous", "null", "undefined", "create", "delete",
        "update", "profile", "user", "member", "author", "account", "home", "default"
    }

    STREET_ADDRESS_REGEX = re.compile(
        r"\b(?:Rua|Av\.|Avenida|Al\.|Alameda|Rod\.|Rodovia|St\.|Setor|Praça|Travessa|Street|Avenue|Ave\.|Boulevard|Blvd|Road|Rd\.|Drive|Dr\.|Lane|Ln\.|Way|Court|Ct\.|Calle|Camino|Paseo|Rue|Route|Via|Viale|Piazza|Straße)\s+[A-ZÀ-Úa-zà-ú0-9 \t\.,\-]{3,60}?,\s*\d{1,5}(?:\s*-[ \t]*[A-ZÀ-Úa-zà-ú0-9 \t]{2,30})?"
    )
    POSTAL_CODE_REGEX = re.compile(
        r"\b(?:CEP\s*:?\s*)?\d{5}-\d{3}\b|\bZIP\s*:?\s*\d{5}(?:-\d{4})?\b|\b[A-Z]{1,2}\d[A-Z\d]? \d[A-Z]{2}\b"
    )

    NAME_REGEX = re.compile(
        r"\b[A-ZÀ-Ú][a-zà-ú]{1,15}(?:[\s\-_./]+(?:de|da|do|dos|das|van|von|bin|al|du|del|la|le|di|of|[\s\-_./]+)?[A-ZÀ-Ú][a-zà-ú]{1,15}){1,4}\b"
    )

    NAME_CONNECTORS = {"de", "da", "do", "dos", "das", "van", "von", "bin", "al", "du", "del", "la", "le", "di", "of"}

    FORBIDDEN_WORDS = {
        "Acesso", "Entrar", "Login", "Menu", "Início", "Home", "Contato", "Sobre",
        "Serviços", "Servicos", "Produtos", "Blog", "Aprenda", "Curso", "Cursos", "Política",
        "Privacidade", "Termos", "Uso", "Direitos", "Reservados", "Copyright", "Dashboard",
        "Register", "Sign", "Search", "Download", "Submit", "Cancel", "Fechar", "Procurar",
        "Buscar", "Ver", "Mais", "Leia", "Saiba", "Todas", "Todos", "Aqui", "Voltar", "Avance",
        "Segunda", "Terça", "Quarta", "Quinta", "Sexta", "Sábado", "Domingo", "Janeiro",
        "Fevereiro", "Março", "Abril", "Maio", "Junho", "Julho", "Agosto", "Setembro",
        "Outubro", "Novembro", "Dezembro", "Plataforma", "Comunidade", "Aulas", "Aviso",
        "Suporte", "Ajuda", "Dúvidas", "Duvidas", "Perguntas", "Frequentes", "Queremos",
        "Informações", "Informacoes", "Atendimento", "Carrinho", "Checkout", "Minha", "Conta",
        "Senha", "Obrigatório", "Obrigatorio", "Conecte", "Simples", "Online", "Solução",
        "Solucao", "Imóveis", "Imoveis", "Entrega", "Solicite", "Envio", "Exterior", "Internacional",
        "Nacional", "Disponível", "Disponivel", "Comentários", "Comentarios", "Documentos",
        "Serviço", "Servico", "Brasil", "Agora", "Pela", "Internet", "Municipais", "Estaduais",
        "Federais", "Estadual", "Federal", "Testamento", "Tradução", "Traducao", "Juramentada",
        "Bens", "Nada", "Consta", "Hora", "Unid", "Funciona", "Como", "Negativa", "Agendamento",
        "Consulta", "Certidão", "Certidao", "Certidoes", "Certidões", "Emitir", "Emitindo",
        "Emitidas", "Urgente", "Pesquisa", "Empresa", "Registro", "Registros", "Cartoriais",
        "Cartório", "Cartorio", "Ouro", "Preto", "Sensacional", "Roma", "Itália", "Italia",
        "Cuiabá", "Cuiaba", "Manaus", "Salvador", "Porto", "Alegre", "Paulo", "Rio", "Janeiro",
        "São", "Sao", "Rocketseat", "Sua", "Seu", "Nossa", "Nosso", "Para", "Com", "Sem", "Por", "Sobre"
    }

    FORBIDDEN_WORDS_LOWER = {w.lower() for w in FORBIDDEN_WORDS}

    @staticmethod
    def _clean_name(name: str) -> str:
        if not name:
            return ""
        cleaned = re.sub(r"[^a-zA-ZÀ-ÿ\s]+", " ", name)
        return " ".join(cleaned.split()).strip()

    @staticmethod
    def _is_valid_name(candidate: str) -> Optional[str]:
        words = candidate.split()
        if not words or len(words) < 2:
            return None

        if words[0].lower() in {"adv", "adv.", "dr", "dr.", "dra", "dra.", "prof", "prof."}:
            words = words[1:]

        if len(words) < 2:
            return None

        nd = get_nd()
        if not nd:
            if any(w.lower() in HTMLParser.FORBIDDEN_WORDS_LOWER for w in words):
                return None
            return " ".join(words)

        valid_words = []
        has_first_name = False

        for idx, word in enumerate(words):
            w_lower = word.lower()
            if w_lower in HTMLParser.FORBIDDEN_WORDS_LOWER:
                break

            if w_lower in HTMLParser.NAME_CONNECTORS:
                if valid_words:
                    valid_words.append(word)
                continue

            res = nd.search(word)
            is_first = res and bool(res.get("first_name"))
            is_last = res and bool(res.get("last_name"))

            if idx == 0 and is_first:
                has_first_name = True
                valid_words.append(word)
            elif is_first or is_last:
                valid_words.append(word)
            else:
                break

        while valid_words and valid_words[-1].lower() in HTMLParser.NAME_CONNECTORS:
            valid_words.pop()

        if len(valid_words) >= 2 and has_first_name:
            return " ".join(valid_words)

        return None

    @staticmethod
    def is_html_or_text_file(file_path: str) -> bool:
        """
        Valida os Magic Bytes do arquivo baixado para garantir que ele seja HTML/Texto legível
        e não um payload binário direto (PDF, Imagem, Executável, ZIP, etc.).
        """
        if not os.path.exists(file_path):
            return False
        try:
            with open(file_path, "rb") as f:
                header = f.read(2048)
            if not header:
                return True
            binary_signatures = [
                b"%PDF", b"\xff\xd8\xff", b"\x89PNG", b"GIF8",
                b"PK\x03\x04", b"\x1f\x8b", b"\x7fELF", b"\x49\x49\x2a\x00", b"\x4d\x4d\x00\x2a"
            ]
            for sig in binary_signatures:
                if header.startswith(sig):
                    return False
            if b"\x00" in header:
                return False
            return True
        except Exception:
            return True

    @staticmethod
    def parse(
        url: str,
        html: str,
        parent_url: str,
        depth: int,
        root_domain: str,
        keywords: Optional[List[str]] = None,
        engine_used: str = "native",
        html_sha256: Optional[str] = None,
        trace_sha256: Optional[str] = None,
    ) -> PageData:
        try:
            tree = SelectoParser(html)

            links = set()
            raw_related_links = set()
            for elem in tree.css("a[href], img[src], source[src], embed[src], object[data]"):
                href = elem.attributes.get("href") or elem.attributes.get("src") or elem.attributes.get("data")
                if href:
                    raw_related_links.add(href.strip())

                if href and not any(
                    href.startswith(p)
                    for p in ["mailto:", "tel:", "whatsapp:", "#", "javascript:"]
                ):
                    full_url = urljoin(url, href)
                    clean_url = full_url.split("#")[0].split("?")[0].rstrip("/")
                    if root_domain.lower() in urlparse(clean_url).netloc.lower():
                        links.add(clean_url)

            related_links = set()
            for l in raw_related_links:
                if l and l not in {"#", "", "/"} and not any(l.startswith(p) for p in ["javascript:", "#"]):
                    abs_l = urljoin(url, l)
                    related_links.add(abs_l)

            dom_usernames = set()
            username_selectors = [
                'a[class*="username"]', 'a[class*="user-name"]', 'a[class*="author"]',
                'a[class*="member"]', '.username', '.author-name', '.user-name', '[data-username]'
            ]
            for selector in username_selectors:
                for elem in tree.css(selector):
                    uname_text = elem.text(strip=True)
                    if uname_text and 2 <= len(uname_text) <= 40:
                        dom_usernames.add(uname_text)

            metadata_names = set()
            for script in tree.css('script[type="application/ld+json"]'):
                try:
                    data = json.loads(script.text())

                    def extract_from_json(obj):
                        if isinstance(obj, dict):
                            if obj.get("@type") == "Person" and obj.get("name"):
                                metadata_names.add(obj["name"])
                            for v in obj.values():
                                extract_from_json(v)
                        elif isinstance(obj, list):
                            for item in obj:
                                extract_from_json(item)

                    extract_from_json(data)
                except Exception:
                    pass

            for meta in tree.css(
                'meta[name="author"], meta[property="article:author"]'
            ):
                author = meta.attributes.get("content")
                if author:
                    metadata_names.add(author)

            for tag in tree.css("script, style, noscript, iframe, head"):
                tag.decompose()
            text = tree.text(separator=" ")

            emails = set(HTMLParser.EMAIL_REGEX.findall(text))
            phones = set(HTMLParser.PHONE_REGEX.findall(text))
            cnpjs = set(HTMLParser.CNPJ_REGEX.findall(text))
            usernames = set(HTMLParser.USERNAME_REGEX.findall(text))

            for u in dom_usernames:
                u_clean = u.strip()
                if u_clean.lower() not in HTMLParser.RESERVED_USERNAMES:
                    usernames.add(u_clean)

            all_urls_to_check = {url} | related_links
            for target_url in all_urls_to_check:
                at_match = re.search(r"/@([a-zA-Z0-9._-]+)", target_url)
                if at_match:
                    uname = at_match.group(1)
                    if uname.lower() not in HTMLParser.RESERVED_USERNAMES and uname.lower() not in HTMLParser.SOCIAL_RESERVED:
                        usernames.add(f"@{uname}")
                        usernames.add(uname)

                url_match = HTMLParser.URL_USERNAME_REGEX.search(target_url)
                if url_match:
                    raw_uname = url_match.group(1)
                    if raw_uname.lower() not in HTMLParser.RESERVED_USERNAMES and raw_uname.lower() not in HTMLParser.SOCIAL_RESERVED:
                        usernames.add(raw_uname)
                        id_suffix_match = re.match(r"^([a-zA-Z0-9._]+)-\d+$", raw_uname)
                        if id_suffix_match:
                            usernames.add(id_suffix_match.group(1))

                for social_regex in HTMLParser.SOCIAL_MEDIA_REGEXES:
                    s_match = social_regex.search(target_url)
                    if s_match:
                        s_uname = s_match.group(1)
                        if s_uname.lower() not in HTMLParser.SOCIAL_RESERVED and s_uname.lower() not in HTMLParser.RESERVED_USERNAMES:
                            usernames.add(f"@{s_uname}")
                            usernames.add(s_uname)

            btc_wallets = set(HTMLParser.BTC_REGEX.findall(text))
            eth_wallets = set(HTMLParser.ETH_REGEX.findall(text))
            sol_wallets = set(HTMLParser.SOL_REGEX.findall(text))
            doge_wallets = set(HTMLParser.DOGE_REGEX.findall(text))
            xmr_wallets = set(HTMLParser.XMR_REGEX.findall(text))
            trx_wallets = set(HTMLParser.TRX_REGEX.findall(text))
            ltc_wallets = set(HTMLParser.LTC_REGEX.findall(text))
            xrp_wallets = set(HTMLParser.XRP_REGEX.findall(text))

            # Extração de Artefatos Dark Net & Forenses
            pgp_keys = set(HTMLParser.PGP_KEY_REGEX.findall(html)) | set(HTMLParser.PGP_KEY_REGEX.findall(text))
            
            raw_onions = set(HTMLParser.ONION_V3_REGEX.findall(text))
            for target_url in all_urls_to_check:
                raw_onions.update(HTMLParser.ONION_V3_REGEX.findall(target_url))
            onion_addresses = {o.lower() for o in raw_onions}

            raw_ipv4 = set(HTMLParser.IPV4_REGEX.findall(text))
            ip_addresses = {ip for ip in raw_ipv4 if not ip.startswith("127.") and ip not in {"0.0.0.0", "255.255.255.255"}}
            raw_ipv6 = set(HTMLParser.IPV6_REGEX.findall(text))
            for ipv6 in raw_ipv6:
                if ipv6 not in {"::1", "::"}:
                    ip_addresses.add(ipv6)

            ssh_keys = set(HTMLParser.SSH_KEY_REGEX.findall(html)) | set(HTMLParser.SSH_KEY_REGEX.findall(text))

            password_hashes = set()
            for hash_regex in HTMLParser.PASSWORD_HASH_REGEXES:
                password_hashes.update(hash_regex.findall(text))
                password_hashes.update(hash_regex.findall(html))

            addresses = set(HTMLParser.STREET_ADDRESS_REGEX.findall(text)) | set(HTMLParser.POSTAL_CODE_REGEX.findall(text))

            raw_candidates = set(HTMLParser.NAME_REGEX.findall(text)) | metadata_names
            refined_names = set()
            for candidate in raw_candidates:
                cleaned = HTMLParser._clean_name(candidate)
                valid_name = HTMLParser._is_valid_name(cleaned) if cleaned else None
                if valid_name:
                    refined_names.add(valid_name)

            # Contagem de Termos de Busca (TERMOS_BUSCA / keywords)
            found_terms: Dict[str, int] = {}
            target_keywords = keywords
            if not target_keywords:
                env_terms = os.getenv("TERMOS_BUSCA", "")
                if env_terms:
                    target_keywords = [t.strip() for t in env_terms.split(",") if t.strip()]

            if target_keywords:
                for kw in target_keywords:
                    pattern = re.compile(r"\b" + re.escape(kw) + r"\b", re.IGNORECASE)
                    matches = len(pattern.findall(text))
                    if matches > 0:
                        found_terms[kw] = matches

            return PageData(
                url=url,
                parent_url=parent_url,
                depth=depth,
                engine_used=engine_used,
                html_sha256=html_sha256,
                trace_sha256=trace_sha256,
                emails=emails,
                phones=phones,
                cnpjs=cnpjs,
                usernames=usernames,
                names=refined_names,
                addresses=addresses,
                btc_wallets=btc_wallets,
                eth_wallets=eth_wallets,
                sol_wallets=sol_wallets,
                doge_wallets=doge_wallets,
                xmr_wallets=xmr_wallets,
                trx_wallets=trx_wallets,
                ltc_wallets=ltc_wallets,
                xrp_wallets=xrp_wallets,
                pgp_keys=pgp_keys,
                onion_addresses=onion_addresses,
                ip_addresses=ip_addresses,
                ssh_keys=ssh_keys,
                password_hashes=password_hashes,
                downloaded_files_metadata=[],
                found_terms=found_terms,
                links=links,
                related_links=related_links,
            )
        except Exception as e:
            return PageData(url=url, depth=depth, engine_used=engine_used)
