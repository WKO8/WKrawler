import re
from urllib.parse import urljoin, urlparse
from selectolax.parser import HTMLParser as SelectoParser
from src.models.schemas import PageData
from dotenv import load_dotenv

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
    EMAIL_REGEX = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
    PHONE_REGEX = re.compile(r'\+?\d{1,3}[-.\s]?\(?\d{2,3}\)?[-.\s]?\d{4,5}[-.\s]?\d{4}')
    CNPJ_REGEX = re.compile(r'\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}')
    # Regex atualizada para capturar usernames começando com @, garantindo que pegue após barras (/) ou espaços
    USERNAME_REGEX = re.compile(r'(?<=[\s/])@[a-zA-Z0-9._-]+\b|(?<=^)@[a-zA-Z0-9._-]+\b')
    ADDRESS_REGEX = re.compile(
        r'(?:Rua|Av\.|Avenida|Al\.|Alameda|Rod\.|Rodovia|St\.|Setor|Praça|Travessa)\s+[A-Z][a-zà-ú\s]+,\s*\d+', 
        re.IGNORECASE
    )
    NAME_REGEX = re.compile(r'\b[A-Z][a-zà-ú]{2,15}(?:\s+[A-Z][a-zà-ú]{1,15}){0,3}\b')
    
    @staticmethod
    def _check_name_found(word: str) -> bool:
        nd = get_nd()
        if not nd: 
            return False
        res = nd.search(word)
        if not res:
            return False
        return bool(res.get('first_name') or res.get('last_name'))

    @staticmethod
    def parse(url: str, html: str, parent_url: str, depth: int, root_domain: str) -> PageData:
        try:
            tree = SelectoParser(html)
            for tag in tree.css('script, style, noscript, iframe, head'):
                tag.decompose()
            text = tree.text(separator=' ')
            
            # Links e outros dados
            links = set()
            related_links = set()
            for a in tree.css('a[href]'):
                href = a.attributes.get('href')
                if href:
                    related_links.add(href)
                
                if href and not any(href.startswith(p) for p in ['mailto:', 'tel:', 'whatsapp:', '#', 'javascript:']):
                    full_url = urljoin(url, href)
                    clean_url = full_url.split('#')[0].split('?')[0].rstrip('/')
                    if root_domain.lower() in urlparse(clean_url).netloc.lower():
                        links.add(clean_url)

            emails = set(HTMLParser.EMAIL_REGEX.findall(text))
            phones = set(HTMLParser.PHONE_REGEX.findall(text))
            cnpjs = set(HTMLParser.CNPJ_REGEX.findall(text))
            
            # Captura usernames tanto do texto quanto da própria URL da página e links relacionados
            usernames = set(HTMLParser.USERNAME_REGEX.findall(text))
            
            # Adiciona username da URL se houver pattern /@username
            url_match = re.search(r'/@([a-zA-Z0-9._-]+)', url)
            if url_match:
                usernames.add(f"@{url_match.group(1)}")
            
            # Também verifica nos links encontrados na página
            for link in related_links:
                link_match = re.search(r'/@([a-zA-Z0-9._-]+)', link)
                if link_match:
                    usernames.add(f"@{link_match.group(1)}")

            addresses = set(HTMLParser.ADDRESS_REGEX.findall(text))

            # Validação de Nomes
            raw_candidates = set(HTMLParser.NAME_REGEX.findall(text))
            refined_names = set()
            for candidate in raw_candidates:
                if HTMLParser._check_name_found(candidate):
                    refined_names.add(candidate)

            return PageData(
                url=url, parent_url=parent_url, depth=depth,
                emails=emails, phones=phones, cnpjs=cnpjs,
                usernames=usernames, names=refined_names,
                addresses=addresses, found_terms={},
                links=links,
                related_links=related_links
            )
        except Exception:
            return PageData(url=url, depth=depth)
