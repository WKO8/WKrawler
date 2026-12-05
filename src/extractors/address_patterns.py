"""Heuristic (regex-only) street-address patterns for English, Portuguese, Spanish, French, Italian,
German and Russian.

This is NOT a geocoder or a dictionary lookup. It recognises the *shape* "street-type word + street
name + house number", using conventions that are documented for each language (street-type words and
their standard postal abbreviations, house-number markers, unit/floor suffixes). Design rules, chosen
so the patterns are not tuned to any particular sample:

* Precision first. A street name must be made of capitalised words (plus lowercase connectors such as
  "de", "da", "du", "del", "des"). Lowercase names are accepted only with an explicit signal (a comma or
  a number marker before the house number, or a number-first French-style pattern with a strong type).
* Words that are also ordinary vocabulary ("Via", "Route", "Place", "Way", "Court", ...) are matched
  case-sensitively (capitalised only).
* A street name without a house number ("Boulevard de la Paix") is not reported: without the number it
  cannot be told apart from the name of a place or institution.
* Names without any street-type word ("Belgrano 450") cannot be recognised by shape and are not reported.
"""

from __future__ import annotations

import re

_LETTERS = "A-Za-zÀ-ÿА-Яа-яЁё"

# --- Tokens ----------------------------------------------------------------------------------------
# A capitalised word (also ALL CAPS, hyphenated, with elided article l'/d', or a trailing "-2"/"-116").
CAP = rf"(?-i:(?:[ldLD]['’])?[A-ZÀ-ÞА-ЯЁ][{_LETTERS}'’\-\.]*(?:-\d{{1,4}})?)"
# Lowercase connectors that appear inside street names (pt/es/fr/it/de/ru).
CONN = (
    r"(?-i:(?:de|da|do|das|dos|del|della|dello|degli|dei|delle|di|la|le|les|el|los|las|des|du|"
    r"ai|al|alla|agli|alle|von|van|y|e|der|den|реки|имени)\b)"
)
# Connectors for LOWERCASE names ("via dei Mille 7"): without "e"/"y" ("and" in it/pt/es), which would
# let ordinary sentences such as "/opt/app/via e riavvia 2 volte" read as an address.
CONN_LOWER = (
    r"(?-i:(?:de|da|do|das|dos|del|della|dello|degli|dei|delle|di|la|le|les|el|los|las|des|du|"
    r"ai|al|alla|agli|alle)\b)"
)
ORD_EN = r"(?-i:\d{1,3}(?:st|nd|rd|th))"

NAME_STRICT = rf"(?:{CONN}\s+)*{CAP}(?:\s+(?:{CAP}|{CONN})){{0,4}}"
NAME_LOOSE = rf"[{_LETTERS}'’\-\.]{{2,}}(?:\s+[{_LETTERS}'’\-\.]+){{0,2}}"

# --- House number, markers and unit suffixes ---------------------------------------------------------
HN = r"\d{1,5}[A-Za-zА-Яа-я]?(?:[/\-]\d{1,4}[A-Za-zА-Яа-я]?|/[A-Za-z])*\b"
NO_NUMBER = r"(?:s/n|s\.n\.c?\.?|snc)(?!\w)"
MARK = (
    r"(?:(?:nr\.?|n[º°]\.?|n\.º?|no\.|num\.?|núm\.?|#|буд\.?|будинок|участок|уч\.|д\.?|дом|casa|lote|lt\.|prédio|km\.?)\s*)"
)
_UNIT = (
    r"(?:ap(?:to|t|p)?|apartment|flat|unit|suite|sala|conj|bloco|bl|andar|depto|dpto|piso|int|interior|"
    r"bte|bât|bat|scala|stiege|tür|top|ап|кв|оф|офис|корп|стр|строение|эт|km)"
)
COMPLEMENT = rf"(?:(?:,\s*|\s+|\s*[-–]\s*){_UNIT}\.?\s*\d{{1,4}}[A-Za-z]?(?:[.,]\d{{1,3}})?)*"
HOUSE = rf"(?:{NO_NUMBER}|(?:{MARK})?{HN}){COMPLEMENT}"
SEP = r"(?:,\s*|\s+)"

# --- Street-type words (case-insensitive: unambiguous in running text) ------------------------------
_TYPES_TF = "|".join(
    [
        # Portuguese
        r"Rua|R\.|Avenida|Av\.?|Alameda|Al\.|Travessa|Trav\.|Tv\.|Praça|Pça\.?|Pç\.|Praceta|Largo|"
        r"Rodovia|Rod\.|Estrada|Est\.|Estr\.|Ladeira|Beco|Viela",
        # Spanish
        r"Calle|C/|Cl\.|Avda\.?|Paseo|Pº|Pasaje|Pje\.?|Plaza|Pza\.?|Plazuela|Bulevar|Blvd\.?|Camino|"
        r"Cno\.|Carretera|Ctra\.?|Carrera|Cra\.?|Jirón|Jr\.|Ruta|Ronda|Glorieta",
        # French
        r"Avenue|Boulevard|Boul\.|Bd\.?|Chemin|Ch\.|Chaussée|Quai|Cours|Impasse|Allée|Passage|Rue|"
        r"Faubourg|Fbg|Rte\.?",
        # Italian
        r"Viale|V\.le|Piazza|P\.zza|P\.za|Piazzale|P\.le|Vicolo|Vico|Salita|Contrada|C\.da|Lungomare|"
        r"Lungotevere|Strada|Str\.|Corso|C\.so|Borgo|Località|Loc\.",
        # German
        r"Straße|Strasse|Str\.|Gasse|Platz|Weg|Allee|Ring|Damm|Ufer|Chaussee|Steig|Pfad",
        # Russian
        r"ул\.?|улица|пр-т|пр-кт|пр\.|проспект|пер\.|переулок|ш\.|шоссе|б-р|бульвар|наб\.|набережная|"
        r"пл\.|площадь|мкр\.?|микрорайон|тракт|проезд|пр-д|аллея|"
        # Ukrainian
        r"вул\.?|вулиця|просп\.?|пров\.|провулок|майдан|бул\.?",
    ]
)
# Ambiguous with ordinary vocabulary: capitalised only.
_TYPES_TF_CS = r"(?-i:Via|VIA|Route|ROUTE|Place|PLACE|Pl\.)"
TYPE_TF = rf"(?:{_TYPES_TF}|{_TYPES_TF_CS})"
# After the type word: a space, or nothing when the abbreviation already ends with a dot ("ул.8 Марта").
AFTER_TYPE = r"(?:\s+|(?<=\.)\s*)"

# Full-word types that may be followed by a lowercase name introduced by a connector.
_TYPES_FULL = (
    r"Rua|Avenida|Calle|Paseo|Plaza|Travessa|Estrada|Rodovia|Carretera|Camino|Carrera|Strada|Viale|"
    r"Piazza|Rue|Avenue|Boulevard|Chemin|Praça|Alameda|Pasaje|Via"
)

# English: number first.
_TYPES_EN = (
    r"(?-i:Street|St\.?|Avenue|Ave\.?|Boulevard|Blvd\.?|Road|Rd\.?|Drive|Dr\.?|Lane|Ln\.?|Way|Court|"
    r"Ct\.?|Place|Pl\.?|Square|Sq\.?|Terrace|Ter\.?|Highway|Hwy\.?|Alley|Parkway|Pkwy\.?|Circle|Cir\.?|"
    r"Close|Crescent|Cres\.?|Gardens|Gdns\.?|Mews|Walk)"
)
_ROUTE_EN = (
    r"(?-i:Highway|HIGHWAY|Hwy\.?|HWY\.?|County Road|COUNTY ROAD|State Road|STATE ROAD|State Route|STATE ROUTE|"
    r"Route|ROUTE|Rte\.?|Interstate)"
)

# French/Romance style: number first, then the type ("27 Boulevard Voltaire", "8 place du Marché").
_NF_STRONG = r"rue|avenue|av\.?|boulevard|boul\.|bd\.?|chemin|impasse|allée|quai"
_NF_WEAK = r"place|pl\.|cours|route|rte|square|passage|villa|faubourg|fbg|esplanade"

_WEEKDAYS_MONTHS = (
    r"(?:Montag|Dienstag|Mittwoch|Donnerstag|Freitag|Samstag|Sonntag|Januar|Februar|März|April|Mai|Juni|"
    r"Juli|August|September|Oktober|November|Dezember)\b"
)

# --- Patterns ---------------------------------------------------------------------------------------
# English, number first: "221B Baker Street", "245 W 14th St", "1600 Pennsylvania Avenue NW".
P_EN = (
    r"\b\d{1,5}[A-Za-z]?\s+(?:(?:" + CAP + "|" + ORD_EN + r")\s+){1,4}?" + _TYPES_EN + r"\b"
    r"(?:(?-i:\s+(?:NW|NE|SW|SE|(?:N|S|E|W)(?!\.?\s+[a-z]))\b))?"
)
P_EN_ROUTE = rf"\b\d{{1,5}}\s+(?:{CAP}\s+){{0,3}}{_ROUTE_EN}\s+\d{{1,4}}[A-Za-z]?\b"
# Romance/French, number first.
P_NF_STRONG = (
    rf"\b\d{{1,5}}(?:\s?(?:bis|ter|quater))?[A-Za-z]?\s+(?:{_NF_STRONG})(?:\s+|(?<=\.)\s*)"
    rf"(?:(?:{CONN}\s+)*[a-zà-ÿ'’\-]+(?:\s+(?:[a-zà-ÿ'’\-]+|{CAP})){{0,3}}|{NAME_STRICT})"
)
P_NF_WEAK = (
    rf"\b\d{{1,5}}(?:\s?(?:bis|ter|quater))?[A-Za-z]?\s+(?:{_NF_WEAK})(?:\s+|(?<=\.)\s*)"
    rf"(?:{CONN}\s+)*{CAP}(?:\s+(?:{CAP}|{CONN})){{0,4}}"
)
# Type first: "Rua da Consolação, 245", "Av. Paulista nº 1000", "ул. Ленина, д. 15", "Calle Mayor 12".
P_TF = rf"\b{TYPE_TF}{AFTER_TYPE}(?:\d{{1,3}}\s+de\s+)?{NAME_STRICT}{SEP}{HOUSE}"
P_TF_LOOSE = rf"\b(?:{_TYPES_TF}){AFTER_TYPE}{NAME_LOOSE}(?:,\s*|\s+{MARK}){HOUSE}"
# Lowercase name: only with a connector ("paseo de gracia 92"); "rua retorna 404" is not an address.
P_TF_LOWER1 = rf"\b(?:{_TYPES_FULL}){AFTER_TYPE}(?:{CONN_LOWER}\s+){{1,2}}[a-zà-ÿ'’\-]{{2,}}(?:,\s*|\s+)(?:{MARK})?{HN}"
# German: glued or separate type word ("Goethestr. 5a", "Mariahilfer Straße 47/3/12", "Am Markt 5").
# Glued form: capitalised stem + lowercase suffix (so "bring 12" or "Bring 12" is not an address).
_DE_GLUED_SUFFIX = r"(?:straße|strasse|str\.?|gasse|allee|platz|weg|damm|ufer)"
P_DE_GLUED = rf"\b(?:{CAP}\s+)?(?-i:[A-ZÄÖÜ])[A-Za-zÀ-ž\-]*{_DE_GLUED_SUFFIX}\s*(?:,\s*|\s+){HOUSE}"
# Separate form: only unambiguous words ("Platz 4" or "Weg 12" are ordinary German).
P_DE_SEPARATE = rf"\b{CAP}\s+(?-i:Straße|Strasse|Str\.|Gasse|Allee)\s*(?:,\s*|\s+){HOUSE}"
P_DE_PREP = (
    rf"\b(?-i:Am|Im|An der|Zum|Zur|Auf dem|Auf der|In der)\s+(?!{_WEEKDAYS_MONTHS}){CAP}(?:\s+{CAP})?\s+{HN}"
)
# Russian, name first: "Невском проспекте 28", "Красный пр-т, 100", "Садовой улице, дом 8".
_RU_TYPES_AFTER = (
    r"(?:проспект[а-я]*|улиц[а-я]*|шоссе|бульвар[а-я]*|набережн[а-я]*|площад[а-я]*|переул[а-я]*|"
    r"пр-т|пр-кт|пр\.|ул\.|пл\.|пер\.|б-р|ш\.)"
)
P_RU_NAMEFIRST = rf"\b(?:{CAP}\s+){{1,2}}{_RU_TYPES_AFTER}\s*(?:,\s*|\s+){HOUSE}"
# Numbered streets (Colombia/Latin America): "Calle 72 #10-34", "Carrera 7 No. 71-21", "Cl 47 No 22A-10".
P_NUMBERED = (
    r"\b(?:Calle|Carrera|Cra\.?|Cl\.?|Cll\.?|Kr\.?|Avenida|Diagonal|Dg\.?|Transversal)\s+\d{1,3}[A-Za-z]?"
    r"(?:\s?(?:bis|sur|norte|este|oeste))?\s*(?:#|No\.?|N[º°])\s*\d{1,3}[A-Za-z]?(?:\s*-\s*\d{1,3})?"
)
# Streets named by a number, with a house marker: "Rua 12, casa nº 34".
P_NUMBERED_NAME = (
    r"\b(?:Rua|Avenida|Av\.?|Travessa|Alameda|Calle|Rue|Strada)\s+\d{1,3}[A-Za-z]?,?\s+"
    r"(?:casa|lote|quadra|n[º°]|nº)\s*\d{1,4}"
)
# Blocks, lots and plots (Brazil, Latin America): "Quadra 5, Conjunto B, Lote 12", "Mz. D Lt. 12".
P_QUADRA = r"\bQuadra\s+\d{1,3}(?:,?\s+(?:Conjunto|Conj\.?|Bloco|Lote|Casa)\s+[A-Z0-9]{1,3})+"
P_BLOCK_LOT = r"\b(?:Mz|Mza|Manzana)\.?\s*[A-Z0-9]{1,3},?\s*(?:Lt|Lote)\.?\s*\d{1,4}"
# Lowercase street + name + "s/n" ("rua tiradentes s/n"): "s/n" (sem número) is a strong signal.
P_TF_LOWER_SN = (
    rf"\b(?:{_TYPES_FULL}){AFTER_TYPE}(?:{CONN_LOWER}\s+)*[a-zà-ÿ'’\-]{{2,}}(?:\s+[a-zà-ÿ'’\-]+)?\s*,?\s*s/n(?!\w)"
)
# French "route/chemin de X 12" in lowercase (normal in French addresses).
P_FR_ROUTE = rf"\b(?:route|rte\.?|chemin)\s+{NAME_STRICT}{SEP}{HOUSE}"

# --- Roads and highways ----------------------------------------------------------------------------
# A road code is 1-3 capitals plus digits ("BR-116", "SS 114", "N1", "M-5", "R61").
_ROAD_CODE = r"(?-i:[A-ZА-Я]{1,3}[-\s]?\d{1,4}[A-Z]?)"
_ROAD_WORD = (
    r"(?:Rodovia|Estrada|Estr\.|Rod\.|Ruta|Carretera|Ctra\.?|Route|Rte\.?|Autoroute|Autostrada|Autobahn|"
    r"Highway|Hwy|Strada|Trasse|Трасса|автодорога)"
)
_ROAD_QUAL = (
    r"(?:\s+(?:Nacional|Estadual|Federal|Provincial|Municipal|Statale|Provinciale|Regionale|"
    r"Départementale|National|Nationale))?"
)
_KM = r"(?:km|kilómetro|quilômetro)\.?\s*\d{1,4}(?:[.,]\d{1,2})?"
# "BR-116 km 302", "Rodovia BR-116 km 220", "estrada nacional N1, km 520", "SS 114 km 77".
P_ROAD_CODE_KM = rf"\b(?:{_ROAD_WORD}{_ROAD_QUAL}\s+)?{_ROAD_CODE}(?:\s+{CAP})?,?\s+{_KM}"
# "Ruta 40 km 1032", "Carretera de Valencia km 7,5", "Ruta Nacional 3, km 12".
P_ROAD_WORD_KM = rf"\b{_ROAD_WORD}{_ROAD_QUAL}\s+(?:\d{{1,4}}[A-Z]?|{NAME_STRICT}),?\s*{_KM}"
# Russian: "Трасса М-5 Урал, 1022 км", "Ленинградское шоссе 25 км".
P_RU_KM = (
    rf"\b(?:{CAP}\s+)?(?:трасса|автодорога|шоссе|тракт)\s+(?:(?-i:[A-ZА-Я]{{1,2}})-?\d{{1,3}}\s*)?"
    rf"(?:{CAP}\s*)?,?\s*\d{{1,4}}\s*км"
)

def _horizontal_ws(pattern: str) -> str:
    """Make every ``\\s`` match only spaces, tabs and no-break spaces, never a line break.

    Text extracted from HTML puts paragraphs on separate lines; an address must not be glued to the
    previous paragraph ("Pradleves\\n\\nHauptstr. 5").
    """
    out: list[str] = []
    in_class = False
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            nxt = pattern[i + 1]
            if nxt == "s":
                out.append(" \\t\\u00a0" if in_class else "[ \\t\\u00a0]")
            else:
                out.append(ch + nxt)
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        out.append(ch)
        i += 1
    return "".join(out)


_ALL = (
    P_NUMBERED,
    P_NUMBERED_NAME,
    P_QUADRA,
    P_BLOCK_LOT,
    P_TF_LOWER_SN,
    P_FR_ROUTE,
    P_ROAD_CODE_KM,
    P_ROAD_WORD_KM,
    P_RU_KM,
    P_TF,
    P_TF_LOOSE,
    P_TF_LOWER1,
    P_NF_STRONG,
    P_NF_WEAK,
    P_EN,
    P_EN_ROUTE,
    P_DE_GLUED,
    P_DE_SEPARATE,
    P_DE_PREP,
    P_RU_NAMEFIRST,
)
STREET_ADDRESS_REGEX = re.compile(_horizontal_ws("|".join(f"(?:{p})" for p in _ALL)), re.IGNORECASE)

# --- Postal codes ----------------------------------------------------------------------------------
# Only formats that are structurally distinctive, or a 4/5/6-digit code written as ", 75002 Paris".
POSTAL_CODE_REGEX = re.compile(
    r"\b(?:CEP\s*:?\s*)?\d{5}-\d{3}\b|"  # Brazil
    r"\b\d{4}-\d{3}\b|"  # Portugal
    r"(?<!\)\s)(?<!\)\b)\b\d{5}-\d{4}\b|"  # US ZIP+4
    r"(?:ZIP|Postal(?:\s+Code)?|Postcode|PLZ|CP|C\.P\.|CAP|Index|индекс)\s*[:#]?\s*\b\d{4,6}\b|"
    r"\b[A-Z]{1,2}\d[A-Z\d]?\s+\d[A-Z]{2}\b|"  # UK
    r"\b[A-CEGHJ-NPR-TV-Z]\d[A-CEGHJ-NPR-TV-Z]\s+\d[A-CEGHJ-NPR-TV-Z]\d\b|"  # Canada
    r"\b\d{4}\s?[A-Z]{2}\b(?=\s+[A-Z][a-z])|"  # Netherlands
    r"\b(?:D|F|CH|A|B|L|I|E)-\d{4,5}\b|"  # country-prefixed
    r"(?<=,\s)\d{5}(?=\s+[A-ZÀ-Ý][a-zà-ÿ])|"  # ", 75002 Paris"
    r"(?<=,\s)(?!(?:19|20)\d{2}\b)\d{4}(?=\s+[A-ZÀ-Ý][a-zà-ÿ])|"  # ", 8001 Zürich"
    r"(?<=,\s)\d{6}(?=\s*(?:,|$|\n))",  # Russia
    re.IGNORECASE,
)
