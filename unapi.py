#!/usr/bin/env python3
"""UnAPI: toglie chiavi, token e dati sensibili dal codice e poi li rimette.

PULIRE
  unapi                        la cartella corrente, sul posto; i segreti vanno in ~/.local/share/unapi
  unapi app.py                 un solo file (o una sola cartella)
  unapi -                      un pezzo di codice da stdin:  cat pezzo.js | unapi -
  unapi extract progetto/      senza toccare l'originale: crea progetto_clean/ e progetto_secrets.txt

CONTROLLARE
  unapi --check                elenca file, riga e tipo dei segreti senza modificare niente ne' mostrarli
                               esce con 1 se ne trova, 0 se e' pulito; vale anche con un file o con -

SCEGLIERE COSA TOGLIERE
  unapi --select               mostra l'elenco e chiede cosa lasciare nel codice; senza, toglie tutto
                               vale anche con un file e con extract

PAROLE SCELTE DA TE
  unapi --spec "Mario Rossi/ acme/progetto-x"
                               nasconde anche queste parole, separate da /
                               gli spazi contano: "/ acme/" trova acme solo se ha uno spazio davanti
                               maiuscole e minuscole sono uguali; per cercare una barra scrivi \\/
  unapi --spec                 le chiede a schermo, senza bisogno di virgolette
  unapi app.py --spec "acme"   il file va prima di --spec; vale anche con extract
  unapi --spec -s "acme/ Mario"
                               le salva: da li' in poi ogni unapi le nasconde, in qualsiasi cartella
  unapi --spec -s              mostra quelle salvate e ne chiede altre

RIMETTERE
  apialize                     tutta la cartella corrente; se torna tutto, cancella per sempre il file dei segreti
  apialize app.py              un solo file
  apialize -                   un pezzo di codice da stdin
  apialize progetto_clean/ progetto_secrets.txt
                               con un file dei segreti a tua scelta

ALTRO
  unapi --help                 questo elenco
  python3 unapi.py install     installa o aggiorna i due comandi in ~/.local/bin

Il file dei segreti contiene le chiavi in chiaro: non condividerlo e non cancellarlo prima di apialize.
"""
import argparse
import codecs
import functools
import hashlib
import ipaddress
import itertools
import json
import math
import mimetypes
import multiprocessing
import os
import random
import re
import secrets
import shutil
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

STORE = ".local/share/unapi"
LISTING = "unapi_secrets.txt"  # dove stavano i segreti fino a dicembre 2026: si legge ancora e si sposta in STORE
HEADER = "# placeholder\tvalore\triga\tfunzione\tfile\ttipo\n"
SAVED = ".config/unapi/parole.txt"
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__"}
BUILD_DIRS = {"build", "dist", "target", "coverage", "Pods", ".dart_tool", ".gradle", ".next", ".nuxt", ".expo", ".astro", ".svelte-kit", ".turbo"}
# Voci di --select. Un tipo che non compare qui viene tolto sempre.
CATEGORIES = [
    ("password e segreti", {"SECRET", "URL_PASSWORD", "URL_USER", "AUTH_HEADER", "SESSION", "PASSWORD_HASH"}),
    ("chiavi API e token di servizi", {
        "AWS_KEY", "AZURE_SECRET", "GITHUB_TOKEN", "GITLAB_TOKEN", "AI_API_KEY", "STRIPE_KEY", "GOOGLE_KEY", "SLACK_TOKEN", "WEBHOOK", "DISCORD_TOKEN",
        "TELEGRAM_TOKEN", "FACEBOOK_TOKEN", "TWILIO_KEY", "SENDGRID_KEY", "SERVICE_TOKEN", "JWT", "SIGNED_URL"}),
    ("chiavi crittografiche, certificati e wallet", {"PRIVATE_KEY", "PEM", "SSH_KEY", "CRYPTO_KEY", "WALLET", "BYTES"}),
    ("stringhe casuali che sembrano token", {"RANDOM_STRING"}),
    ("ID di account e servizi", {"SERVICE_ID", "CLOUD_ACCOUNT"}),
    ("email", {"EMAIL"}),
    ("telefoni", {"TELEFONO"}),
    ("persone e documenti", {"PERSONALE", "GPS", "CODICE_FISCALE", "PARTITA_IVA", "SSN"}),
    ("carte di credito e IBAN", {"CARTA", "IBAN"}),
    ("colonne sensibili dei CSV, password comprese", {"CSV"}),
    ("nome utente nei percorsi (/home/mario/)", {"USERNAME"}),
    ("IP, MAC e nomi di server", {"IP", "MAC", "INTERNAL_HOST", "CLOUD_HOST"}),
    ("cartelle di build (build, dist, Pods...): lasciarle fa risparmiare tempo", {"BUILD"}),
]
# In questi file `password = x` senza virgolette e' una variabile, in tutti gli altri e' un valore.
CODE_EXT = set(
    ".py .pyi .js .mjs .cjs .jsx .ts .tsx .vue .svelte .java .kt .kts .groovy .gradle .scala .c .h .cc .cpp .hpp"
    " .cs .vb .go .rs .rb .php .swift .m .mm .dart .lua .pl .pm .r .jl .ex .exs .erl .clj .hs .sh .bash .zsh .fish"
    " .ps1 .bat .sql .html .htm .css .scss .less .xml .json .ipynb .tf .proto .graphql".split()
)
PLACEHOLDER = re.compile(r"__UNAPI_[0-9a-f]{6}_\d+__")

# Nomi di variabili/campi che contengono un segreto; il suffisso evita token_url, secretName, ecc.
NAME = (
    r"(?=[a-fhj-pstwxп密])(?P<n>(?:(?:api[ _-]?key|secret|token|passw(?:or)?d|pwd|passphrase|mnemonic|seed[_-]?phrase|credentials?"
    r"|(?:private|access|auth|encryption|signing|master|account|service|license|session|client|app|shared|storage"
    r"|function|consumer|subscription|deploy|security|crypto|hmac|jwt|ssh)[ _-]?key"
    r"|connection[_-]?string|webhook(?:[_-]?url)?|dsn|bearer|cookie"
    r"|session[_-]?id|phpsessid|jsessionid|csrf|xsrf|nonce|(?:access|security|pass|recovery|backup)[ _-]?code"
    r"|passwort|kennwort|wachtwoord|l[öo]senord|contrase[nñ]a|senha|mot[ _-]?de[ _-]?passe|пароль|密码"
    r"|parola[_-]?chiave|segret[oi]|credenziali|chiave[_-]?(?:api|segreta|privata))"
    r"|(?<![A-Za-z])(?:pass|pw|pin|auth|pat|otp|cv[vc2]|psk|salt)|(?-i:Pass|Pin|Salt))"
    r"(?:[_-]?(?:key|base|value|data|prod(?:uction)?|dev|test|live|staging|default|old|new|string|str|hash|salt"
    r"|b64|base64|hex|pem|bytes|root|admin|user|\d+))*s?)"
)
# \\? : virgolette con escape, cioe' codice dentro stringhe JSON (notebook .ipynb)
QUOTED = r"(?P<q>\"\"\"|'''|\\?[\"'`])(?P<v>(?:(?!(?P=q))(?:\\.|[^\\\r\n]))+)(?P=q)"
BARE = r"(?P<v>[^\s\"'\[{]\S*(?:[ \t]+(?!#)\S+)*)"  # fino a fine riga o a un commento
ASSIGN = r"\s*(?::\s*[\w.<>\[\]|?&]{1,40}\s*(?==))?(?:=>|:=|=|:)\s*"
WORD = r"(?P<v>[^\s\"'`]+)"

# Token riconoscibili dalla forma, qualunque sia il nome della variabile.
TOKENS = [
    ("PRIVATE_KEY", r"-----BEGIN[A-Z0-9 _-]{0,100}PRIVATE KEY(?: BLOCK)?-----(?:(?:(?!-----BEGIN)[\s\S])*?KEY(?: BLOCK)?-----|(?:\\[nr]|[\sA-Za-z0-9+/=])*)"),
    ("PEM", r"-----BEGIN (?P<pem>[A-Z0-9 ]{3,40})-----(?:(?!-----BEGIN)[\s\S])*?-----END (?P=pem)-----"),
    ("PRIVATE_KEY", r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}"),
    ("AWS_KEY", r"\b(?:(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|A3T[A-Z0-9])[0-9A-Z]{16}\b|ABSK[A-Za-z0-9+/]{109,269}=*|da2-[a-z0-9]{26}|(?:amzn\.)?mws\.[0-9a-f-]{36})"),
    ("AZURE_SECRET", r"(?<![\w~.])[\w~.]{3}\dQ~[\w~.-]{31,34}"),
    ("GITHUB_TOKEN", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{50,})"),
    ("GITLAB_TOKEN", r"\b(?:gl(?:pat|dt|ft|rt|ptt|soat|cbt|oas|imt|agent|ffct)-[\w.-]{20,}|GR1348941[\w-]{20})"),
    ("AI_API_KEY", r"\b(?:sk-(?=[\w-]*\d)[\w-]{20,}|gsk_[A-Za-z0-9]{30,}|xai-[A-Za-z0-9]{30,}|pplx-[A-Za-z0-9]{30,}|(?:hf|api_org)_[A-Za-z0-9]{30,}|r8_[A-Za-z0-9]{30,}"
                   r"|sk_[0-9a-f]{40,}|csk-[a-z0-9]{40,}|fw_[A-Za-z0-9]{20,}|tvly-[\w-]{20,}|pcsk_\w{30,}|lsv2_\w{30,}|fc-[0-9a-f]{32}|wandb_v1_\w{30,})"),
    ("STRIPE_KEY", r"\b(?:(?:sk|rk|pk)_(?:live|test|prod)_[A-Za-z0-9]{10,}|[a-z]{2,12}_(?:live|test|prod)_(?=[A-Za-z]*\d)[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9+/=]{24,})"),
    ("GOOGLE_KEY", r"\b(?:AIza[\w-]{35}|GOCSPX-[\w-]{20,}|ya29\.[\w-]{20,}|AQ\.Ab[\w-]{30,}|AAAA[\w-]{7}:[\w-]{100,}|\d{6,}-\w{32}\.apps\.googleusercontent\.com)"),
    ("SLACK_TOKEN", r"\b(?:(?:xox[a-z][-.]|xapp-)(?=[\w.-]*\d)[\w.-]{7,})"),
    ("WEBHOOK", r"(?:https?://|\b)(?:hooks\.slack\.com/(?:services|workflows|triggers)|(?:\w+\.)?discord(?:app)?\.com/api/webhooks|\w+\.webhook\.office\.com/webhookb2|outlook\.office\.com/webhook|(?:www\.)?hooks\.zapier\.com/hooks/catch)/[\w/@+-]+"),
    ("DISCORD_TOKEN", r"\b[MNO][\w-]{23,25}\.[\w-]{6}\.[\w-]{27,}"),
    ("TELEGRAM_TOKEN", r"\b(?:\d{8,10}:[\w-]{35}|\d{5,16}:A[\w-]{34})(?![\w-])"),
    ("FACEBOOK_TOKEN", r"\b(?:EAA(?:[A-Z][A-Za-z0-9]{90,}|CEdEose0cBA\w+)|\d{15,16}[|%][\w-]{27,40})"),
    ("TWILIO_KEY", r"\b(?:AC|SK)[0-9a-fA-F]{32}\b"),
    ("SENDGRID_KEY", r"\bSG\.(?:[\w-]{15,}\.[\w-]{30,}|[\w=.-]{66})"),
    ("SERVICE_TOKEN", r"\b(?:npm_[A-Za-z0-9]{36}|pypi-[\w-]{50,}|rubygems_[0-9a-f]{48}|shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}"
                      r"|do[opr]_v1_[0-9a-f]{64}|lin_api_\w{30,}|ntn_\w{30,}|sbp_\w{30,}|sb_secret_[\w-]{20,}|hv[sb]\.[\w-]{20,}"
                      r"|dapi[0-9a-f]{32}|dckr_[po]at_[\w-]{20,}|pscale_(?:tkn|pw|oauth)_[\w=.-]{32,}|PMAK-[0-9a-f]{24}-[0-9a-f]{34}"
                      r"|glsa_\w{41}|glc_[A-Za-z0-9+/]{32,}|sntr(?:yu_[0-9a-f]{64}|ys_[\w+/=]{40,})|xkeysib-[0-9a-f]{64}-\w{16}"
                      r"|dp\.pt\.\w{43}|dt0[a-zA-Z]\d\d\.\w{24}\.\w{64}|pul-[0-9a-f]{40}|pnu_\w{36}|HRKU-[\w-]{60}|fm[12]\w?_[\w+/=]{100,}"
                      r"|sq0(?:atp|csp)-[\w-]{22,}|EAAA[\w+=-]{22,}|FLWSECK(?:_TEST)?-\w{12,}|LTAI\w{12,}|AKC[A-Za-z0-9]{10,}|sha256~[\w-]{43}"
                      r"|\w{14}\.atlasv1\.[\w=-]{60,}|pat\w{14}\.[0-9a-f]{64}|shippo_(?:live|test)_\w{40}|sgp_\w{40,}|ops_eyJ[\w+/=]{100,}"
                      r"|A3-[A-Z0-9]{6}-[A-Z0-9-]{27,}|API-[A-Z0-9]{26}|EZ[AT]K\w{54}|v1\.0-[0-9a-f]{24}-[0-9a-f]{146}|tk-us-[\w-]{48}"
                      r"|p8e-\w{32}|(?:sc|ext|scauth|authress)_\w{5,30}\.\w{4,6}\.acc[_-][\w-]{10,32}\.[\w+/=-]{30,}|duffel_(?:test|live)_[\w=-]{43}"
                      r"|fio-u-[\w=-]{64}|[ps]at\.[\w-]{22}\.\w{24}\.\w{20}|s-s4t2(?:ud|af)-[0-9a-f]{64}|rdme_\w{70}|sm_[aps]at_\w{16}|tfp_[\w=.-]{59}"
                      r"|s\.(?=[a-zA-Z]*\d)[A-Za-z0-9]{24}\b|t1\.[\w-]+\.[\w-]{80,}=*|(?:live|test)_(?:pub_)?[0-9a-f]{31,35}\b|live_[\w=-]{40}|(?:pub)?key-[0-9a-f]{32}"
                      r"|[ps]k\.(?=[\w.-]*\d)[\w-]{20,}[\w.-]*|access-(?:sandbox|development|production)-[0-9a-f-]{36}|sl\.[\w=-]{100,}|dnkey-[\w=-]{26}-[\w=-]{52}"
                      r"|[0-9a-f]{32}-us\d{1,2}\b|re_\w{8,}_\w{20,}|tskey-\w+-[\w-]{10,}|nfp_\w{30,}|rnd_\w{20,}|figd_[\w-]{30,}|AT(?:ATT3|CTT3|BB)[\w=-]{28,}"
                      r"|CCIPAT_\w{20,}|bk[a-z]{2}_[0-9a-f]{40}|NR(?:AK|JS|II)-[\w-]{19,}|rzp_(?:live|test)_\w{14}|CFPAT-[\w-]{40,}|napi_\w{40,}|sq[pua]_[0-9a-f]{40}"
                      r"|dp\.(?:st|ct|sa|scim|audit)\.[\w.-]{40,}|fo1_[\w-]{43}|ico-[A-Za-z0-9]{32}|eyJrIjoi[\w+/=]{40,}|\w{6}_\w{29}_mmk|AQVN[\w-]{35,}|aio_\w{28}|api_\w{20,}\.\w{20,}"
                      r"|access_token\$(?:production|sandbox)\$\w+\$\w+)"),
    ("JWT", r"\b(?:eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*|ey[\w-]{17,}\.ey[\w/\\-]{17,}\.[\w/\\=-]*|ZXlK[\w+/=-]{25,})"),
    ("PASSWORD_HASH", r"(?:\$2[abxy]?\$\d\d\$[./A-Za-z0-9]{40,}|\$(?:1|5|6|7|y|apr1)\$[^\s:\"'$]{1,40}(?:\$[^\s:\"'$]{1,40}){0,2}\$[^\s:\"'$]{16,}"
                      r"|\$argon2\w{1,2}\$[^\s\"'`:]{20,}|\$scrypt\$[^\s\"'`:]{20,}|\bpbkdf2_sha\d+\$\d+\$[^\s\"'`]{20,}|\{S?SHA\d*\}[\w+/=]{20,})"),
    ("CRYPTO_KEY", r"\b(?:[xyztuv]prv[1-9A-HJ-NP-Za-km-z]{100,}|0x[0-9a-fA-F]{64}\b)"),
    ("WALLET", r"\b(?:0x[0-9a-fA-F]{40}|bc1[a-z0-9]{38,59})\b"),
    ("SSN", r"(?<![\w-])(?!000|666|9)\d{3}-(?!00)\d\d-(?!0000)\d{4}(?![\w-])"),
    ("MAC", r"(?i)(?<![\w:-])(?!(?:00[:-]){5}|(?:ff[:-]){5})[0-9a-f]{2}(?:([:-])[0-9a-f]{2})(?:\1[0-9a-f]{2}){4}(?![\w:-])"),
    ("SERVICE_TOKEN", r"(?<![\w:-])(?=[0-9:]*[a-f])(?=[a-f:]*\d)[0-9a-f]{8}:[0-9a-f]{8}(?![\w:-])"),
    ("CODICE_FISCALE", r"(?i)\b[A-Z]{6}\d{2}[A-EHLMPRST]\d{2}[A-Z]\d{3}[A-Z]\b"),
]
# Segreti riconoscibili dal contesto: il gruppo "v" e' il valore.
CONTEXT = [
    ("URL_PASSWORD", r"\b[a-z][a-z0-9+.-]{1,30}://[^\s:/@\"'`]{0,200}:(?!\d{1,5}/)(?P<v>[^\s/\"'`<>]{1,200}|[^\s@\"'`<>]{1,200})@"),
    ("URL_USER", r"\b[a-z][a-z0-9+.-]{1,30}://(?P<v>[^\s:/@\"'`<>]{8,200})(?::[^\s/@\"'`<>]{0,200})?@"),
    ("AUTH_HEADER", r"(?i)\bauthorization\\?[\"']?\s*[:=,]\s*(?:\\?[\"'`])?(?:basic|bearer|token)\s+(?P<v>[^\s\"'`\\]{6,})"),
    ("AUTH_HEADER", r"(?i)\bbearer\s+(?P<v>(?=[^\s\"'`]*\d)[\w.~+/=-]{12,})"),
    # getenv("NOME", "valore"), define('NOME', 'valore')
    ("SECRET", rf"(?i)(?:env|get|set|header|append|put|add|define)\w{{0,30}}\(\s*\\?[\"'][\w.-]{{0,40}}?{NAME}\\?[\"']\s*,\s*{QUOTED}"),
    ("SECRET", rf"(?i)\b(?:set|with)\w{{0,30}}?{NAME}\(\s*{QUOTED}"),
    ("SECRET", rf"(?i)=\"[\w.:-]{{0,40}}?{NAME}\"[^<>]{{0,100}}>\s*<value>\s*(?P<v>[^<\s]+)\s*</"),
    # stringhe di connessione e query string: ;Password=x;  ?api_key=x
    ("SECRET", rf"(?i)[;?&]\s*[\w-]{{0,40}}?{NAME}=(?P<v>[^\s;&\"'`(){{}}<>$]+)"),
    ("SIGNED_URL", r"(?i)[?&](?:sig|signature|x-(?:amz|goog)-(?:signature|credential)|key|code)=(?P<v>[\w%.~+/=-]{8,})"),
    ("SESSION", r"(?i)\b\w{0,20}(?:session|sessid|csrftoken)\w{0,10}=(?P<v>[\w%.-]{16,})"),
    ("SSH_KEY", r"\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S{1,40})\s+(?P<v>AAAA[\w+/=]{20,}(?:[ \t]+[^\s\"'`]+)?)"),
    ("PRIVATE_KEY", r"\bPrivate-Lines: \d+\r?\n(?P<v>[\w+/=\r\n]+)(?=\r?\nPrivate-MAC)"),
    ("BYTES", r"(?:Uint8Array(?:\.from)?\(|\bbytes\(|\bbytearray\(|\A)\s*\[(?P<v>\s*(?:(?:0x)?[0-9a-fA-F]{1,3}\s*,\s*){15,}(?:0x)?[0-9a-fA-F]{1,3})\s*,?\s*\]"),
    ("CLOUD_ACCOUNT", r"\barn:aws[\w-]*:[\w-]*:[\w-]*:(?P<v>\d{12}):"),
    ("CLOUD_ACCOUNT", r"\b(?P<v>\d{12})\.dkr\.ecr\."),
    ("USERNAME", r"(?:(?<![\w.])/home/|(?<![\w.])/Users/|\b[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/))(?!(?:user|username|name|runner|ubuntu|node|app|vagrant|pi|root|public|shared|default|circleci|linuxbrew|me|you|ec2-user)\b)(?P<v>[\w.-]{2,40})(?=[/\\\"'`\s])"),
    ("INTERNAL_HOST", r"://(?:[^\s/@\"'`]{1,200}@)?(?!host\.docker|metadata\.google|[\w.-]{1,200}\.svc\b)(?P<v>[\w.-]{1,200}\.(?:internal|corp|intranet|lan|local|localdomain))(?![\w.-])"),
    ("CLOUD_HOST", r"(?<![\w.-])(?P<v>[A-Za-z0-9][\w.-]{1,200})\.(?:(?:s3[\w.-]{0,30}|rds|cache|elb|execute-api\.[\w-]+|[\w-]+\.(?:rds|cache|elb|es|redshift)|(?:rds|cache|elb|es|redshift)\.[\w-]+)\.amazonaws\.com"
                   r"|(?:database|redis\.cache|blob\.core|queue\.core|table\.core|servicebus|documents|vault)\.(?:windows|azure)\.(?:net|com)"
                   r"|mongodb\.net|supabase\.co|firebaseio\.com|firebaseapp\.com|cloudfunctions\.net|run\.app|neon\.tech|upstash\.io|jfrog\.io|snowflakecomputing\.com|my\.salesforce\.com)\b"),
    ("CLOUD_HOST", r"\b(?:s3[an]?|gs)://(?P<v>[a-z0-9][\w.-]{2,62})"),
    ("GPS", r"(?i)(?<![a-z])(?:lat|latitude|latitudine|lng|lon|long|longitude|longitudine)[\"']?\s*[:=]\s*[\"']?(?P<v>-?\d{1,3}\.\d{4,})"),
    ("PARTITA_IVA", r"(?i)\bp(?:artita)?\.?[ _]?iva\b[^\w\r\n]{0,5}(?:IT)?(?P<v>\d{11})\b"),
    # riga di comando, Dockerfile, .netrc, SQL, PowerShell
    ("SECRET", rf"(?i)(?<![\w-])--[\w-]{{0,40}}?{NAME}[ \t=]+(?P<v>[^\s\"'`-][^\s\"'`]*)"),
    ("SECRET", rf"(?i)(?<![\w-])--[\w-]{{0,40}}?{NAME}[ \t=]+{QUOTED}"),
    ("SECRET", rf"(?m)^[ \t]*(?:ENV|ARG)[ \t]+\w{{0,60}}?(?i:{NAME})[ \t]+{BARE}"),
    ("SECRET", rf"(?i)\bcurl\b[\s\S]{{0,300}}?\s(?:-u|--user)[ \t=]*[\"']?[^\s:\"']+:{WORD}"),
    ("SECRET", rf"(?i)\bsshpass\s+-p\s*[\"']?{WORD}"),
    ("SECRET", rf"\bmysql\w*\b[^\r\n]{{0,300}}?\s-p[\"']?{WORD}"),
    ("SECRET", rf"(?i)\blogin\s+\S{{1,200}}\s+password\s+{WORD}"),
    ("SECRET", rf"(?i)\bidentified\s+by\s+{QUOTED}"),
    ("SECRET", rf"(?i)\bConvertTo-SecureString\s+(?:-String\s+)?{QUOTED}"),
    # auth=("utente", "valore"), HTTPBasicAuth("utente", "valore"), new Credentials("utente", "valore")
    ("SECRET", rf"(?i)(?:auth|credentials?)\w{{0,20}}\s*[=(:]\s*\(?\s*[\"'][^\"'\r\n]{{1,200}}[\"']\s*,\s*{QUOTED}"),
    # login("utente", "valore"), mysqli_connect("host", "utente", "valore")
    ("SECRET", rf"(?i)\b(?:login|log_in|sign_?in|authenticate)\(\s*[\"'][^\"'\r\n]{{1,200}}[\"']\s*,\s*{QUOTED}"),
    ("SECRET", rf"(?i)(?:connect|mysqli|getConnection|PDO)\((?:\s*[\"'][^\"'\r\n]{{1,200}}[\"']\s*,){{2}}\s*{QUOTED}"),
    ("SECRET", rf"\bBUNDLE_\w+__\w+[\"']?\s*[:=]\s*[\"']?{WORD}"),  # credenziali Bundler
    ("SECRET", rf"(?i)\br[ow]community\s+{WORD}"),
    ("TELEFONO", r"(?i)(?:phone|telefono|cellulare|mobile|\btel)(?:[_-]?(?:number|numero|no))?\\?[\"']?\s*[:=]\s*\\?[\"']?(?P<v>\+?\d[\d ()/.-]{6,18}\d)(?!\w)"),
]
# Cio' che puo' seguire un NAME. Si provano solo dove NAME compare: una scansione per tutte.
END = r"\\?[\"'`]?\**"  # anche **Password**: del Markdown
AFTER_NAME = [
    # nome = "valore", nome: tipo = "valore", d["nome"] = "valore", nome == "valore", <nome attr="valore">
    rf"{END}\]?(?:\[\w*\])?\s*(?::\s*[\w.<>\[\]|?&]{{1,40}}\s*(?==))?(?:=>|:=|[!=]==?|=|:)\s*\(?\s*[bfru@]{{0,2}}{QUOTED}",
    # nome = altro or "valore", altro || "valore", cond ? "valore"
    rf"{END}\]?\s*(?:=>|:=|=|:)[^\r\n;]{{1,100}}?(?:\bor\b|\belse\b|\|\||\?\?|\?:?)\s*{QUOTED}",
    # PASSWORD 'valore', #define PASSWORD "valore"; in minuscolo solo con una cifra, o "pass 'x' to..." fa rumore
    rf"[ \t]+(?:(?-i:(?<=[A-Z]))|(?=[^\r\n]{{0,200}}\d)){QUOTED}",
    rf"\s+by\s+lazy\s*\{{\s*{QUOTED}",
    rf"{END}\s*value={QUOTED}",
    r"[\"']\s*\{[^{}]{0,500}?\bdefault\s*=\s*" + QUOTED,  # Terraform
    r">\s*(?P<v>[^<\s]{1,1000})\s*</",
    r":[ \t]*(?P<v>[^\s\"'`\\]{1,1000})\\?[\"'`]",  # "X-Api-Key: valore"
    r"(?<!token)\\?[\"']\s*:\s*(?P<v>\d{4,})",
    rf"{END}\]?{ASSIGN}[bfru]{{0,2}}(?P<q>\"\"\"|'''|`)(?P<v>[^\"'`]{{1,5000}}?)(?P=q)",  # valore su piu' righe
    r"\s+(?:è|e'|is)\s+(?P<v>(?=\S*\d)[^\s\"'`]+)",
]
CONFIG_AFTER_NAME = [
    rf"{END}[ \t]*[=:]\**[ \t]*{BARE}",
    r"[ \t]+(?P<v>(?=\S{0,200}\d)[^\s\"'`|]{6,})[ \t]*\r?$",  # AWS_SESSION_TOKEN valore
    r"[ \t]*\|[ \t]*`?(?P<v>(?=[^\s|]{0,200}\d)[^\s|`]{4,})`?[ \t]*\|",  # tabella Markdown
    rf"{END}:[ \t]*[|>][+-]?[ \t]*\r?\n(?P<i>[ \t]+)(?P<v>\S[^\r\n]*(?:\r?\n(?P=i)[^\r\n]*)*)",
]
COLLECTION = r"\s*(?::\s*[\w.<>\[\]|]{1,40}\s*(?==))?(?:=>|=|:)\s*(?P<body>\[[^\[\]]{1,2000}\]|\{[^{}]{1,2000}\})"

# "a" + "b", oppure stringhe affiancate su righe diverse: il segreto continua
CONTINUED = rf"(?:\s*[+.&]\s*(?:\\?\r?\n\s*)?|[ \t]*\\?\r?\n[ \t]*)[bfru]{{0,2}}{QUOTED}(?!\s*[:=])"

# Nomi che da soli non bastano: conta solo un valore che sembra un token o un ID.
VENDORS = (
    "adafruit|adobe|airtable|algolia|alibaba|amplitude|anthropic|asana|atlassian|auth0|azure|beamer|bitbucket|bittrex|bugsnag|circleci|clerk"
    "|cloudflare|cloudinary|codecov|coinbase|confluent|contentful|datadog|deepl|discord|docusign|drone_?ci|dropbox|elastic|etsy|facebook|fastly"
    "|figma|finicity|finnhub|firebase|flickr|freshbooks|github|gitlab|gitter|gocardless|google|grafana|heroku|hubspot|infura|instagram|intercom"
    "|jfrog|jira|kraken|kucoin|launchdarkly|linear|linkedin|lob|looker|mailchimp|mailgun|mapbox|mattermost|messagebird|mistral|mixpanel|netlify"
    "|new_?relic|notion|nytimes|okta|onesignal|openai|openweather|pagerduty|paypal|pinecone|plaid|postmark|privateai|pusher|rapidapi|razorpay"
    "|recaptcha|segment|sendbird|sendgrid|sentry|shopify|slack|snyk|sonar|spotify|squarespace|stripe|sumo|supabase|telegr|travis|trello|twilio"
    "|twitch|twitter|typeform|vercel|yandex|youtube|zendesk|zoom"
)
WEAK_NAME = (
    rf"(?i)(?P<n>(?:{VENDORS})[\w-]{{0,40}}|key(?:[_-]?\d+)?"
    r"|(?:tenant|subscription|client|account|app|application|org|organi[sz]ation|customer|installation|workspace|directory|key|project)[_-]?id"
    r"|(?<![A-Za-z])(?:access|auth|api|creds?|sid))"
)
PII_NAME = (
    r"(?i)(?P<n>(?<![A-Za-z0-9])(?:ssn|vat|cf|dob|pec|iban|bban|nino)|social[ _-]?security|codice[ _-]?fiscale|partita[ _-]?iva|tax[ _-]?(?:id|code)|passport|passaporto"
    r"|carta[ _-]?(?:di[ _-]?|d[ _-]?)?identit[aà]|identity[ _-]?card|id[ _-]?card|driv(?:er|ing)s?[ _-]?licen[sc]e|patente|targa|license[ _-]?plate"
    r"|birth[ _-]?(?:date|day)|date[ _-]?of[ _-]?birth|(?:data[ _-]?(?:di[ _-]?)?)nascita|card[ _-]?(?:number|no)|numero[ _-]?carta|account[ _-]?number|routing[ _-]?number"
    r"|address|indirizzo|street|residenza"
    r"|(?:first|last|full|family|given)[ _-]?name|surname|cognome|nome[ _-]?completo|intestatario|card[ _-]?holder"
    r"|user(?:[ _-]?name)?|db[ _-]?user|nome[ _-]?utente)(?:[ _-]?(?:number|numero|no|num|id|code|line\d?|\d))?"
)
# Colonne di un CSV da coprire per intero.
COLUMN = re.compile("(?i)" + NAME + r"|" + PII_NAME.replace("(?i)", "").replace("?P<n>", "?:")
                    + r"|^(?:nome|name|via|citt[aà]|city|e?-?mail|phone|telefono|cell\w*|mobile|zip|cap|user|login)$")
CELL = re.compile(r'"(?P<a>(?:[^"]|"")*)"|(?P<b>[^,;\t\r\n"]*)')

compiled = lambda rules: [re.compile("(?im)" + NAME + r) for r in rules]
TOKENS = [(k, re.compile(p)) for k, p in TOKENS]
CONTEXT = [(k, re.compile(p)) for k, p in CONTEXT]
AFTER_NAME, CONFIG_AFTER_NAME = compiled(AFTER_NAME), compiled(CONFIG_AFTER_NAME)
COLLECTION, = compiled([COLLECTION])
# NOME=valore a inizio riga vale come .env anche nel codice (script shell, Dockerfile, docker-compose)
ENV_LINE, = compiled([rf"={BARE}"])
ENV_PREFIX = re.compile(r"[ \t]*(?:(?:export|ENV|ARG|-)[ \t]+)?[A-Z0-9_]*")
NAME = re.compile("(?i)" + NAME)
CONTINUED = re.compile(CONTINUED)
WEAK_NAME, PII_NAME = re.compile(WEAK_NAME + "$"), re.compile(PII_NAME + "$")
CLOUD_DOMAIN = re.compile(r"amazonaws\.com|\.windows\.|\.azure\.|mongodb\.net|supabase\.co|firebase|cloudfunctions|run\.app|neon\.tech|upstash|jfrog|snowflake|salesforce|s3[an]?://|gs://")
NOT_TOKEN_NAME = re.compile(r"(?i)(?:model|version|engine|region|url|uri|host|endpoint|path|image|tag|plan|file|dir|class|type|name)s?$")
ASSIGNED = re.compile(r"(?<![\w-])(?P<n>[\w.-]{2,80})" + END + r"\]?" + ASSIGN + "[bfru]{0,2}" + QUOTED)
ASSIGNED_BARE = re.compile(r"(?<![\w-])(?P<n>[\w.-]{2,80}(?: [\w-]{1,40}){0,3})" + END + r"[ \t]*[=:]\**[ \t]*")
BARE = re.compile(BARE)
QUOTED = re.compile(QUOTED)
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@(?!\d+\.\d)(?:[\w-]+\.)+(?!(?:png|jpe?g|gif|svg|webp|css|js)\b)[A-Za-z]{2,}\b")
CARD = re.compile(r"\b(?:(?:[45]\d{3}|6(?:011|5\d\d)|2[2-7]\d\d)([ -]?)\d{4}\1\d{4}\1\d{4}|3[47]\d\d[ -]?\d{6}[ -]?\d{5})\b")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,3})?)\b")
PHONE = re.compile(r"(?<![^\s\"'`:>(,;=])\+[1-9]\d{0,2}[ .-]?\(?\d{2,4}\)?(?:[ .-]?\d{2,4}){2,4}(?![\w.])")
IPV4 = re.compile(r"(?<![\w.])(?<![A-Za-z]/)\d{1,3}(?:\.\d{1,3}){3}(?![\w]|\.\d)")
PHONE_LOCAL = re.compile(r"(?<![\w.+-])(?:3\d\d[ .-]\d{3}[ .-]?\d{3,4}|\(\d{3}\) ?\d{3}-\d{4}|\d{3}-\d{3}-\d{4})(?![\w.-])")
IPV6 = re.compile(r"(?<![\w:.])(?=[0-9A-Fa-f:]*\d)[0-9A-Fa-f]{1,4}:(?:[0-9A-Fa-f]{0,4}:){2,6}[0-9A-Fa-f]{0,4}(?![\w:.])")
VAT_IT = re.compile(r"\bIT(\d{11})\b")
RANDOM = re.compile(r"([\"'`])(?P<v>[A-Za-z0-9+/_=.~-]{20,200})\\?\1")
RANDOM_BARE = re.compile(r"(?m)[:=][ \t]*(?P<v>[A-Za-z0-9+/_=.~-]{20,200})[ \t]*\r?$")
CHECKSUM_BEFORE = re.compile(r"(?i)(?:hash|checksum|integrity|sha\d*|md5|digest|commit|rev|revision|h1|resolved)[\"'`]?\s*[:=(-]*\s*[\"'`]?$")
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "cargo.lock", "go.sum", "composer.lock", "gemfile.lock", "bun.lock"}

# Riferimenti a variabili e valori finti: non sono segreti.
NOT_SECRET = re.compile(
    r"(?:\$?\{[^{}]*\}[:/.-]*)+|[\^~]\d+(?:\.\d+)+|\{\{.*|\$\(.*\)|\$[A-Z_][A-Z0-9_]*|\$\d|(?:%(?:\(\w+\))?s[:/.-]*)+|<.*>|[|>][+-]?|!\w+.*|[\[{].*"
    r"|(?:process\.env|os\.environ|os\.getenv|secrets\.|var\.|env\.).*"
    r"|your[_-].*|x{3,}|\*+|\.{3,}|true|false|null|nil|none|undefined|string|text|bearer|basic|required|optional|hidden",
    re.I,
)


def is_real(value, name=""):
    if NOT_SECRET.fullmatch(value) or len(value) < 4:
        return False
    plain = lambda s: re.sub(r"[\W_]", "", s).lower()
    if plain(value) == plain(name):
        return False
    # shortcut: un valore con spazi e senza cifre e' quasi sempre un'etichetta ("Inserisci la password"),
    # quindi una password di sole parole sfugge, salvo nei campi passphrase/mnemonic.
    return not re.search(r"\s", value) or bool(re.search(r"\d", value) or re.search(r"phrase|mnemonic|connection", name, re.I))


def luhn(number):
    digits = [int(c) for c in number if c.isdigit()][::-1]
    return sum(digits[::2] + [sum(divmod(2 * d, 10)) for d in digits[1::2]]) % 10 == 0


def iban_ok(value):
    value = value.replace(" ", "")
    return int("".join(str(int(c, 36)) for c in value[4:] + value[:4])) % 97 == 1


def public_ip(text, m):
    if re.search(r"(?i)version\W{0,5}$", text[max(0, m.start() - 15):m.start()]):
        return False
    try:
        return ipaddress.ip_address(m[0]).is_global and not m[0].endswith(".0")
    except ValueError:
        return False


def mixing(s):
    """Quante volte lettere e cifre si alternano dentro i pezzi: alto nei token, basso in slug e versioni."""
    return sum(a.isdigit() != b.isdigit() for part in re.split(r"[\W_]+", s) for a, b in zip(part, part[1:]))


def jumble(s):
    """Quota di passaggi tra maiuscole, minuscole e cifre: circa 0,6 in un token, sotto 0,4 in camelCase."""
    kind = lambda c: 0 if c.isdigit() else 1 if c.isupper() else 2
    pairs = [kind(a) != kind(b) for part in re.split(r"[\W_]+", s) for a, b in zip(part, part[1:])]
    return sum(pairs) / max(1, len(pairs))


def looks_random(s):
    if PLACEHOLDER.search(s):
        return False
    if re.fullmatch(r"[0-9a-f]{32,}|[0-9A-F]{32,}", s):
        return True
    if re.match(r"sha\d+-", s) or re.fullmatch(r"[0-9a-fA-F-]{36}", s) or ("/" in s and len(s) != 40 and not s.endswith("=")):
        return False
    digits = sum(c.isdigit() for c in s)
    if len(set(s)) < 10 or s.isdigit():
        return False
    return digits >= 4 and mixing(s) >= 6 or digits and jumble(s) >= 0.45 or len(s) >= 24 and digits >= 3 and s.lower() != s and s.upper() != s and len(set(s)) >= 14


def looks_like_token(s):
    """Per i nomi deboli (openai_x, cache_key): token, UUID o ID numerico lungo; non modelli, URL o versioni."""
    if len(s) < 8 or PLACEHOLDER.search(s) or re.search(r"\s|://", s) or NOT_SECRET.fullmatch(s):
        return False
    if re.fullmatch(r"(?i)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|\d{12,}", s):
        return True
    digits, letters = sum(c.isdigit() for c in s), sum(c.isalpha() for c in s)
    symbols = len(set(re.findall(r"[^\w\s./:-]", s)))
    if letters < 2 or not digits and len(s) < 16:
        return False
    return (s.isalnum() and (digits >= 2 or mixing(s) >= 2) or mixing(s) >= 3 or digits and symbols >= 3
            or len(s) >= 12 and jumble(s) >= 0.4 or len(s) >= 20 and digits and jumble(s) >= 0.34)


def is_personal(name, value):
    if NOT_SECRET.fullmatch(value):
        return False
    if re.search(r"(?i)address|indirizzo|street|residenza", name):
        return bool(re.search(r"\d", value) and re.search(r"\w\s+\w", value) and "{" not in value)
    if re.search(r"(?i)user|utente", name):
        return bool(re.fullmatch(r"[\w.-]{4,}", value) and re.search(r"[\d.]", value))
    if re.search(r"(?i)name|cognome|completo|intestatario|holder", name):
        return bool(re.fullmatch(r"[A-ZÀ-Ý][\w'’.-]+(?: [A-ZÀ-Ý][\w'’.-]*){0,4}", value)
                    and not re.search(r"(?i)name|nome|first|last|full|holder|string|user", value))
    return len(value) >= 5 and bool(re.search(r"\d{2}", value))


@functools.lru_cache(10_000)
def name_kinds(name):
    return bool(WEAK_NAME.search(name) and not NOT_TOKEN_NAME.search(name)), bool(PII_NAME.search(name))


def assigned_kind(name, value):
    weak, personal = name_kinds(name)
    if weak and looks_like_token(value):
        return "SERVICE_ID"
    return "PERSONALE" if personal and is_personal(name, value) else None


def csv_cells(text):
    """Celle sotto le intestazioni sensibili."""
    header, columns, column, pos = True, set(), 0, 0
    while pos < len(text):
        m = CELL.match(text, pos)
        group = "a" if m["a"] is not None else "b"
        if header and COLUMN.search(m[group].strip()):
            columns.add(column)
        elif not header and column in columns and len(m[group].strip()) > 1:
            yield (*m.span(group), "CSV")
        pos = m.end()
        if pos < len(text):
            column += 1
            if text[pos] in "\r\n":
                header, column = False, 0
            pos += 1


def unquoted_values(text, filename):
    if filename == "stdin":  # pezzo incollato senza nome: decide il contenuto
        return not re.search(r"(?m)[;{(]\s*$|^\s*(?:def|class|import|from|const|let|var|function|func|public|private)\b", text)
    return Path(filename).suffix.lower() not in CODE_EXT


def kubernetes_secrets(text):
    """Tutti i valori sotto data/stringData nei documenti `kind: Secret`: la chiave puo' avere qualsiasi nome."""
    start = 0
    for doc in re.split(r"(?m)(?<=\n)(?=---)", text):
        if re.search(r"(?m)^kind:[ \t]*[\"']?Secret\b", doc):
            for block in re.finditer(r"(?m)^(?:data|stringData):[ \t]*\r?\n(?P<body>(?:[ \t]+[^\r\n]*(?:\r?\n|\Z)|\r?\n)+)", doc):
                for m in re.finditer(r"(?m)^[ \t]+(?:[\w.-]+:[ \t]+|(?![\w.-]+:(?:\s|\Z)))[\"']?(?P<v>[^\s\"'|>{$#][^\r\n\"']*)", block["body"]):
                    yield start + block.start("body") + m.start("v"), start + block.start("body") + m.end("v"), "SECRET"
        start += len(doc)


class Progress:
    """Avanzamento mostrato sotto il fantasma. step() e' anche il punto in cui Ctrl+C ferma il lavoro."""
    label, total, done, start = "", 0, 0, 0.0
    shared = None  # contatore comune ai processi dell'analisi
    stop, note = False, ""  # note: cosa dire se si interrompe adesso

    def phase(self, label, total):
        self.step(0)
        self.label, self.total, self.done, self.start = label, total, 0, time.monotonic()

    def step(self, n=1):
        if self.stop:
            raise KeyboardInterrupt
        if self.shared:
            with self.shared.get_lock():
                self.shared.value += n
        else:
            self.done += n

    def line(self):
        if not self.total:
            return ""
        shared = self.shared  # get_obj: senza lock, un processo morto non deve bloccare lo schermo
        part = min(1, (shared.get_obj().value if shared else self.done) / self.total)
        left = round((time.monotonic() - self.start) * (1 - part) / part) if part > 0.05 else None
        eta = "" if left is None else f" ancora {left // 60}m {left % 60:02}s" if left >= 60 else f" ancora {left}s"
        return f"{self.label:<13} [{'#' * int(part * 8):-<8}] {int(part * 100):3}%{eta}"


PROGRESS = Progress()


def share_progress(counter):
    PROGRESS.shared = counter


def find(text, filename="", keep=frozenset()):
    """Lista di [inizio, fine, tipo] senza sovrapposizioni, esclusi i tipi in `keep`."""
    hits, tick = [], len(text) * 0.7 / (len(TOKENS) + len(CONTEXT))  # le regole qui sotto sono circa il 70% del tempo
    for kind, rx in TOKENS:
        hits += [(m.start(), m.end(), kind) for m in rx.finditer(text)]
        PROGRESS.step(tick)
    if filename.lower().endswith((".csv", ".tsv")):
        hits += csv_cells(text)
    if "kind:" in text and "ecret" in text:
        hits += kubernetes_secrets(text)
    for kind, rx in CONTEXT:
        PROGRESS.step(tick)
        if kind == "CLOUD_HOST" and not CLOUD_DOMAIN.search(text):  # regola lenta, serve di rado
            continue
        for m in rx.finditer(text):
            if looks_like_token(m["v"]) if kind == "URL_USER" else is_real(m["v"], m.groupdict().get("n", "")):
                hits.append((*m.span("v"), kind))
    bare, bare_end = unquoted_values(text, filename), 0
    for name in NAME.finditer(text):
        for rx in AFTER_NAME:
            if (m := rx.match(text, name.start())) and is_real(m["v"], m["n"]):
                hits.append((*m.span("v"), "SECRET"))
                while "q" in rx.groupindex and (m := CONTINUED.match(text, m.end())):
                    hits.append((*m.span("v"), "SECRET"))
        if m := COLLECTION.match(text, name.start()):  # api_keys = ["...", "..."]
            hits += [(*v.span("v"), "SECRET") for v in QUOTED.finditer(text, *m.span("body"))
                     if len(v["v"]) >= 8 and re.search(r"\d", v["v"]) and is_real(v["v"])]
        if name.start() < bare_end:  # dentro un valore gia' preso: riprovare sarebbe quadratico
            continue
        line = text.rfind("\n", max(0, name.start() - 200), name.start()) + 1
        env = name.start() - line < 200 and ENV_PREFIX.fullmatch(text, line, name.start())
        if bare or env:
            for rx in CONFIG_AFTER_NAME if bare else [ENV_LINE]:
                if (m := rx.match(text, name.start())) and is_real(m["v"], m["n"]):
                    hits.append((*m.span("v"), "SECRET"))
                    bare_end = m.end()
    hits += [(*m.span(), "EMAIL") for m in EMAIL.finditer(text)
             if not re.match(r"git@|.*@example\.", m[0])]
    hits += [(*m.span(), "CARTA") for m in CARD.finditer(text) if luhn(m[0])]
    hits += [(*m.span(), "IBAN") for m in IBAN.finditer(text) if iban_ok(m[0])]
    hits += [(*m.span(), "TELEFONO") for m in PHONE.finditer(text) if 9 <= sum(c.isdigit() for c in m[0]) <= 15]
    hits += [(*m.span(), "IP") for m in IPV4.finditer(text) if public_ip(text, m)]
    hits += [(*m.span(), "TELEFONO") for m in PHONE_LOCAL.finditer(text)]
    hits += [(*m.span(), "IP") for m in IPV6.finditer(text) if len(m[0]) > 11 and public_ip(text, m)]
    hits += [(*m.span(1), "PARTITA_IVA") for m in VAT_IT.finditer(text) if luhn(m[1])]
    hits += [(*m.span("v"), kind) for m in ASSIGNED.finditer(text) if (kind := assigned_kind(m["n"], m["v"]))]
    end = 0
    for name in ASSIGNED_BARE.finditer(text) if bare else ():
        if name.start() >= end and any(name_kinds(name["n"])) and (m := BARE.match(text, name.end())):
            if kind := assigned_kind(name["n"], m["v"]):
                hits.append((*m.span("v"), kind))
                end = m.end()
    if Path(filename).name.lower() not in LOCKFILES:
        for rx in (RANDOM, RANDOM_BARE) if bare else (RANDOM,):
            hits += [(*m.span("v"), "RANDOM_STRING") for m in rx.finditer(text)
                     if looks_random(m["v"]) and not CHECKSUM_BEFORE.search(text, max(0, m.start("v") - 40), m.start("v"))]
    PROGRESS.step(len(text) * 0.3)
    # prima di merge: un'email lasciata non deve portarsi dietro la password che le si sovrappone
    return merge(text, [h for h in hits if h[2] not in keep])


def merge(text, hits):
    merged = []
    for start, end, kind in sorted(hits, key=lambda h: h[0]):
        if PLACEHOLDER.fullmatch(text, start, end):
            continue
        if merged and start < merged[-1][1]:  # sovrapposti: si copre l'unione, mai un pezzo solo
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end, kind])
    return merged


FUNCTION = [re.compile(p) for p in (
    r"\b(?:def|function\*?|fn|fun|sub)\s+(?:\w+\.)?([\w$]+)",
    r"\bfunc\s+(?:\([^)]*\)\s*)?(\w+)",
    r"([\w$]+)\s*[:=]\s*(?:async\s*)?(?:function\b|(?:\([^)]*\)|[\w$]+)\s*(?::[^=]+)?=>)",
    r"^\s*(?:[\w<>\[\],.*&:?@]+\s+)*[*&]?(?!(?:if|for|foreach|while|switch|catch|with|using|lock|return)\b)([\w$]+)\s*\([^;]*\)[^;(){}=]*\{",
    r"^\s*([\w-]+)\s*\(\)\s*\{",
)]


BRACE_FUNCTION = [re.compile(p) for p in (
    r"\bfunction\*?\s+([\w$]+)\s*\([^{}]*\)\s*\{$",
    r"([\w$]+)\s*[:=]\s*(?:async\s*)?(?:function\*?\s*)?(?:\([^{}()]*\)|[\w$]+)\s*(?:=>)?\s*\{$",
    r"(?<![\w$.])(?!(?:if|for|while|switch|catch|with|function)\b)([\w$]+)\s*\([^{}()]*\)\s*\{$",
)]


def enclosing_braces(before):
    """Funzione aperta alla fine di `before` contando le graffe: per codice minificato o non indentato."""
    depth = 0
    for m in reversed(list(re.finditer(r"[{}]", before))):
        depth += 1 if m[0] == "}" else -1
        if depth < 0:
            depth = 0
            header = before[max(0, m.start() - 200):m.end()]
            if name := next((f[1] for rx in BRACE_FUNCTION if (f := rx.search(header))), None):
                return name
    return "<globale>"


def function_name(lines, row, col=0):
    """Funzione che contiene la posizione (riga e colonna da 0).

    shortcut: usa indentazione e graffe, non un parser per linguaggio: una graffa
    dentro una stringa puo' ingannarla. Il nome e' informativo, il reinserimento non lo usa.
    """
    before = lambda: "\n".join([*lines[max(0, row - 2000):row], lines[row][:col]])[-50000:]
    if len(lines[row]) > 500:
        return enclosing_braces(before())
    def defined(i):
        line = lines[i][:500]
        if i + 1 < len(lines) and lines[i + 1].strip() == "{":
            line = line.rstrip() + " {"
        return next((m[1] for rx in FUNCTION if (m := rx.search(line))), None)

    indent = lambda s: len(s) - len(s.lstrip())
    if name := defined(row):
        return name
    level = indent(lines[row])
    for i in range(row - 1, -1, -1):
        if level == 0:
            break
        line = lines[i]
        if line.strip() in ("", "{") or indent(line) >= level:
            continue
        level = indent(line)
        if name := defined(i):
            return name
    return enclosing_braces(before())


def read(path):
    """(testo, codifica), oppure (None, None) se e' binario. surrogateescape: ogni byte torna identico."""
    data = path.read_bytes()
    for bom, codec in ((codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be")):
        if data.startswith(bom):
            try:
                return data.decode(codec), codec
            except UnicodeDecodeError:
                return None, None
    return (None, None) if b"\0" in data else (data.decode("utf-8", "surrogateescape"), "utf-8")


def encode(text, codec="utf-8"):
    return text.encode(codec, "surrogateescape")


def walk(root, skipped=None, skip_dirs=SKIP_DIRS):
    if root.is_file():
        yield root
        return
    for folder, dirs, files in os.walk(root):
        if skipped is not None:
            skipped += [os.path.join(folder, d) for d in dirs if d in skip_dirs or os.path.islink(os.path.join(folder, d))]
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
        yield from (Path(folder, f) for f in sorted(files))


def word_pattern(words):
    """Cerca le parole scelte dall'utente, senza badare alle maiuscole e senza toccare i placeholder."""
    words = "|".join(map(re.escape, sorted(words, key=len, reverse=True)))
    return re.compile(f"{PLACEHOLDER.pattern}|(?P<w>{words})", re.I)


def redact(texts, old={}, words=(), keep=frozenset()):
    """{nome: testo} -> ({nome: testo pulito}, {placeholder: (valore, riga, funzione, nome, tipo)})"""
    # Un segreto trovato in un punto viene cercato anche dove il contesto non lo rivela.
    size = sum(map(len, texts.values()))
    PROGRESS.phase("2/4 analisi", size)
    if len(texts) > 1 and size > 500_000:
        # spawn: fork non e' sicuro mentre l'animazione gira in un altro thread
        context = multiprocessing.get_context("spawn")
        PROGRESS.shared = context.Value("d", 0)
        order = sorted(texts, key=lambda name: -len(texts[name]))  # prima i grandi: nessuno resta da solo in fondo
        try:
            with ProcessPoolExecutor(min(8, os.cpu_count() or 1), context, share_progress, (PROGRESS.shared,)) as pool:
                found = dict(zip(order, pool.map(find, map(texts.get, order), order, itertools.repeat(keep))))
        finally:
            PROGRESS.shared = None
    else:
        found = {name: find(text, name, keep) for name, text in texts.items()}
    values = {texts[name][s:e] for name, hits in found.items() for s, e, _ in hits}
    values = sorted((v for v in values if len(v) >= 8 and re.search(r"\d|[^\w\s]|[a-z][A-Z]", v)), key=len, reverse=True)
    known = re.compile("|".join(map(re.escape, values))) if values else None

    # Lo stesso segreto nello stesso posto riprende il placeholder che aveva: il .txt non cresce a ogni giro.
    in_use = {tag for text in texts.values() for tag in PLACEHOLDER.findall(text)}
    reuse = {}
    for tag, (value, _, func, name, _) in old.items():
        if tag not in in_use:
            reuse.setdefault((value, func, name), []).append(tag)

    # Una parola scelta ha sempre lo stesso placeholder: se fa parte di un nome, il codice resta coerente.
    chosen, lowered = word_pattern(words) if words else None, {w.lower() for w in words}
    shared = {row[0]: tag for tag, row in old.items() if row[4] == "PAROLA"}

    run, rows, clean = secrets.token_hex(3), {}, {}
    PROGRESS.phase("3/4 pulizia", size)
    for name, text in texts.items():
        PROGRESS.step(len(text))
        lines, out, pos = text.split("\n"), [], 0
        extra = [(*m.span(), "SECRET") for m in known.finditer(text)] if known else []
        if chosen:
            extra += [(*m.span(), "PAROLA") for m in chosen.finditer(text) if m["w"]]
        for start, end, kind in merge(text, found[name] + extra):
            row, col = text.count("\n", 0, start), start - text.rfind("\n", 0, start) - 1
            value, func = text[start:end], function_name(lines, row, col)
            tag, place = f"__UNAPI_{run}_{len(rows) + 1}__", (str(row + 1), func, name)
            if value.lower() in lowered:
                kind, tag = "PAROLA", shared.setdefault(value, tag)
                if before := rows.get(tag) or tag in in_use and old[tag]:
                    place = [f"{a}, {b}" for a, b in zip(before[1:4], place)]
            elif tags := reuse.get((value, func, name)):
                tag = tags.pop(0)
            rows[tag] = (value, *place, kind)
            out += [text[pos:start], tag]
            pos = end
        clean[name] = "".join(out) + text[pos:]
        if put_back(clean[name], old | rows)[0] != put_back(text, old | rows)[0]:
            raise RuntimeError(f"{name}: il ripristino non darebbe l'originale, nessun file modificato")
    return clean, rows


def put_back(text, rows):
    """(testo con i segreti al loro posto, placeholder usati)"""
    seen = set()
    for _ in range(5):  # un segreto puo' contenere un placeholder di un giro precedente
        used = {tag for tag in PLACEHOLDER.findall(text) if tag in rows}
        if not used:
            break
        seen |= used
        text = PLACEHOLDER.sub(lambda m: rows[m[0]][0] if m[0] in rows else m[0], text)
    return text, seen


def write_atomic(path, data, like=None):
    """Un'interruzione non lascia il file a meta'. Senza `like` e' leggibile solo dal proprietario."""
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(3)}.tmp")
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if like:
            shutil.copymode(like, tmp)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def write_secrets(path, rows):
    out = [HEADER]
    for tag, (value, line, func, name, kind) in rows.items():
        value, name = (json.dumps(x, ensure_ascii=False) for x in (value, name))
        out.append(f"{tag}\t{value}\t{line}\t{func}\t{name}\t{kind}\n")
    write_atomic(path, encode("".join(out)))


def private_listing():
    """File dei segreti della cartella corrente: fuori dal progetto, cosi' chi lo legge non trova le chiavi."""
    here = Path.cwd()
    return Path.home() / STORE / f"{here.name[:60]}-{hashlib.sha256(os.fsencode(here)).hexdigest()[:12]}.txt"


def load_secrets(path):
    rows = {}
    text = path.read_bytes().decode("utf-8-sig", "surrogateescape")
    for n, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        if not line.strip() or line.startswith("#"):
            continue
        try:
            tag, value, row, func, name, kind = line.split("\t")
            rows[tag] = (json.loads(value), row, func, json.loads(name), kind)
        except ValueError:
            sys.exit(f"{path}, riga {n}: formato non valido, nessun file modificato")
    return rows


def collect(src, base, keep=frozenset()):
    """Legge i file di `src`; i nomi sono relativi a `base`."""
    paths, texts, codec_of, media, omitted, skipped = {}, {}, {}, [], [], []
    files = list(walk(src, skipped, SKIP_DIRS | BUILD_DIRS if "BUILD" in keep else SKIP_DIRS))
    PROGRESS.phase("1/4 lettura", len(files))
    for path in files:
        PROGRESS.step()
        name = os.path.relpath(path, base)
        paths[name] = path
        try:
            text, codec = (None, None) if path.is_symlink() or not path.is_file() else read(path)
        except OSError:
            text = None
        if text is not None and not text.startswith(HEADER):
            texts[name], codec_of[name] = text, codec
        elif not path.is_symlink() and re.match("image|font|audio|video", mimetypes.guess_type(name)[0] or ""):
            media.append(name)
        elif path.name != LISTING:
            omitted.append(name)  # es. .p12, .sqlite: potrebbero contenere segreti
    return paths, texts, codec_of, media, [f"{os.path.relpath(d, base)}/" for d in skipped] + omitted


def report(title, names):
    if names:
        print(f"  {title}: {', '.join(names[:15])}{f' e altri {len(names) - 15}' if len(names) > 15 else ''}", file=sys.stderr)


def choose():
    """Chiede cosa lasciare nel codice -> insieme dei tipi da non togliere."""
    print("UnAPI toglie tutto questo:")
    for n, (title, _) in enumerate(CATEGORIES, 1):
        print(f"  {n:2}  {title}")
    numbers = input("Numeri da LASCIARE nel codice, separati da spazi (invio = togli tutto): ").replace(",", " ").split()
    valid = {str(n): category for n, category in enumerate(CATEGORIES, 1)}
    if wrong := [n for n in numbers if n not in valid]:
        sys.exit(f"voce inesistente: {' '.join(wrong)}. Nessun file modificato")
    chosen = [valid[n] for n in dict.fromkeys(numbers)]
    if chosen:
        print("NON tolgo: " + "; ".join(title for title, _ in chosen))
    return frozenset().union(*(kinds for _, kinds in chosen))


def split_words(spec):
    """"a/ b/c" -> ["a", " b", "c"]. Gli spazi contano; \\/ e' una barra vera."""
    words = [w.replace("\\/", "/") for w in re.split(r"(?<!\\)/", spec)]
    words = list(dict.fromkeys(w for w in words if w.strip()))
    if not words:
        sys.exit('nessuna parola da cercare. Esempio: unapi --spec "Mario Rossi/ acme/progetto-x"')
    return words


def saved_words():
    """Parole salvate con --spec -s, una per riga: valgono a ogni lancio."""
    path = Path.home() / SAVED
    lines = path.read_bytes().decode("utf-8-sig", "surrogateescape").split("\n") if path.exists() else []
    return [w for w in (line.rstrip("\r") for line in lines) if w.strip()]


def save_words(spec):
    path, saved = Path.home() / SAVED, saved_words()
    if not spec:
        print("parole salvate: " + (", ".join(f'"{w}"' for w in saved) or "nessuna"))
        spec = input("Parole da aggiungere, separate da / (invio per lasciare tutto com'e'): ")
    if spec:
        saved = list(dict.fromkeys(saved + split_words(spec)))
        path.parent.mkdir(parents=True, exist_ok=True)
        write_atomic(path, encode("".join(f"{w}\n" for w in saved)))
        print("parole salvate: " + ", ".join(f'"{w}"' for w in saved))
    print(f"  valgono da ora per ogni unapi; per toglierne una modifica {path}")


def report_words(words, texts):
    if words:
        found = Counter(m["w"].lower() for t in texts.values() for m in word_pattern(words).finditer(t) if m["w"])
        print("  parole: " + ", ".join(f'"{w}" x{found[w.lower()]}' for w in words))
        report("la parola resta nel NOME di questi file", [n for n in texts if any(w.lower() in n.lower() for w in words)])


def unapi(source, words=(), keep=frozenset()):
    """Pulisce sul posto e scrive (o aggiorna) il file dei segreti della cartella corrente."""
    here = Path.cwd()
    listing, local = private_listing(), here / LISTING
    old = {tag: row for path in (local, listing) if path.exists() for tag, row in load_secrets(path).items()}

    def save(rows):
        if rows or local.exists():
            listing.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            write_secrets(listing, old | rows)
            local.unlink(missing_ok=True)

    if source == "-":
        texts = {"stdin": sys.stdin.buffer.read().decode("utf-8", "surrogateescape")}
        clean, rows = animate(ghost_vanish, redact, texts, old, words)
        save(rows)
        sys.stdout.buffer.write(encode(clean["stdin"]))
        print(f"{len(rows)} segreti in {listing}", file=sys.stderr)
        return

    src, home = Path(source).resolve(strict=True), Path.home().resolve()
    if src == home or src in home.parents:
        sys.exit(f"{src} contiene tutta la tua home: entra nella cartella di un progetto")

    def work():
        paths, texts, codec_of, _, omitted = collect(src, here, keep)
        clean, rows = redact(texts, old, words, keep)
        save(rows)  # prima i segreti al sicuro, poi si tocca il codice
        changed = [name for name in clean if clean[name] != texts[name]]
        PROGRESS.phase("4/4 scrittura", len(changed))
        for n, name in enumerate(changed, 1):
            write_atomic(paths[name], encode(clean[name], codec_of[name]), like=paths[name])
            PROGRESS.note = (f"puliti {n} file su {len(changed)}, gli altri hanno ancora i segreti"
                             "\n  unapi per finire, apialize per tornare indietro")
            PROGRESS.step()
        return texts, omitted, rows, changed

    PROGRESS.note = "nessun file modificato"
    texts, omitted, rows, changed = animate(ghost_vanish, work)
    print(f"{len(rows)} segreti tolti da {len(changed)} file" + (f"\n  segreti: {listing}  (NON condividerlo)" if rows else ""))
    report_words(words, texts)
    report("NON controllati", omitted)


def check(source, words=(), keep=frozenset()):
    """Elenca dove sono i segreti senza mostrarli e senza modificare niente -> 1 se ce ne sono."""
    def work():
        if source == "-":
            texts, omitted = {"stdin": sys.stdin.buffer.read().decode("utf-8", "surrogateescape")}, []
        else:
            _, texts, _, _, omitted = collect(Path(source).resolve(strict=True), Path.cwd(), keep)
        return redact(texts, {}, words, keep)[1], omitted

    PROGRESS.note = "nessun file modificato"
    rows, omitted = animate(ghost_vanish, work)
    for _, row, _, name, kind in rows.values():
        print(encode(f"{name}, riga {row}: {kind}").decode(errors="replace"))
    print(f"{len(rows)} segreti trovati, nessun file modificato", file=sys.stderr)
    report("NON controllati", omitted)
    return int(bool(rows))


def extract(source, words=(), keep=frozenset()):
    """Come unapi, ma lascia intatto l'originale e crea una copia pulita accanto."""
    src = Path(source).resolve(strict=True)
    is_dir = src.is_dir()
    dest = src.with_name(f"{src.name}_clean" if is_dir else f"{src.stem}_clean{src.suffix}")
    listing = src.with_name(f"{src.name}_secrets.txt")
    for path in (dest, listing):
        if path.exists():
            sys.exit(f"{path} esiste gia': spostalo o cancellalo, non lo sovrascrivo")

    def work():
        paths, texts, codec_of, media, omitted = collect(src, src if is_dir else src.parent, keep)
        clean, rows = redact(texts, {}, words, keep)
        PROGRESS.phase("4/4 scrittura", len(clean) + len(media))
        PROGRESS.note = f"l'originale e' intatto, la copia e' incompleta\n  prima di riprovare cancella {dest} e {listing}"
        write_secrets(listing, rows)
        if is_dir:
            dest.mkdir()
        for name in [*clean, *media]:
            out = dest / name if is_dir else dest
            out.parent.mkdir(parents=True, exist_ok=True)
            if name in clean:
                out.write_bytes(encode(clean[name], codec_of[name]))
                shutil.copymode(paths[name], out)
            else:
                shutil.copy(paths[name], out)
            PROGRESS.step()
        return texts, omitted, rows

    PROGRESS.note = "nessun file modificato"
    texts, omitted, rows = animate(ghost_vanish, work)
    print(f"{len(rows)} segreti estratti\n  codice pulito: {dest}\n  segreti:       {listing}  (NON condividerlo)")
    report_words(words, texts)
    report("NON copiati", omitted)


def restore(src, rows):
    """Reinserisce i segreti sul posto -> (placeholder usati, {file: testo finale}, file illeggibili)"""
    seen, texts, unread, files = set(), {}, [], list(walk(src))
    PROGRESS.phase("ripristino", len(files))
    for n, path in enumerate(files):
        PROGRESS.note = f"controllati {n} file su {len(files)}, rilancia apialize per finire"
        PROGRESS.step()
        try:
            text, codec = (None, None) if path.is_symlink() or not path.is_file() else read(path)
        except OSError:
            unread.append(str(path))
            continue
        if text is None or text.startswith(HEADER):
            continue
        full, used = put_back(text, rows)
        if used:
            write_atomic(path, encode(full, codec), like=path)
            seen |= used
        texts[str(path)] = full
    return seen, texts, unread


def apialize(source, listing=None):
    """Reinserisce i segreti. Il placeholder e' unico, quindi funziona anche se le righe si sono spostate."""
    here = Path.cwd()
    listings = [path for path in ([Path(listing).resolve()] if listing else [here / LISTING, private_listing()]) if path.exists()]
    if not listings:
        saved = "".join(f"\n  {path}" for path in sorted((Path.home() / STORE).glob("*.txt")))
        sys.exit(f"nessun file dei segreti per {listing or here}: lancia apialize dove hai lanciato unapi"
                 + (saved and f"\nse hai spostato o rinominato la cartella usa: apialize . FILE, scegliendo tra{saved}"))
    rows = {tag: row for path in listings for tag, row in load_secrets(path).items()}
    unread, whole = [], False
    if source == "-":
        text = sys.stdin.buffer.read().decode("utf-8", "surrogateescape")
        full, seen = animate(ghost_dance, put_back, text, rows)
        texts = {"stdin": full}
        sys.stdout.buffer.write(encode(full))
    else:
        src = Path(source).resolve(strict=True)
        seen, texts, unread = animate(ghost_dance, restore, src, rows)
        whole = src.is_dir() and (bool(listing) or src == here)

    expected = rows
    if seen and not Path(source).is_dir():  # un pezzo solo: quello che sta negli altri file non manca
        origin = lambda tag: (tag.split("_")[3], rows[tag][3])
        origins = {origin(tag) for tag in seen}
        expected = {tag: row for tag, row in rows.items() if origin(tag) in origins}
    # se il valore c'e' gia', era stato reinserito in un giro precedente
    missing = {tag: row for tag, row in expected.items() if tag not in seen and not any(row[0] in t for t in texts.values())}
    print(f"{len(seen)} segreti reinseriti", file=sys.stderr)
    for tag, (_, row, func, name, _) in missing.items():
        print(f"  placeholder mancante: {tag} (era in {name}, riga {row}, funzione {func})", file=sys.stderr)
    report("NON letti", unread)

    def settled(tag):
        """Rimesso adesso, oppure gia' presente proprio nel file da cui era stato tolto."""
        value, _, _, names, _ = rows[tag]
        return tag in seen or all(any(value in texts.get(str(base / name), "") for base in (here, src)) for name in names.split(", "))

    # Cancellare e' irreversibile: solo se la cartella e' stata letta tutta e ogni segreto e' al suo posto.
    done = rows and whole and not unread and not missing and all(map(settled, rows))
    for path in listings:
        if done:
            path.unlink()
        print(f"  {'cancellato per sempre' if done else 'conservato, manca ancora qualcosa da rimettere'}: {path}", file=sys.stderr)
    return int(bool(missing))


GHOST = [
    r"    .-'''''-.    ",
    r"  .'         '.  ",
    r" /   _     _   \ ",
    r"|   (o)   (o)   |",
    r"|       ^       |",
    r"|    \_____/    |",
    r"|               |",
    r"|  _    _    _  |",
    r" \/ \__/ \__/ \/ ",
]
# braccia (sinistra, destra) per riga del corpo: su e giu'
ARMS = [{3: ("\\  ", "  /"), 4: (" \\_", "_/ ")}, {4: (" .-", "-. "), 5: ("/  ", "  \\")}]
RAINBOW = [196, 202, 208, 214, 226, 154, 46, 48, 51, 39, 27, 57, 93, 165, 201, 198]
WIDTH, HEIGHT = 44, 13


def ghost_vanish(i):
    """Fluttua, poi si dissolve in polvere dal basso verso l'alto. Dura 40 fotogrammi."""
    t, grid = i % 40, {}
    gone = max(0, t - 12) / 24
    color = [231, 195, 159, 123, 81, 39, 27, 60, 238][min(8, int(gone * 9))]
    for y, line in enumerate(GHOST):
        sway = round(2 * math.sin(t / 4 + y / 2.5) * (0.4 + gone))
        for x, char in enumerate(line):
            life = random.Random(x * 31 + y * 977).random() * 0.6 + (len(GHOST) - y) / len(GHOST) * 0.4 - gone
            if char == " " or life < -0.12:
                continue
            drift = 0 if life > 0 else round(-life * 25)
            grid[14 + x + sway + drift, 3 + y + round(math.sin(t / 5)) - drift // 2] = (char if life > 0 else "*+.'"[(x + t) % 4], color)
    if t < 12:
        grid |= {(33 + n, 3): (c, 213) for n, c in enumerate("Buuu!")}
    return grid


def ghost_dance(i):
    """La testa gira in tondo e i colori scorrono, come il party parrot."""
    angle, grid = i * math.pi / 5, {}
    arms = ARMS[i // 5 % 2], ARMS[(i // 5 + 1) % 2]
    for y, line in enumerate(GHOST):
        lean = 1 - y / len(GHOST)  # i piedi restano quasi fermi
        left, right = arms[0].get(y, ("   ",) * 2)[0], arms[1].get(y, ("   ",) * 2)[1]
        dx, dy = round(6 * math.cos(angle) * lean), round(math.sin(angle))
        line = line.replace("(o)", "(^)") if i // 5 % 2 else line
        for x, char in enumerate(left + line + right):
            if char != " ":
                face = 2 < y < 6 and 6 < x < 16
                grid[10 + x + dx, 2 + y + dy] = (char, 231 if face else RAINBOW[(y + i) % len(RAINBOW)])
    for n, note in enumerate("~*o*~"):
        grid[(3, 40, 6, 37, 1)[n], (i // 2 + n * 3) % HEIGHT] = (note, RAINBOW[(i + n * 3) % len(RAINBOW)])
    return grid


def animate(scene, work, *args):
    """Esegue work(*args) mostrando scena e avanzamento; almeno un giro intero, cosi' si vede. Solo su un terminale vero."""
    err = sys.stderr
    if not err.isatty() or os.environ.get("TERM") == "dumb" or min(shutil.get_terminal_size()) <= HEIGHT + 1 or shutil.get_terminal_size()[0] <= WIDTH:
        return work(*args)
    if os.name == "nt":
        os.system("")  # abilita i colori ANSI nella console di Windows
    with ThreadPoolExecutor(1) as pool:
        job = pool.submit(work, *args)
        err.write("\x1b[?25l" + "\n" * (HEIGHT + 1))
        try:
            i = 0
            while i < 40 or not job.done():
                grid = scene(i)
                rows = ("".join(f"\x1b[1;38;5;{grid[x, y][1]}m{grid[x, y][0]}" if (x, y) in grid else " "
                                for x in range(WIDTH)) for y in range(HEIGHT))
                err.write(f"\x1b[{HEIGHT + 1}A" + "".join(f"\r{row}\x1b[0m\x1b[K\n" for row in (*rows, PROGRESS.line())))
                err.flush()
                time.sleep(0.06)
                i += 1
                if job.done() and job.exception():
                    break
        except BaseException:
            PROGRESS.stop = True  # senza, il lavoro nell'altro thread arriverebbe comunque in fondo
            raise
        finally:
            err.write(f"\x1b[{HEIGHT + 1}A\r\x1b[J\x1b[0m\x1b[?25h")
            err.flush()
    return job.result()


def install():
    """Copia questo file in ~/.local/bin come `unapi`, con `apialize` che punta allo stesso file."""
    if os.name == "nt":
        sys.exit("su Windows usa direttamente: python unapi.py   e   python unapi.py apialize")
    folder = Path.home() / ".local/bin"
    folder.mkdir(parents=True, exist_ok=True)
    main_cmd, alias = folder / "unapi", folder / "apialize"
    for path in (main_cmd, alias):
        if path.is_symlink() and not path.exists() or path.exists() and b'"""UnAPI:' not in path.read_bytes()[:200]:
            sys.exit(f"{path} esiste gia' ed e' un altro programma: non lo sovrascrivo")
    write_atomic(main_cmd, Path(__file__).read_bytes())
    main_cmd.chmod(0o755)
    alias.unlink(missing_ok=True)
    alias.symlink_to("unapi")
    print(f"installati {main_cmd} e {alias}")
    if str(folder) not in os.environ.get("PATH", "").split(os.pathsep):
        print(f'{folder} non e\' nel PATH, aggiungi a ~/.bashrc o ~/.zshrc:\n  export PATH="$HOME/.local/bin:$PATH"')


def main():
    args, command = sys.argv[1:], Path(sys.argv[0]).stem
    if args and args[0] in ("apialize", "extract", "install"):
        command = args.pop(0)
    if {"-h", "--help"} & set(args):
        print(__doc__)
        return
    parser = argparse.ArgumentParser(prog=command, usage=f"{command} --help per l'elenco dei comandi", add_help=False)
    if command != "install":
        parser.add_argument("source", nargs=None if command == "extract" else "?", default=".")
    if command == "apialize":
        parser.add_argument("secrets", nargs="?")
    elif command != "install":
        parser.add_argument("--spec", nargs="*")
        parser.add_argument("-s", nargs="*", dest="save")
        parser.add_argument("--select", action="store_true")
        parser.add_argument("--check", action="store_true")
    args = parser.parse_args(args)
    try:
        if command == "install":
            return install()
        if command == "apialize":
            return apialize(args.source, args.secrets)
        if args.save is not None:
            if args.source != "." or args.select or args.check:
                sys.exit("con -s le parole vengono solo salvate: togli il resto e poi lancia unapi")
            return save_words(" ".join((args.spec or []) + args.save))
        if args.select and args.source == "-":
            sys.exit("--select fa una domanda, quindi non funziona con -: indica un file")
        words = saved_words()
        if args.spec is not None:
            if not args.spec and args.source == "-":
                sys.exit("con - scrivi le parole dopo --spec")
            # senza virgolette la shell spezza sugli spazi: si ricompone
            words += split_words(" ".join(args.spec) or input("Parole da nascondere, separate da / (gli spazi contano): "))
            words = list(dict.fromkeys(words))
        keep = choose() if args.select else frozenset()
        return (check if args.check else extract if command == "extract" else unapi)(args.source, words, keep)
    except (OSError, RuntimeError) as e:
        sys.exit(f"errore: {e}")
    except (KeyboardInterrupt, EOFError):
        sys.exit("\ninterrotto" + (PROGRESS.note and f": {PROGRESS.note}"))


if __name__ == "__main__":
    sys.exit(main())
