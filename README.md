# 👻 UnAPI

**Fa sparire chiavi, token e dati sensibili dal tuo codice. Poi li rimette esattamente dov'erano.**

<p align="center">
  <img src="docs/unapi.svg" width="49%" alt="unapi: il fantasma si dissolve in polvere">
  <img src="docs/apialize.svg" width="49%" alt="apialize: il fantasma balla a colori">
</p>

Un solo file Python, nessuna dipendenza, nessuna connessione: tutto resta sul tuo computer.

## 🎯 Obiettivi

Vuoi far vedere il tuo codice a un'AI, a un collega o su un forum, ma dentro ci sono password e chiavi API. UnAPI nasce per questo:

1. **Condividere senza esporre**: ogni segreto diventa un placeholder e il codice resta leggibile.
2. **Tornare indietro senza fatica**: un comando reinserisce tutto, anche se nel frattempo il codice è cambiato.
3. **Sapere cosa c'era e dove**: un file di testo, fuori dal progetto, elenca ogni segreto con riga, funzione e file.
4. **Funzionare ovunque**: cartelle, file singoli o pezzi di codice incollati, in qualsiasi linguaggio.

## 📦 Installazione

Serve Python 3.10 o successivo. Su Linux e macOS:

```bash
curl -fsSLO https://raw.githubusercontent.com/Tommaso-Palestini/UnAPI/main/unapi.py
python3 unapi.py install
```

Installa `unapi` e `apialize` in `~/.local/bin`. Per aggiornare, ripeti gli stessi due comandi.

Su Windows `install` non è disponibile: usa `python unapi.py` e `python unapi.py apialize` (non ancora provato).

## 🚀 Uso

```bash
cd mio-progetto
unapi        # pulisce la cartella e mette i segreti in ~/.local/share/unapi
apialize     # rimette tutto com'era e cancella il file dei segreti
```

| Comando | Cosa fa |
|---|---|
| `unapi` | Pulisce la cartella corrente, sul posto |
| `unapi app.py` | Pulisce un solo file |
| `cat pezzo.js \| unapi -` | Pulisce un pezzo di codice e lo stampa |
| `apialize` | Reinserisce i segreti nella cartella corrente |
| `apialize app.py` | Reinserisce i segreti in un solo file |
| `cat pulito.js \| apialize -` | Reinserisce i segreti in un pezzo di codice |
| `unapi --check` | Dice dove sono i segreti senza modificare niente |
| `unapi --select` | Ti fa scegliere cosa lasciare nel codice; senza, toglie tutto |
| `unapi --spec "Mario Rossi/acme"` | Nasconde anche le parole che scegli tu |
| `unapi --spec -s "acme"` | Salva le parole: da lì in poi vengono nascoste a ogni lancio |
| `unapi --help` | Elenca tutti i comandi |
| `unapi extract progetto/` | Non tocca l'originale: crea `progetto_clean/` e `progetto_secrets.txt` |
| `apialize progetto_clean/ progetto_secrets.txt` | Reinserisce i segreti in quella copia |

### Esempio

Prima:

```python
def connect():
    return Database(user="admin", password="hunter2!")

def notify(text):
    requests.post(URL, headers={"X-Api-Key": "k3y-di-esempio-42"})
```

Dopo `unapi`:

```python
def connect():
    return Database(user="admin", password="__UNAPI_91a61c_1__")

def notify(text):
    requests.post(URL, headers={"X-Api-Key": "__UNAPI_91a61c_2__"})
```

E nel file dei segreti, in `~/.local/share/unapi/`:

| placeholder | valore | riga | funzione | file | tipo |
|---|---|---|---|---|---|
| `__UNAPI_91a61c_1__` | `"hunter2!"` | 2 | connect | `"app.py"` | SECRET |
| `__UNAPI_91a61c_2__` | `"k3y-di-esempio-42"` | 5 | notify | `"app.py"` | SECRET |

## 🔎 Controllare senza modificare

```bash
unapi --check                          # tutta la cartella
git diff --cached | unapi --check -    # solo ciò che stai per committare
```

Elenca file, riga e tipo di ogni segreto, senza mostrarne il valore. Esce con `1` se ne trova e con `0` se è pulito, quindi va bene in un hook di git o in uno script.

## ☑️ Scegliere cosa togliere

Di base UnAPI toglie tutto. Con `--select` ti mostra l'elenco (password, chiavi API, email, telefoni, IP, nome utente nei percorsi, cartelle di build...) e scrivi i numeri di ciò che vuoi **lasciare** nel codice:

```bash
unapi --select
unapi app.py --select
unapi extract progetto/ --select
```

- **Invio senza numeri toglie tutto**, come al solito. La scelta vale solo per quel lancio.
- **Nel dubbio toglie.** Se un valore rientra in due voci, per esempio un'email usata come password, resta nel codice solo se le lasci entrambe.
- **Lasciare le cartelle di build** rende tutto più veloce, ma i segreti al loro interno restano lì. `extract` non le copia.

## ✍️ Parole scelte da te

Nomi di clienti, progetti riservati, colleghi: nessuna regola automatica può indovinarli. Li indichi tu, separati da `/`:

```bash
unapi --spec "Mario Rossi/ acme/progetto-x"
unapi --spec                                  # le chiede a schermo
unapi app.py --spec "acme"                    # il file va prima di --spec
```

- **Gli spazi contano.** `/ cappero/` trova `cappero` solo se ha uno spazio davanti, quindi non tocca `(cappero)`.
- **Maiuscole e minuscole sono uguali**: `acme` trova anche `ACME` e `AcmeClient`.
- **Il codice resta coerente**: la stessa parola riceve sempre lo stesso placeholder, anche in file diversi.
- **Per cercare una barra** scrivi `\/`.
- **Vale insieme alla pulizia normale.** Alla fine vedi quante volte è stata trovata ogni parola.

Normalmente le parole valgono solo per quel lancio. Con `-s` le **salvi** e vengono nascoste a ogni `unapi`, in qualsiasi cartella:

```bash
unapi --spec -s "acme/ Mario Rossi"    # le aggiunge a quelle salvate, senza toccare i file
unapi --spec -s                        # mostra quelle salvate e ne chiede altre
```

Restano sul tuo computer in `~/.config/unapi/parole.txt`, una per riga: per toglierne una, cancella la riga.

I nomi dei file non vengono cambiati: se contengono una delle parole, UnAPI ti avvisa.

## 🤖 Lavorare con un'AI in cloud

```bash
cd mio-progetto
unapi                 # 1. le chiavi escono dal codice
                      # 2. fai lavorare l'assistente su questa cartella
apialize              # 3. le chiavi tornano, anche nel codice modificato
```

Il file dei segreti sta **fuori dal progetto**, in `~/.local/share/unapi/`, quindi chi legge la cartella non lo trova. Non è però una barriera: un assistente che può eseguire comandi o leggere tutta la home può arrivarci. In quel caso negagli l'accesso a quella cartella.

Chiedi all'AI di non modificare i placeholder `__UNAPI_..._1__`: se ne sparisce uno, `apialize` te lo segnala.

## 🔍 Cosa riconosce

| Famiglia | Esempi |
|---|---|
| **Token di oltre 80 servizi** | AWS, Azure, Google, OpenAI, Anthropic, Hugging Face, GitHub, GitLab, Stripe, Slack, Discord, Telegram, Twilio, npm, PyPI, Shopify, Sentry, Supabase, Mapbox |
| **ID di account cloud** | account AWS negli ARN, tenant e subscription Azure, client ID Google, URL firmati, host di database e bucket |
| **Password e segreti dal nome** | `password`, `api_key`, `client_secret`, `DEEPL_KEY`, `parola_chiave`, `passwort`, `contraseña`, anche spezzati su più stringhe |
| **Chiavi crittografiche** | chiavi private anche troncate, certificati, SSH, PGP, PuTTY, JWT, array di byte, wallet, hash di password |
| **Comandi e connessioni** | `--password`, `curl -u`, `mysql -p`, header HTTP, cookie, URL con credenziali, SQL, stringhe di connessione, Secret di Kubernetes |
| **Persone** | nomi, username, email, telefoni, indirizzi, date di nascita, coordinate GPS |
| **Documenti e pagamenti** | codice fiscale, partita IVA, SSN, passaporto, patente, carte di credito, IBAN |
| **Infrastruttura** | IP pubblici v4 e v6, MAC, host interni (`db.prod.internal`), nome utente nei percorsi (`/home/mrossi/`) |
| **Stringhe casuali** | valori lunghi dall'aspetto di un token, anche senza un nome che li tradisca |

Funziona nel codice e in `.env`, YAML, JSON, XML, Terraform, Dockerfile, `.npmrc`, `.netrc`, Markdown, log e notebook Jupyter. Nei **CSV** copre per intero le colonne con un'intestazione sensibile, come `nome` o `password`.

**Quanto copre?** Ho generato chiavi finte da due raccolte pubbliche di regole e contato quelle non riconosciute, escludendo le regole che non producono un valore plausibile:

| Raccolta | Regole provate | Coperte |
|---|---|---|
| [gitleaks](https://github.com/gitleaks/gitleaks) | 210 | 209 |
| [secrets-patterns-db](https://github.com/mazen160/secrets-patterns-db) | 781 | 719 |

Sono chiavi sintetiche: la misura dice quanti formati conosce, non garantisce lo stesso risultato sul tuo codice.

Un segreto trovato in un punto viene cercato anche in tutti gli altri file. Restano invece leggibili nomi di modelli, versioni, UUID generici e checksum dei lockfile.

## ⚙️ Come funziona

- **Ogni placeholder è unico.** `apialize` cerca quello, non il numero di riga: puoi spostare, modificare o far riscrivere il codice. Se un placeholder è sparito, ti dice in che file, riga e funzione si trovava.
- **Prima i segreti, poi il codice.** L'elenco viene salvato prima di modificare i file, e il ripristino viene verificato in memoria.
- **Niente file a metà.** Ogni file pulito sul posto viene sostituito in un colpo solo, quindi un'interruzione non lo corrompe.
- **Sai quanto manca.** Sotto il fantasma vedi fase, percentuale e tempo stimato. Con `Ctrl+C` si ferma tra un file e l'altro e ti dice a che punto era: se stava già scrivendo, una parte dei file ha ancora i segreti finché non rilanci `unapi`.
- **Quando torna tutto, l'elenco sparisce.** `apialize` sull'intera cartella cancella il file dei segreti per sempre, senza passare dal cestino. Lo conserva se manca anche un solo placeholder, se un file non è leggibile o se hai ripristinato solo una parte.
- **Permessi stretti.** Su Linux e macOS il file dei segreti è leggibile solo da te.
- **Non parte sull'intera home**, nel caso lo lanci nel posto sbagliato.

## ⚠️ Limiti da conoscere

- **Controlla sempre il risultato prima di condividerlo.** Nessun riconoscimento automatico è completo: sfuggono per esempio le password di sole parole separate da spazi, i segreti brevi in variabili dal nome generico, i nomi di clienti o persone nel testo libero (per questi c'è `--spec`) e le password in chiaro nei dump SQL.
- **Il file dei segreti contiene le chiavi in chiaro.** Non condividerlo e non cancellarlo prima di `apialize`: è l'unico modo per tornare indietro.
- **È legato al percorso della cartella.** Se la sposti o la rinomini prima di `apialize`, il comando ti elenca i file salvati e scegli tu: `apialize . FILE`. Se la copi su un altro computer, porta anche quel file.
- **Non committare i placeholder.** Dopo un `apialize` completo l'elenco non esiste più: quelli rimasti in vecchi commit o in altri branch non si possono più risolvere.
- **La cronologia git non viene pulita.** Una chiave già finita in un commit va revocata e rigenerata.
- **Alcuni file non vengono controllati**: binari, link simbolici, `.git`, `node_modules` e ambienti virtuali. UnAPI elenca cartelle, link e binari saltati, tranne immagini, font, audio e video.
- **Può nascondere valori innocui**, come hash o email di autori. `apialize` li rimette al loro posto.
- **Il nome della funzione è indicativo**: si basa su indentazione e parentesi graffe. Il ripristino non lo usa.

## 🧪 Test

```bash
python3 -m unittest
```

Le chiavi nei test sono tutte inventate.

## 📄 Licenza

[MIT](LICENSE): puoi usarlo, modificarlo e distribuirlo, anche in azienda. È fornito senza garanzie.
