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
3. **Sapere cosa c'era e dove**: un file di testo elenca ogni segreto con riga, funzione e file.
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
unapi        # pulisce la cartella e crea unapi_secrets.txt
apialize     # rimette tutto com'era
```

| Comando | Cosa fa |
|---|---|
| `unapi` | Pulisce la cartella corrente, sul posto |
| `unapi app.py` | Pulisce un solo file |
| `cat pezzo.js \| unapi -` | Pulisce un pezzo di codice e lo stampa |
| `apialize` | Reinserisce i segreti nella cartella corrente |
| `apialize app.py` | Reinserisce i segreti in un solo file |
| `cat pulito.js \| apialize -` | Reinserisce i segreti in un pezzo di codice |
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

E in `unapi_secrets.txt`:

| placeholder | valore | riga | funzione | file | tipo |
|---|---|---|---|---|---|
| `__UNAPI_91a61c_1__` | `"hunter2!"` | 2 | connect | `"app.py"` | SECRET |
| `__UNAPI_91a61c_2__` | `"k3y-di-esempio-42"` | 5 | notify | `"app.py"` | SECRET |

## 🔍 Cosa riconosce

- **Token di servizi noti**: AWS, Azure, Google, OpenAI, Anthropic, GitHub, GitLab, Stripe, Slack, Discord, Telegram, Twilio, SendGrid, npm, PyPI, Shopify e altri.
- **Chiavi private e JWT**.
- **Segreti riconoscibili dal nome**: `password`, `api_key`, `client_secret`, `parola_chiave`... nel codice, nei `.env`, in YAML, JSON, XML, Terraform, Dockerfile, `.npmrc`, `.netrc` e notebook Jupyter.
- **Segreti nei comandi**: `--password`, `curl -u`, `mysql -p`, header HTTP, URL con credenziali, SQL.
- **Dati personali**: email, telefoni, carte di credito, IBAN, codici fiscali, IP pubblici.
- **Stringhe lunghe dall'aspetto casuale**, anche senza un nome che le tradisca.

Un segreto trovato in un punto viene cercato anche in tutti gli altri file.

## ⚙️ Come funziona

- **Ogni placeholder è unico.** `apialize` cerca quello, non il numero di riga: puoi spostare, modificare o far riscrivere il codice. Se un placeholder è sparito, ti dice in che file, riga e funzione si trovava.
- **Prima i segreti, poi il codice.** L'elenco viene salvato prima di modificare i file, e il ripristino viene verificato in memoria.
- **Niente file a metà.** Ogni file pulito sul posto viene sostituito in un colpo solo, quindi un'interruzione non lo corrompe.
- **Permessi stretti.** Su Linux e macOS il file dei segreti è leggibile solo da te.
- **Non parte sull'intera home**, nel caso lo lanci nel posto sbagliato.

## ⚠️ Limiti da conoscere

- **Controlla sempre il risultato prima di condividerlo.** Nessun riconoscimento automatico è completo: sfuggono per esempio le password di sole parole separate da spazi, gli IPv6 e i segreti in variabili dal nome generico.
- **`unapi_secrets.txt` contiene le chiavi in chiaro.** Non condividerlo, mettilo nel `.gitignore` e non cancellarlo prima di `apialize`: è l'unico modo per tornare indietro.
- **La cronologia git non viene pulita.** Una chiave già finita in un commit va revocata e rigenerata.
- **Alcuni file non vengono controllati**: binari, link simbolici, `.git`, `node_modules` e ambienti virtuali. UnAPI elenca cartelle, link e binari saltati, tranne immagini, font, audio e video.
- **Può nascondere valori innocui**, come hash o email di autori. `apialize` li rimette al loro posto.
- **Il nome della funzione è indicativo**: si basa su indentazione e parentesi graffe. Il ripristino non lo usa.

## 🧪 Test

```bash
python3 -m unittest
```

Le chiavi nei test sono tutte inventate.
