# 🎯 Twitch Threat Hub — Real-Time Threat Intelligence System

Ein dezentrales, hochperformantes und intelligentes Echtzeit-Sicherheits- und Moderationssystem für Twitch. Optimiert für den Betrieb auf einem **Raspberry Pi 5 (Linux/Debian)** unter Verwendung von lokalem AI-Inference und asynchronen Datenbankprozessen.

Das System läuft im **Silent Mode**: Es beobachtet und analysiert das Chatgeschehen passiv im Hintergrund, erstellt Risikoprofile für Chat-Teilnehmer (Doxxing, Scam, Phishing, Toxic-BERT), und warnt Moderatoren in Echtzeit über ein Web-Dashboard sowie eine maßgeschneiderte Browser-Erweiterung (Manifest V3) — ohne sichtbare Chat-Interaktion des Bots.

---

## 📐 System-Architektur

1. **AI-Engine & Core-Backend:** FastAPI & WebSockets mit SQLite3 im WAL-Modus (Write-Ahead Logging).
2. **AI-Modell:** `unitary/toxic-bert` geladen über HuggingFace Transformers auf CPU (vollständig optimiert für Pi 5 mit 4-8 GB RAM).
3. **Link-Inspector:** URL-Unshortener (Follow HEAD-redirects) gepaart mit der Google Safe Browsing API v4 und lokalem Cache-Mechanismus.
4. **Admin-Dashboard:** Cyberpunk-Cybersecurity styled Single-Page Dashboard mit TailwindCSS, Chart.js und Live-WebSocket-Updates.
5. **Browser-Erweiterung:** Chrome/Edge/Firefox Manifest V3 Web Extension, die Bedrohungen im Twitch-Chat hervorhebt, sensitive Leaks filtert (Blur) und Dossier-Panels direkt in native Twitch-Usercards injiziert.

---

## 🗄️ Datenbank-Schema (SQLite)

- **`users`:** Verwaltet das Risikoprofil, Whitelist-Flags und dauerhafte Mod-Notizen.
- **`username_history`:** Spürt Rebranding-Versuche auf, indem alle historischen Namensänderungen geloggt werden.
- **`chat_logs`:** Speichert Nachrichten-Texte, Toxicity-Metriken und Risikofaktoren zum Sendezeitpunkt.
- **`link_cache`:** Cacht unverkürzte URLs und deren Sicherheitsstatus für blitzschnelle Ladezeiten.

---

## 🚀 Installation auf dem Raspberry Pi 5

### 1. System vorbereiten
Stelle sicher, dass Python 3.11 oder neuer installiert ist:
```bash
sudo apt update
sudo apt install python3-pip python3-venv git -y
```

### 2. Repository klonen und virtuelle Umgebung aufsetzen
```bash
git clone <dein-repo-url> twitch-threat-hub
cd twitch-threat-hub
python3 -m venv venv
source venv/bin/activate
```

### 3. Abhängigkeiten installieren
```bash
pip install --upgrade pip
pip install -r backend/requirements.txt
```

> **Pi 5 Performance-Tipp:** Wenn du PyTorch exklusiv für CPU ohne ungenutzte CUDA-Bibliotheken installieren willst (spart mehrere Gigabyte Speicher), nutze:
> `pip install torch --index-url https://download.pytorch.org/whl/cpu`

---

## 🛠️ Konfiguration & Umgebungsvariablen

Die Konfiguration erfolgt über Umgebungsvariablen. Erstelle eine `.env` Datei im Stammverzeichnis oder exportiere sie im Terminal:

```bash
# Twitch IRC Credentials (Optional: Falls weggelassen, läuft das System im Standalone-Modus mit dem Chat-Simulator)
export TWITCH_OAUTH_TOKEN="oauth:deintokenhier..."
export TWITCH_CHANNEL="deinchannelname"

# Google Safe Browsing (Optional: Falls weggelassen, greift ein heuristischer Phishing-Scanner)
export SAFE_BROWSING_API_KEY="AIzaSy..."

# Simulator steuern (Erzeugt künstliche Testnachrichten für Vorführzwecke)
export SIMULATE_TRAFFIC="true"
```

---

## ⚙️ Backend starten

Führe das FastAPI-Backend mit Uvicorn aus:
```bash
python3 -m uvicorn backend.main:app --host 0.0.0.0 --port 8000
```
Das Backend initialisiert automatisch die SQLite-Datenbank (`twitch_threat_hub.db`), startet den WAL-Modus für maximale Schreibgeschwindigkeiten, lädt asynchron das `toxic-bert` Modell im Hintergrund und startet den Websocket-Server unter `ws://0.0.0.0:8000/ws`.

---

## 🖥️ Admin Web-Dashboard nutzen

Das Dashboard ist als schlanke, ultra-performante Single-Page-Anwendung konzipiert:
1. Öffne die Datei `dashboard/index.html` direkt in deinem Browser (oder hoste sie mit `python3 -m http.server 8080` im Dashboard-Verzeichnis).
2. Das Dashboard verbindet sich automatisch mit dem lokalen Pi 5 Core und aktualisiert System-Daten (CPU, RAM, Temperatur des Pi) sowie das Live Threat-Meter in Echtzeit.
3. Klicke auf ein beliebiges Profil, um die vollständige Akte (Namenshistorie, mod_notes, Whitelist-Flags) aufzurufen.

---

## 🔌 Browser-Erweiterung installieren (Chrome / Edge / Firefox)

1. Öffne Chrome und navigiere zu `chrome://extensions/`.
2. Aktiviere oben rechts den **Entwicklermodus (Developer Mode)**.
3. Klicke auf **Entpackte Erweiterung laden (Load Unpacked)**.
4. Wähle den Ordner `extension/` aus diesem Projekt aus.
5. **Pi 5 im Netzwerk ansprechen:** Falls dein Raspberry Pi auf einer anderen IP läuft (z.B. `192.168.1.100:8000`), kannst du den Host in `extension/content.js` in Zeile 6 (`let backendHost = "localhost:8000"`) einfach anpassen.

### Features der Browser-Erweiterung in Aktion:
- **Chat-Einfärbung:** Bedrohungen werden mit rotem/orangem Verlauf und rotem Accent-Border umrandet.
- **Risk Badge:** Gefährlichen Usern wird ein Badge `[RISK XX%]` vorangestellt.
- **Blur Shield:** Doxxing-Nachrichten (IPs, Adressen, Telefonnummern) werden zensiert (geblurrt) und entblößen sich erst bei Mausberührung.
- **Link Inspector Tooltip:** Fahre mit der Maus über einen verkürzten Link (z.B. ein bit.ly-Link) und sieh sofort die echte Zieladresse und den Safe-Browsing-Status in einer Tooltip-Karte.
- **Usercard Injektion:** Klickst du im Twitch-Chat auf einen User, wird direkt in die Twitch-Usercard ein Dossier aus der Pi-Datenbank mit Mod-Notizen und einem Whitelist-Schalter injiziert!

---

## 🧪 Out-of-the-Box Demo ausprobieren

Falls du gerade keine Live-Verbindung zu Twitch hast, ist das System standardmäßig so konfiguriert, dass es **automatisch künstlichen Live-Chat-Traffic simuliert** (`SIMULATE_TRAFFIC=true`). 

Sobald du das Backend startest, das Dashboard öffnest oder die Extension auf Twitch lädst, siehst du sofort simulierte Vorfälle auf dem Bildschirm:
- Harmlose Nachrichten werden ungehindert geloggt.
- Links werden unverkürzt und geprüft (inkl. Phishing-Warnungen).
- Doxxing-Versuche (Adress-Leaks, IBANs, Telefonnummern) triggern augenblicklich **100% Risk** und blenden sich unlesbar aus.
- Toxische Chatnachrichten werden durch das neuronale Netz als `Toxicity` klassifiziert.
