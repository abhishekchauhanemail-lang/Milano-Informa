# cosa serve Milano (c ti S) — Catalogo 54 Pratiche & Listino 3 Livelli

Brand: **cosa serve Milano** — *orientamento & consulenza diretta*
Catalogo completo delle **54 procedure (`#01`–`#54`)** attraverso gli **11 portali/verticali** del Comune di Milano, strutturato secondo l'**Architettura Tariffaria Ibrida a 3 Livelli**.

## Architettura a 3 Livelli
1. **Livello 1 – Info Free (`0 €`)**: Guida orientativa pubblica sempre accessibile su tutte le 54 pratiche (nomenclatura ufficiale, cos'è e come funziona, ordine cronologico delle attività, documenti necessari di base).
2. **Livello 2 – Dettaglio Procedurale**:
   - **Livello 2A – Scheda Singola On-Demand (`19 €` Standard / `39 €` Complessa)**: Sblocco una tantum per singola pratica con portale di riferimento, verifiche preliminari Due Diligence, allegati tecnici obbligatori e formati (`.p7m`, CAD, asseverazioni), tempi e criticità Milano, checklist operativa esecutiva, modulistica procure/deleghe e pre-check documentale.
   - **Livello 2B – Abbonamento Base (`29 €/mese`)**: Accesso illimitato a tutte le 54 checklist operative avanzate, alert scadenze (`CUP, TARI, rinnovi OSP/insegne`) e sconto `10%` sugli incarichi.
   - **Livello 2C – Abbonamento Pro (`59 €/mese`)**: Tutto il Piano Base + `2 pre-verifiche documentali mensili` incluse, modulistica tecnica editabile e corsia prioritaria preventivi.
3. **Livello 3 – Incarico Procedurale (`Preventivo su misura`)**: Forbice previsionale indicativa del solo onorario professionale e form dedicato *"Richiedi Preventivo su Misura"* per la presa in carico integrale (escluse spese vive enti terzi PagoPA/ATS/bolli/VV.F./ARPA/CUP/SUE, Cassa Previdenziale 4%/5% e IVA 22%).

## Struttura del Progetto
- `web/index.html`: Portale Web pubblico con 54 schede, filtri per i 11 portali e complessità (`Standard` / `Complessa`), modale a 3 schede, vista Piani & Abbonamenti, Mappa Eventi Milano e popup Admin Login (`Andrea` / `Villa`).
- `admin/admin_prezzi.html`: Pannello Amministratore protetto per la gestione live di complessità, tariffe Livello 2, forbici min-max Livello 3 e note tariffarie.
- `mobile/CosaServeMilanoApp.jsx`: Componente React Native / Expo sincronizzato con il catalogo a 3 livelli.
- `data/pratiche_cosa_serve_milano.json` e `data/config_prezzi.json`: Master data JSON delle 54 pratiche, 11 portali e listino a 3 livelli.
- `server.js` / `scripts/build.mjs` / `vercel.json`: Server Express 5 (porta `3000`) e build statica in `public/` compatibile Vercel.
