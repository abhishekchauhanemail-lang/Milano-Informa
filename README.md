# MILANO INFORMA — Pacchetto Tecnico di Passaggio Consegne (Handover)

Questo pacchetto contiene tutti i file di codice, la base dati completa delle **54 pratiche del Comune di Milano** (incluse le verticali **GeoWorks / GeoPost Sottosuolo** e **SUEV / SUAP Eventi e Manifestazioni**), il pannello amministratore per il controllo autonomo dei prezzi e i componenti Web & Mobile aggiornati dal precedente brand *Milano Semplice* a **Milano Informa**.

---

## Struttura del Pacchetto (`Milano_Informa_Handover_Codice.zip`)

1. **`/data/pratiche_milano_informa.json`**
   - Database master in formato JSON pronto per l'importazione su PostgreSQL / Firebase / Supabase o consumo diretto via API REST.
   - Contiene tutte le 54 pratiche (`PRAT-001` -> `PRAT-054`) mappate per portale comunale, URL istituzionale, area tematica, categoria utente target, livello di complessità (`Bassa`, `Media`, `Alta`), credenziali richieste, pacchetto servizio e tariffa base.
2. **`/data/config_prezzi.json`**
   - Configurazione iniziale del motore prezzi amministratore (sconto bundle eventi 15%, supplemento urgenza 25%, stato attivazione singole voci).
3. **`/web/index.html`**
   - Applicazione Web completa di **Milano Informa** (HTML5 + CSS3 + Vanilla JS senza dipendenze esterne, apribile subito in browser).
   - Include:
     - Ricerca full-text e filtri combinati per **Portale (11)**, **Categoria Utente** e **Livello di Complessità**.
     - **Configuratore Eventi Milano (Wizard):** calcola automaticamente le pratiche obbligatorie (SUEV, OSP, Safety & Security, CVLPS, Somministrazione, Acustica, Viabilità Polizia Locale, Soprintendenza, AMSA/A2A) e applica lo sconto bundle del 15%.
     - Sincronizzazione live con le tariffe modificate dal Pannello Admin (`localStorage`).
4. **`/admin/admin_prezzi.html`**
   - Pannello di controllo amministratore per modificare in autonomia prezzi, pacchetti (`Guida Rapida`, `Guida + Verifica`, `Consulenza Completa`) ed esportare il listino aggiornato in JSON per il backend.
5. **`/mobile/MilanoInformaApp.jsx`**
   - Componente schermata principale per app **React Native / Expo** (iOS & Android) collegato direttamente al catalogo JSON di **Milano Informa**, con filtri orizzontali per portale, tab complessità e flusso richiesta preventivo.
6. **`/docs/milano_informa_catalogo_pratiche-v3.xlsx`**
   - Foglio di calcolo master con le 54 pratiche, formattazione condizionale, menu a tendina e scheda *Dashboard & Architettura* con grafici e riepiloghi analitici.

---

## Indicazioni per l'Ingegnere Informatico

- **Rebranding completo:** Tutti i riferimenti a *Milano Semplice* sono stati sostituiti con **Milano Informa** (palette istituzionale Navy `#1B365D` / Slate `#2C5282` / Accento Ambra `#D97706`).
- **Single Source of Truth:** Collegare sia il frontend Web sia l'app Mobile all'endpoint API alimentato da `pratiche_milano_informa.json` e `config_prezzi.json` affinché ogni variazione effettuata dall'amministratore nel pannello prezzi si rifletta istantaneamente su entrambe le piattaforme.
- **Sviluppi successivi consigliati:**
  1. Collegamento del pannello `/admin/admin_prezzi.html` a un backend autenticato (es. Supabase / Node.js + PostgreSQL).
  2. Integrazione gateway di pagamento (Stripe / PagoPA / bonifico) al termine del flusso *Richiedi Pratica* e del *Configuratore Eventi*.
  3. Caricamento documentale lato cliente per le pratiche con pacchetto *Guida + Verifica* e *Consulenza Completa*.
