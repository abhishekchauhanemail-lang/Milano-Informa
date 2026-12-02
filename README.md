# cosa serve Milano (c ti S) — Pacchetto Tecnico Completo

Brand definitivo: **cosa serve Milano** — *orientamento & consulenza diretta*
Architettura scalabile per replicare il format su tutti i capoluoghi di regione italiani (Torino, Bologna, Roma, Napoli, ecc.) mantenendo il monogramma centrale **c ti S** e personalizzando città, stemma e colori locali.

## Modello Operativo (2-Step)
1. **Step 1 (Gratuito — Orientamento Strutturato):** L'utente seleziona cosa deve fare a Milano e consulta la scheda informativa generica con portale comunale di riferimento, credenziali e requisiti di base.
2. **Step 2 (A Pagamento — Contatto & Consulenza Diretta):** L'utente inserisce i dettagli specifici del proprio caso (via, metratura, capienza, vincoli, date) e attiva il contatto diretto per ricevere una consulenza mirata personalizzata (esclusa la compilazione/invio telematico delle istanze).

## Contenuto dell'Archivio (`Cosa_Serve_Milano_Handover_Codice.zip`)
- `assets/logo_cosa_serve_milano.jpg`: Logo ufficiale definitivo con monogramma **c ti S**, scudo di Milano, sfondo grigio chiaro arrotondato e payoff *orientamento & consulenza diretta*.
- `web/index.html`: Interfaccia Web responsive con palette Milano (rosso `#C8102E`, bianco, grigio antracite `#3A3D42` e grigio morbido `#A6A9AE`), 54 schede filtrabili per obiettivo, finestra modale a 2 step e Mappa Eventi Milano.
- `admin/admin_prezzi.html`: Pannello Amministratore per modificare autonomamente prezzi e livelli di consulenza.
- `mobile/CosaServeMilanoApp.jsx`: Schermata React Native / Expo con badge monogramma **c ti S** e catalogo sincronizzato.
- `data/pratiche_cosa_serve_milano.json` e `data/config_prezzi.json`: Database master con le 54 schede e regole tariffarie.
- `docs/cosa_serve_milano_catalogo_pratiche.xlsx`: Foglio Excel master con catalogo completo, formattazione condizionale e menu a tendina.
