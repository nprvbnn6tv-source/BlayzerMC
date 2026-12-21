# BlayzerMC — sito e autenticazione

## File
- `public/index.html`: homepage BlayzerMC.
- `public/register.html`: registrazione libera con nickname e password.
- `public/login.html`: accesso.
- `server.js`: API, sessioni e controlli server-side.
- PostgreSQL: utenti e sessioni.

## Configurazione Render
1. Crea un database PostgreSQL su Render e copia l'Internal Database URL.
2. Crea un Web Service collegato a questo repository.
3. Build Command: `npm install`
4. Start Command: `npm start`
5. Aggiungi le variabili:
   - `DATABASE_URL`: Internal Database URL del database Render.
   - `SESSION_SECRET`: stringa casuale lunga almeno 32 caratteri.
   - `BOOTSTRAP_ADMIN_NICK`: nickname Founder iniziale (3-16 caratteri, lettere/numeri/_).
   - `BOOTSTRAP_ADMIN_PASSWORD`: password temporanea iniziale di almeno 12 caratteri.
6. Dopo il primo deploy riuscito, elimina `BOOTSTRAP_ADMIN_PASSWORD` dalle variabili di ambiente. L'account Founder viene creato una sola volta e non viene sovrascritto.

## Sicurezza
Le password sono hashate con bcrypt (12 round). Le sessioni sono conservate in PostgreSQL e usano cookie HttpOnly/SameSite. I nuovi account ricevono sempre il ruolo `player`. L'assegnazione dei gradi è protetta da un controllo server-side riservato al ruolo `founder`.

Prima di pubblicare: usa password uniche e robuste, conserva le variabili segrete fuori da GitHub e non condividere screenshot contenenti segreti. Il sito non è online finché Render non ha completato il deploy e `/health` risponde correttamente.
