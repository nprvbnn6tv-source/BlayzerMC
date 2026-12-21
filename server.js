import express from "express";
import session from "express-session";
import pg from "pg";
import bcrypt from "bcryptjs";
import connectPgSimple from "connect-pg-simple";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const { Pool } = pg;
if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL non configurata");
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) throw new Error("Impostare SESSION_SECRET con almeno 32 caratteri casuali");
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false }
});
const PgSession = connectPgSimple(session);

app.set("trust proxy", 1);
app.use(express.json({ limit: "10kb" }));
app.use(session({
  store: new PgSession({ pool, createTableIfMissing: true }),
  name: "blayzermc.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: "auto", sameSite: "lax", maxAge: 1000*60*60*24*7 }
}));

await pool.query(`
CREATE TABLE IF NOT EXISTS users (
 id BIGSERIAL PRIMARY KEY,
 nickname VARCHAR(16) NOT NULL,
 nickname_lower VARCHAR(16) NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 role VARCHAR(20) NOT NULL DEFAULT 'player' CHECK (role IN ('player','trainee','helper','sr.helper','mod','sr.mod','builder','sr builder','dev','sr.dev','admin','sr.admin','owner','founder')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)`);

const adminNick = process.env.BOOTSTRAP_ADMIN_NICK;
const adminPassword = process.env.BOOTSTRAP_ADMIN_PASSWORD;
if (adminNick && adminPassword) {
  const clean = adminNick.trim();
  if (/^[A-Za-z0-9_]{3,16}$/.test(clean) && adminPassword.length >= 12) {
    const hash = await bcrypt.hash(adminPassword, 12);
    await pool.query(`INSERT INTO users(nickname,nickname_lower,password_hash,role)
      VALUES($1,lower($1),$2,'founder') ON CONFLICT(nickname_lower) DO NOTHING`, [clean, hash]);
  } else console.warn("Bootstrap admin non creato: nickname o password non validi.");
}

const roles = ["player","trainee","helper","sr.helper","mod","sr.mod","builder","sr builder","dev","sr.dev","admin","sr.admin","owner","founder"];
const safeUser = u => ({ id:u.id, nickname:u.nickname, role:u.role });
function requireAuth(req,res,next){ if(!req.session.user) return res.status(401).json({error:"Devi effettuare l'accesso."}); next(); }
function requireFounder(req,res,next){ if(req.session.user?.role!=="founder") return res.status(403).json({error:"Permesso riservato al Founder."}); next(); }

app.post("/api/register", async (req,res)=>{
  try {
    const nickname = String(req.body.nickname ?? "").trim();
    const password = String(req.body.password ?? "");
    if (!/^[A-Za-z0-9_]{3,16}$/.test(nickname)) return res.status(400).json({error:"Nickname: 3-16 caratteri, solo lettere, numeri e _."});
    if (password.length < 8 || password.length > 72) return res.status(400).json({error:"La password deve contenere almeno 8 caratteri."});
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query("INSERT INTO users(nickname,nickname_lower,password_hash,role) VALUES($1,lower($1),$2,'player') RETURNING id,nickname,role", [nickname,hash]);
    req.session.user = safeUser(result.rows[0]);
    res.status(201).json({user:req.session.user});
  } catch(e) {
    if (e.code === "23505") return res.status(409).json({error:"Questo nickname è già registrato."});
    console.error(e); res.status(500).json({error:"Errore durante la registrazione."});
  }
});
app.post("/api/login", async (req,res)=>{
  try {
    const nickname = String(req.body.nickname ?? "").trim();
    const password = String(req.body.password ?? "");
    const result = await pool.query("SELECT id,nickname,role,password_hash FROM users WHERE nickname_lower=lower($1)",[nickname]);
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({error:"Nickname o password non corretti."});
    req.session.regenerate(err=>{
      if(err) return res.status(500).json({error:"Errore durante l'accesso."});
      req.session.user = safeUser(user);
      req.session.save(saveErr=> saveErr ? res.status(500).json({error:"Errore durante l'accesso."}) : res.json({user:req.session.user}));
    });
  } catch(e){ console.error(e); res.status(500).json({error:"Errore durante l'accesso."}); }
});
app.get("/api/me",(req,res)=>res.json({user:req.session.user || null}));
app.post("/api/logout",(req,res)=>req.session.destroy(()=>{res.clearCookie("blayzermc.sid");res.json({ok:true});}));
app.get("/api/admin/users",requireAuth,requireFounder,async(req,res)=>{
  const result=await pool.query("SELECT id,nickname,role,created_at FROM users ORDER BY created_at DESC");
  res.json({users:result.rows});
});
app.patch("/api/admin/users/:id/role",requireAuth,requireFounder,async(req,res)=>{
  const role=String(req.body.role ?? "");
  if(!roles.includes(role)) return res.status(400).json({error:"Grado non valido."});
  const result=await pool.query("UPDATE users SET role=$1 WHERE id=$2 RETURNING id,nickname,role",[role,req.params.id]);
  if(!result.rowCount) return res.status(404).json({error:"Utente non trovato."});
  res.json({user:result.rows[0]});
});
app.get("/health",(req,res)=>res.json({ok:true,service:"BlayzerMC"}));
app.use(express.static(path.join(__dirname,"public")));
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));

const port=Number(process.env.PORT || 10000);
app.listen(port,"0.0.0.0",()=>console.log(`BlayzerMC in ascolto sulla porta ${port}`));
