const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PIN = process.env.ADMIN_PIN;
const SESSION_SECRET = process.env.SESSION_SECRET;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'justice.sqlite');

if (!ADMIN_PIN || !SESSION_SECRET) {
  console.error('Set ADMIN_PIN and SESSION_SECRET environment variables before starting.');
  process.exit(1);
}
require('fs').mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS publications (
 id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, issuer TEXT NOT NULL,
 date TEXT NOT NULL, body TEXT NOT NULL, url TEXT, published INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS judges (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, rank TEXT NOT NULL, notes TEXT
);
CREATE TABLE IF NOT EXISTS requests (
 id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT NOT NULL, file_link TEXT,
 details TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '200kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/api/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false }));

function sign(payload) {
 const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
 const sig = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
 return data + '.' + sig;
}
function valid(token) {
 if (!token) return false;
 const [data, sig] = token.split('.');
 if (!data || !sig) return false;
 const expected = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest();
 let actual; try { actual = Buffer.from(sig, 'base64url'); } catch { return false; }
 if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return false;
 try { const p = JSON.parse(Buffer.from(data, 'base64url').toString()); return p.exp > Date.now(); } catch { return false; }
}
function auth(req, res, next) {
 if (!valid(req.cookies?.justice_session || parseCookies(req.headers.cookie).justice_session)) return res.status(401).json({error:'يلزم تسجيل الدخول'});
 next();
}
function parseCookies(header='') {
 return Object.fromEntries(header.split(';').map(v=>v.trim().split(/=(.*)/s).slice(0,2)).filter(x=>x.length===2).map(([k,v])=>[k,decodeURIComponent(v)]));
}
const id = () => crypto.randomUUID();
const clean = v => typeof v === 'string' ? v.trim() : '';
const isUrl = v => !v || /^https:\/\/\S+$/i.test(v);

app.post('/api/login', (req,res) => {
 if (clean(req.body.pin) !== ADMIN_PIN) return res.status(401).json({error:'رمز الدخول غير صحيح'});
 const token = sign({ exp: Date.now() + 8 * 60 * 60 * 1000 });
 res.setHeader('Set-Cookie', `justice_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800${process.env.NODE_ENV==='production'?'; Secure':''}`);
 res.json({ok:true});
});
app.post('/api/logout', (req,res) => {
 res.setHeader('Set-Cookie', 'justice_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
 res.json({ok:true});
});
app.get('/api/me', auth, (req,res)=>res.json({ok:true}));

app.post('/api/requests', (req,res) => {
 const {type,name,details,fileLink} = req.body || {};
 const needsLink = ['تسجيل قضية','طلب محكمة'].includes(type);
 if (!['تسجيل قضية','طلب محكمة','اعتراض على حكم','طلب استئناف','شكوى','طلب عام'].includes(type) || !clean(name) || !clean(details) || (needsLink && !isUrl(fileLink)) || (needsLink && !clean(fileLink)) || (!needsLink && fileLink)) return res.status(400).json({error:'تحقق من بيانات الطلب ورابط الملف'});
 const requestId=id();
 db.prepare('INSERT INTO requests(id,type,name,file_link,details) VALUES(?,?,?,?,?)').run(requestId,type,clean(name),needsLink?clean(fileLink):null,clean(details));
 res.json({ok:true,id:requestId});
});
app.get('/api/publications', (req,res) => {
 const items=db.prepare('SELECT id,kind,title,issuer,date,body,url,published FROM publications WHERE published=1 ORDER BY date DESC,created_at DESC').all().map(x=>({...x,published:!!x.published}));
 res.json({items});
});
app.get('/api/admin/publications',auth,(req,res)=>{
 const items=db.prepare('SELECT * FROM publications ORDER BY created_at DESC').all().map(x=>({...x,published:!!x.published}));
 res.json({items});
});
app.post('/api/admin/publications',auth,(req,res)=>{
 const d=req.body||{};
 if(!['judgment','circular'].includes(d.kind)||!clean(d.title)||!clean(d.issuer)||!clean(d.date)||!clean(d.body)||!isUrl(d.url))return res.status(400).json({error:'أكمل بيانات المنشور وتأكد من الرابط (HTTPS)'});
 const newId=id();
 db.prepare('INSERT INTO publications(id,kind,title,issuer,date,body,url,published) VALUES(?,?,?,?,?,?,?,?)').run(newId,d.kind,clean(d.title),clean(d.issuer),clean(d.date),clean(d.body),clean(d.url)||null,d.published?1:0);
 res.json({ok:true,id:newId});
});
app.put('/api/admin/publications/:id',auth,(req,res)=>{
 const d=req.body||{};
 if(!['judgment','circular'].includes(d.kind)||!clean(d.title)||!clean(d.issuer)||!clean(d.date)||!clean(d.body)||!isUrl(d.url))return res.status(400).json({error:'بيانات المنشور غير مكتملة'});
 const result=db.prepare('UPDATE publications SET kind=?,title=?,issuer=?,date=?,body=?,url=?,published=? WHERE id=?').run(d.kind,clean(d.title),clean(d.issuer),clean(d.date),clean(d.body),clean(d.url)||null,d.published?1:0,req.params.id);
 if(!result.changes)return res.status(404).json({error:'المنشور غير موجود'});
 res.json({ok:true});
});
app.delete('/api/admin/publications/:id',auth,(req,res)=>{db.prepare('DELETE FROM publications WHERE id=?').run(req.params.id);res.json({ok:true})});
app.get('/api/admin/judges',auth,(req,res)=>res.json({items:db.prepare('SELECT * FROM judges ORDER BY rowid DESC').all()}));
app.post('/api/admin/judges',auth,(req,res)=>{
 const d=req.body||{};if(!clean(d.name)||!clean(d.rank))return res.status(400).json({error:'أدخل اسم القاضي والمنصب'});
 const judgeId=id();db.prepare('INSERT INTO judges(id,name,rank,notes) VALUES(?,?,?,?)').run(judgeId,clean(d.name),clean(d.rank),clean(d.notes));res.json({ok:true,id:judgeId});
});
app.delete('/api/admin/judges/:id',auth,(req,res)=>{db.prepare('DELETE FROM judges WHERE id=?').run(req.params.id);res.json({ok:true})});
app.get('/api/admin/requests',auth,(req,res)=>res.json({items:db.prepare('SELECT * FROM requests ORDER BY created_at DESC').all()}));
app.delete('/api/admin/requests/:id',auth,(req,res)=>{db.prepare('DELETE FROM requests WHERE id=?').run(req.params.id);res.json({ok:true})});

app.listen(PORT,()=>console.log(`Nice City Justice portal listening on ${PORT}`));
