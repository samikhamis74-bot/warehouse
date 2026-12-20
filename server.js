const express=require('express'),crypto=require('crypto'),fs=require('fs'),path=require('path');
const PORT=process.env.PORT||3000,DIR=process.env.DATA_DIR||path.join(__dirname,'data'),FILE=path.join(DIR,'db.json');
const SECRET=process.env.SECRET||(()=>{console.warn('SECRET غير مضبوط: الجلسات هتتلغي مع كل إعادة تشغيل');return crypto.randomBytes(32).toString('hex')})();
const KEY=process.env.ANTHROPIC_API_KEY,MODEL=process.env.MODEL||'claude-sonnet-5-5';
const PROMPT=`هذه صورة ورقة استلام بضاعة (فاتورة) وصلت لمخزن. اقرأها بدقة. لو الورقة بلغة غير العربية ترجم أسماء الأصناف للعربية البسيطة المستخدمة في المخازن (مثال: Pepsi=بيبسي، Sugar=سكر، Chocolate=شوكولاتة). أرجع JSON فقط بدون أي شرح بالشكل:
{"invoice":"رقم الفاتورة أو فارغ","date":"تاريخ الورقة أو فارغ","translated":true أو false حسب هل كانت الورقة بغير العربية,"items":[{"name":"اسم الصنف بالعربي","unit":"الوحدة بالعربي مثل قطعة أو كرتونة","qty":رقم الكمية,"price":رقم سعر الوحدة أو 0}]}
اكتب كل صنف في الورقة، ولا تخترع أصنافاً غير موجودة. الأرقام بالإنجليزية.`;
fs.mkdirSync(DIR,{recursive:true});
const hash=(c,s)=>crypto.scryptSync(String(c),s,32).toString('hex');
const mk=(name,code,admin)=>{const salt=crypto.randomBytes(8).toString('hex');return{name,salt,hash:hash(code,salt),admin:!!admin}};
let db;try{db=JSON.parse(fs.readFileSync(FILE,'utf8'))}catch{db={version:1,state:{items:[],log:[],receipts:[]},users:[]}}
if(!db.users.length){const code=process.env.ADMIN_CODE||String(Math.floor(100000+Math.random()*900000));db.users.push(mk(process.env.ADMIN_NAME||'SAMI',code,true));console.log('تم إنشاء المدير:',db.users[0].name,'الكود:',code);}
let lastBackup='';
function persist(){const d=new Date().toISOString().slice(0,10);if(d!==lastBackup&&fs.existsSync(FILE)){fs.copyFileSync(FILE,path.join(DIR,'backup-'+d+'.json'));lastBackup=d}
  fs.writeFileSync(FILE+'.tmp',JSON.stringify(db));fs.renameSync(FILE+'.tmp',FILE)}
persist();
const sign=p=>{const b=Buffer.from(JSON.stringify(p)).toString('base64url');return b+'.'+crypto.createHmac('sha256',SECRET).update(b).digest('base64url')};
function verify(t){const[b,s]=String(t||'').split('.');if(!b||!s)return null;const ok=crypto.createHmac('sha256',SECRET).update(b).digest('base64url');
  if(s.length!==ok.length||!crypto.timingSafeEqual(Buffer.from(s),Buffer.from(ok)))return null;const p=JSON.parse(Buffer.from(b,'base64url'));
  if(p.exp<Date.now())return null;return db.users.find(u=>u.name===p.n)||null}
const pub=u=>({name:u.name,admin:u.admin});
const app=express();app.use(express.json({limit:'12mb'}));
const tries=new Map();
app.post('/api/login',(req,res)=>{const ip=req.ip,t=tries.get(ip)||{n:0,at:Date.now()};if(Date.now()-t.at>9e5){t.n=0;t.at=Date.now()}
  if(t.n>=10)return res.status(429).json({error:'محاولات كتير، استنى شوية'});
  const u=db.users.find(x=>x.name.toLowerCase()===String(req.body.name||'').toLowerCase());
  if(!u||hash(req.body.code||'',u.salt)!==u.hash){t.n++;tries.set(ip,t);return res.status(401).json({error:'الاسم أو الكود غلط'})}
  res.json({token:sign({n:u.name,exp:Date.now()+30*864e5}),user:pub(u)})});
app.use('/api',(req,res,next)=>{if(req.path==='/login')return next();const u=verify((req.headers.authorization||'').replace('Bearer ',''));
  if(!u)return res.status(401).json({error:'سجّل دخول'});req.user=u;next()});
const admin=(req,res,next)=>req.user.admin?next():res.status(403).json({error:'للمدير فقط'});
app.get('/api/me',(req,res)=>res.json({user:pub(req.user)}));
app.get('/api/state',(req,res)=>res.json({version:db.version,state:db.state}));
app.put('/api/state',(req,res)=>{const{version,state}=req.body||{};
  if(!state||!Array.isArray(state.items)||!Array.isArray(state.log)||!Array.isArray(state.receipts))return res.status(400).json({error:'بيانات غلط'});
  if(version!==db.version)return res.status(409).json({version:db.version,state:db.state});
  if(!req.user.admin&&(state.items.length<db.state.items.length||state.receipts.length<db.state.receipts.length||state.log.length<db.state.log.length))return res.status(403).json({error:'للمدير فقط'});
  db.state=state;db.version++;persist();res.json({version:db.version})});
app.get('/api/users',admin,(req,res)=>res.json({users:db.users.map(pub)}));
app.post('/api/users',admin,(req,res)=>{const n=String(req.body.name||'').trim(),c=String(req.body.code||'').trim();
  if(!n||c.length<4)return res.status(400).json({error:'الاسم مطلوب والكود 4 أرقام/حروف على الأقل'});
  if(db.users.some(u=>u.name.toLowerCase()===n.toLowerCase()))return res.status(400).json({error:'الاسم موجود'});
  db.users.push(mk(n,c,req.body.admin));persist();res.json({users:db.users.map(pub)})});
app.delete('/api/users/:n',admin,(req,res)=>{if(req.params.n===req.user.name)return res.status(400).json({error:'مينفعش تحذف نفسك'});
  db.users=db.users.filter(u=>u.name!==req.params.n);persist();res.json({users:db.users.map(pub)})});
app.post('/api/scan',async(req,res)=>{if(!KEY)return res.status(500).json({error:'مفتاح ANTHROPIC_API_KEY غير مضبوط على الخادم'});
  try{const r=await fetch('https://api.anthropic.com/v1/messages',{method:'POST',headers:{'content-type':'application/json','x-api-key':KEY,'anthropic-version':'2023-06-01'},
    body:JSON.stringify({model:MODEL,max_tokens:4000,messages:[{role:'user',content:[{type:'image',source:{type:'base64',media_type:'image/jpeg',data:req.body.image}},{type:'text',text:PROMPT}]}]})});
    const j=await r.json();if(!r.ok)return res.status(502).json({error:j.error?.message||'خطأ من خدمة القراءة'});
    const t=(j.content||[]).map(c=>c.text||'').join('');const m=t.match(/\{[\s\S]*\}/);if(!m)return res.status(422).json({error:'مقدرتش أقرا الورقة'});
    res.json(JSON.parse(m[0]))}catch(e){res.status(500).json({error:'تعذرت قراءة الورقة'})}});
const PAGE=fs.readFileSync(path.join(__dirname,'index.html'),'utf8');
app.get('/',(req,res)=>res.type('html').send(PAGE));
app.listen(PORT,()=>console.log('http://localhost:'+PORT));
