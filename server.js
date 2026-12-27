// Bomma Wheelie online server. PostgreSQL requires pg. Start with: node server.js  (PORT env optional, default 8080)
// Players send {t:'s',id,d:{...}}; everyone else receives {t:'p',id,d} and {t:'l',id} when someone leaves.
const http=require('http'),crypto=require('crypto');
const PORT=process.env.PORT||8080, MAX=64;
const clients=new Set();
const accounts=(()=>{
'use strict';
const crypto=require('node:crypto'), derive=require('node:util').promisify(crypto.scrypt);
const random=()=>crypto.randomBytes(32).toString('hex');
const digest=s=>crypto.createHash('sha256').update(s).digest('hex');
const sql='CREATE TABLE IF NOT EXISTS bw_profiles_v2 (id TEXT PRIMARY KEY, name TEXT NOT NULL, salt TEXT NOT NULL, secret TEXT NOT NULL, session_id TEXT UNIQUE, expires BIGINT, rev INTEGER NOT NULL, payload TEXT NOT NULL)';
async function connect(){
let run;
if(process.env.DATABASE_URL){
const pool=new (require('pg').Pool)({connectionString:process.env.DATABASE_URL,max:4,connectionTimeoutMillis:10000});
pool.on('error',()=>console.error('Database connection lost'));
run=async(q,...args)=>(await pool.query(q,args)).rows[0];
}else if(process.env.BW_SQLITE){
const db=new (require('node:sqlite').DatabaseSync)(process.env.BW_SQLITE);
db.exec('PRAGMA journal_mode=WAL');
run=async(q,...args)=>db.prepare(q.replace(/$\d+/g,'?')).get(...args);
}else throw Error('Missing storage');
await run(sql);return run;
}
let pending,busy=0;
const rates=new Map();
setInterval(()=>rates.clear(),60000).unref();
function pack(d){
if(!d||!/^\d{1,12}$/.test(d.coins)||!/^\d{1,2}$/.test(d.coinProgress)||!Number.isFinite(+d.best))throw Error();
const out={};
for(const k of ['coins','coinProgress','best','prog','eq','own','promoUsed']){
if(typeof d[k]!=='string'||d[k].length>16000)throw Error();
if(['prog','eq','own','promoUsed'].includes(k)){
const v=JSON.parse(d[k]);
if(!v||typeof v!=='object'||Array.isArray(v)!==['own','promoUsed'].includes(k)||Object.keys(v).some(x=>['proto','prototype','constructor'].includes(x)))throw Error();
}
out[k]=d[k];
}
return JSON.stringify(out);
}
return async function accounts(req,res){
res.setHeader('Access-Control-Allow-Origin','*');res.setHeader('Cache-Control','no-store');
const send=(o,status=200)=>{res.writeHead(status,{'Content-Type':'application/json'});res.end(JSON.stringify(o))};
const fail=(error,status=400)=>send({error},status);
if(req.method!=='POST')return fail('POST',405);
try{
const parts=[];let size=0;
for await(const part of req){if((size+=part.length)>65536)return fail('Слишком большой профиль',413);parts.push(part)}
const m=JSON.parse(Buffer.concat(parts).toString());
const auth=['register','login'].includes(m.t);
const key=(req.headers['x-forwarded-for']||req.socket.remoteAddress||'').split(',').pop().trim()+auth;
const count=(rates.get(key)||0)+1;rates.set(key,count);
if(count>(auth?16:150)||busy>=4)return fail('Повтори через минуту',429);
const run=await(pending??=connect().catch(e=>{pending=null;throw e}));
const now=Date.now(),bad=()=>fail('Войди снова. Возможно, аккаунт открыт на другом устройстве.',401);
if(auth){
const name=typeof m.name==='string'?m.name.normalize('NFKC').trim():'',id=name.toLowerCase();
if(!/^[\p{L}\p{N}-]{1,12}$/u.test(name)||id.replace(/[-]/g,'')==='cheekyflips'||typeof m.password!=='string'||m.password.length<8||m.password.length>128)return fail('Ник до 12 букв или цифр. Пароль от 8 до 128 символов.');
const create=m.t==='register',a=create?null:await run('SELECT * FROM bw_profiles_v2 WHERE id=$1',id);
const salt=a?.salt||random(),token=random(),expires=now+2592000000;
let hash;
busy++;
try{hash=await derive(m.password,salt,64,{N:32768,r:8,p:3,maxmem:67108864})}finally{busy--}
let row;
if(create){
row=await run('INSERT INTO bw_profiles_v2 VALUES ($1,$2,$3,$4,$5,$6,1,$7) ON CONFLICT(id) DO NOTHING RETURNING *',id,name,salt,hash.toString('hex'),digest(token),expires,pack(m.data));
if(!row)return fail('Ник аккаунта занят',409);
}else{
if(!a||!crypto.timingSafeEqual(hash,Buffer.from(a.secret,'hex')))return fail('Неверный ник или пароль',401);
row=await run('UPDATE bw_profiles_v2 SET session_id=$1,expires=$2 WHERE id=$3 RETURNING *',digest(token),expires,id);
}
return send({name:row.name,token,rev:row.rev,data:JSON.parse(row.payload)});
}
if(typeof m.token!=='string'||m.token.length!==64)return bad();
const h=digest(m.token);
if(m.t==='logout'){await run('UPDATE bw_profiles_v2 SET session_id=NULL WHERE session_id=$1',h);return send({ok:true})}
if(m.t==='save'&&Number.isSafeInteger(m.rev)){
const row=await run('UPDATE bw_profiles_v2 SET payload=$1,rev=rev+1 WHERE session_id=$2 AND expires>$3 AND rev=$4 RETURNING rev',pack(m.data),h,now,m.rev);
if(row)return send(row);
}
const a=await run('SELECT name,rev,payload FROM bw_profiles_v2 WHERE session_id=$1 AND expires>$2',h,now);
if(!a)return bad();
if(m.t==='resume')return send({name:a.name,rev:a.rev,data:JSON.parse(a.payload)});
return fail('Версия изменилась. Войди заново для загрузки.',409);
}catch(e){fail('Проверь данные профиля и настройку базы на сервере',503)}
};

})();
const server=http.createServer((q,r)=>{if(q.url==="/v2/account")return accounts(q,r);r.writeHead(200,{'content-type':'text/plain'});r.end('Bomma Wheelie server: '+clients.size+' online\n');});
function frame(str){const b=Buffer.from(str),n=b.length;let h;
if(n<126)h=Buffer.from([0x81,n]);else if(n<65536){h=Buffer.alloc(4);h[0]=0x81;h[1]=126;h.writeUInt16BE(n,2);}
else{h=Buffer.alloc(10);h[0]=0x81;h[1]=127;h.writeBigUInt64BE(BigInt(n),2);}
return Buffer.concat([h,b]);}
function send(c,s){if(!c.socket.destroyed&&c.socket.writable)c.socket.write(frame(s));}
function drop(c){if(!clients.delete(c))return;if(c.id){const m=frame(JSON.stringify({t:'l',id:c.id}));for(const o of clients)if(!o.socket.destroyed)o.socket.write(m);}try{c.socket.destroy();}catch(e){}}
function onText(c,txt){
let m;try{m=JSON.parse(txt);}catch(e){return;}
if(!m)return;
if(m.t==='chat'&&c.nick&&typeof m.text==='string'){
const text=m.text.trim().slice(0,180);
if(!text||Date.now()-(c.chatTime||0)<950)return;
c.chatTime=Date.now();
const line=JSON.stringify({t:'chat',name:c.nick,text});
for(const o of clients)if(o.socket.writableLength<32768)send(o,line);
return;
}
if(m.t!=='s'||typeof m.id!=='string'||m.id.length>24||typeof m.d!=='object'||!m.d)return;
const now=Date.now();if(now-c.last<30)return;c.last=now;c.id=m.id;
c.nick=typeof m.d.nm==='string'?m.d.nm.slice(0,12):'Игрок';
const out=frame(JSON.stringify({t:'p',id:m.id,d:m.d}));
for(const o of clients)if(o!==c&&!o.socket.destroyed&&o.socket.writable)o.socket.write(out);
}
server.on('upgrade',(req,socket)=>{
const key=req.headers['sec-websocket-key'];
if(!key||clients.size>=MAX){socket.destroy();return;}
const acc=crypto.createHash('sha1').update(key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+acc+'\r\n\r\n');
socket.setNoDelay(true);
const c={socket,id:null,last:0,buf:Buffer.alloc(0),frag:null};clients.add(c);
socket.on('data',d=>{
c.buf=Buffer.concat([c.buf,d]);if(c.buf.length>1<<16){drop(c);return;}
for(;;){
const b=c.buf;if(b.length<2)break;
const op=b[1]&127;let len=op,off=2;
if(len===126){if(b.length<4)break;len=b.readUInt16BE(2);off=4;}else if(len===127){if(b.length<10)break;len=Number(b.readBigUInt64BE(2));off=10;}
const masked=b[1]&128;if(!masked){drop(c);return;}
if(b.length<off+4+len)break;
const mask=b.slice(off,off+4),p=Buffer.from(b.slice(off+4,off+4+len));for(let i=0;i<len;i++)p[i]^=mask[i&3];
c.buf=b.slice(off+4+len);
const code=b[0]&15;
if(code===8){drop(c);return;}
if(code===9){socket.write(Buffer.concat([Buffer.from([0x8A,Math.min(len,125)]),p.slice(0,125)]));}
else if(code===1)onText(c,p.toString());
}
});
socket.on('close',()=>drop(c));socket.on('error',()=>drop(c));
});
server.listen(PORT,()=>console.log('BommaWheelie port',PORT));
