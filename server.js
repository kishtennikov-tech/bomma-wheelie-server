// Bomma Wheelie online server. No dependencies: node server.js  (PORT env optional, default 8080)
// Players send {t:'s',id,d:{...}}; everyone else receives {t:'p',id,d} and {t:'l',id} when someone leaves.
const http=require('http'),crypto=require('crypto');
const PORT=process.env.PORT||8080, MAX=64;
const clients=new Set();
const server=http.createServer((q,r)=>{r.writeHead(200,{'content-type':'text/plain'});r.end('Bomma Wheelie server: '+clients.size+' online\n');});
function frame(str){const b=Buffer.from(str),n=b.length;let h;
  if(n<126)h=Buffer.from([0x81,n]);else if(n<65536){h=Buffer.alloc(4);h[0]=0x81;h[1]=126;h.writeUInt16BE(n,2);}
  else{h=Buffer.alloc(10);h[0]=0x81;h[1]=127;h.writeBigUInt64BE(BigInt(n),2);}
  return Buffer.concat([h,b]);}
function send(c,s){if(!c.socket.destroyed&&c.socket.writable)c.socket.write(frame(s));}
function drop(c){if(!clients.delete(c))return;if(c.id){const m=frame(JSON.stringify({t:'l',id:c.id}));for(const o of clients)if(!o.socket.destroyed)o.socket.write(m);}try{c.socket.destroy();}catch(e){}}
function onText(c,txt){
  let m;try{m=JSON.parse(txt);}catch(e){return;}
  if(m.t!=='s'||typeof m.id!=='string'||m.id.length>24||typeof m.d!=='object'||!m.d)return;
  const now=Date.now();if(now-c.last<30)return;c.last=now;c.id=m.id;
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
server.listen(PORT,()=>{
  console.log('\nBomma Wheelie server is running on port '+PORT);
  console.log('Вставь в игре (Онлайн вне Claude) один из адресов:');
  const ni=require('os').networkInterfaces();let any=false;
  for(const k in ni)for(const a of ni[k])if(a.family==='IPv4'&&!a.internal){console.log('   ws://'+a.address+':'+PORT);any=true;}
  if(!any)console.log('   ws://localhost:'+PORT);
  console.log('\nТелефон и компьютер должны быть в одной Wi-Fi сети. Для интернета нужен хостинг или туннель.\nОкно не закрывай, пока играете. Остановить: Ctrl+C\n');
});
