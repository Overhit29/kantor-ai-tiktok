const http=require('node:http'),fs=require('node:fs'),crypto=require('node:crypto');
const port=process.env.PORT||3000, base=(process.env.PUBLIC_URL||'').replace(/\/$/,'');
const key=process.env.TIKTOK_CLIENT_KEY, secret=process.env.TIKTOK_CLIENT_SECRET;
const redirect=base+'/callback';
const sessions=new Map();
const random=()=>crypto.randomBytes(32).toString('hex');
const secure=base.startsWith('https://');
function send(res,status,body,type='text/plain; charset=utf-8'){res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(body)}
function cookie(res,id){res.setHeader('Set-Cookie',`studio_session=${id}; HttpOnly; SameSite=Lax; Path=/; Max-Age=3600${secure?'; Secure':''}`)}
http.createServer(async(req,res)=>{try{
const u=new URL(req.url,'http://localhost'); const id=(req.headers.cookie||'').split('; ').find(x=>x.startsWith('studio_session='))?.split('=')[1]; let s=sessions.get(id);if(s&&s.expires<Date.now()){sessions.delete(id);s=null}
if(req.method!=='GET')return send(res,405,'Method not allowed');
if(u.pathname==='/'){let html=fs.readFileSync(__dirname+'/index.html','utf8');return send(res,200,html,'text/html; charset=utf-8')}
if(u.pathname==='/auth/status')return send(res,200,JSON.stringify({connected:!!s?.token,configured:!!(key&&secret&&secure)}),'application/json');
if(u.pathname==='/login'){
if(!key||!secret||!secure)return send(res,503,'Konfigurasi server belum lengkap. Isi PUBLIC_URL HTTPS, TIKTOK_CLIENT_KEY dan TIKTOK_CLIENT_SECRET di hosting.');
const sid=random(),state=random();sessions.set(sid,{state,expires:Date.now()+3600000});cookie(res,sid);
const auth=new URL('https://www.tiktok.com/v2/auth/authorize/');auth.search=new URLSearchParams({client_key:key,scope:'user.info.basic,video.upload',response_type:'code',redirect_uri:redirect,state}).toString();res.writeHead(302,{Location:auth.toString()});return res.end();}
if(u.pathname==='/callback'){
if(!s||!s.state||u.searchParams.get('state')!==s.state)return send(res,400,'Sesi login tidak valid. Mulai login lagi dari dashboard.');
delete s.state;if(u.searchParams.has('error')||!u.searchParams.get('code'))return send(res,400,'Login dibatalkan atau ditolak.');
const r=await fetch('https://open.tiktokapis.com/v2/oauth/token/',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_key:key,client_secret:secret,grant_type:'authorization_code',code:u.searchParams.get('code'),redirect_uri:redirect})});
const data=await r.json();if(!r.ok||!data.access_token)return send(res,502,'TikTok menolak pertukaran token. Periksa konfigurasi dan izin aplikasi.');s.token=data.access_token;s.expires=Date.now()+Math.min(data.expires_in||3600,3600)*1000;res.writeHead(302,{Location:'/'});return res.end();}
return send(res,404,'Not found');
}catch(e){return send(res,500,'Terjadi kesalahan server. Coba lagi.')}}).listen(port,()=>console.log('Studio listening on '+port));
