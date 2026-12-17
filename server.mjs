import http from 'node:http';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { z } from 'zod';
const { PUBLIC_ORIGIN, OAUTH_ISSUER, OAUTH_JWKS_URL, BOOKING_TOKEN } = process.env;
const BACKEND = 'https://rn-booking-test.onrender.com';
const READ_SCOPE = 'consultations:read';
const DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00Z$/;
function https(value) {
  const u = new URL(value);
  if(u.protocol !== 'https:' || u.username || u.password || u.hash) throw new Error('HTTPS origin required');
  return u;
}
const anonymousRead = process.env.ENABLE_ANONYMOUS_AVAILABILITY === 'true';
const configured = Boolean(PUBLIC_ORIGIN && OAUTH_ISSUER && OAUTH_JWKS_URL && BOOKING_TOKEN?.length >= 32);
const origin = configured ? https(PUBLIC_ORIGIN).origin : '';
const resource = origin + '/mcp';
const metadata = origin + '/.well-known/oauth-protected-resource/mcp';
const jwks = configured ? createRemoteJWKSet(https(OAUTH_JWKS_URL)) : null;
const send = (res,code,data,headers={})=>{res.writeHead(code,{'Content-Type':'application/json','Cache-Control':'no-store',...headers});res.end(JSON.stringify(data));};
function availabilityServer() {
 const server = new McpServer({name:'rejuvenation-nation-oroville',version:'0.1.0'});
 server.registerTool('list_oroville_consultation_times',{
  title:'Find Oroville consultation times',
  description:'Show current 30-minute consultation options, clustered first. A result is not an appointment or hold. Do not collect medical information.',
  inputSchema:{start:z.string().regex(DATE),end:z.string().regex(DATE)},
  annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false},
  _meta:{securitySchemes:anonymousRead?[{type:'noauth'},{type:'oauth2',scopes:[READ_SCOPE]}]:[{type:'oauth2',scopes:[READ_SCOPE]}]}
 },async({start,end})=>{
  try{
   const a=Date.parse(start),b=Date.parse(end);
   if(!Number.isFinite(a)||!Number.isFinite(b)||b<=a||b-a>7*864e5)throw Error('Bad range');
   const u=new URL('/oroville/availability',BACKEND);u.searchParams.set('start',start);u.searchParams.set('end',end);
   const r=await fetch(u,{headers:{Authorization:'Bearer '+BOOKING_TOKEN},signal:AbortSignal.timeout(12000),redirect:'error'});
   if(!r.ok)throw Error('Availability unavailable');
   const d=await r.json();
   const slot=z.object({start:z.string().datetime(),end:z.string().datetime()});
   const result=z.object({clustered:z.array(slot),fallback:z.array(slot)}).parse(d);
   const out={timeZone:'America/Los_Angeles',clustered:result.clustered.slice(0,6),other:result.fallback.slice(0,6),notice:'Times only. No hold or appointment was created.'};
   return {structuredContent:out,content:[{type:'text',text:JSON.stringify(out)}]};
  }catch{return {isError:true,content:[{type:'text',text:'Live availability could not be verified. Do not guess times or confirm a booking.'}]};}
 });
 return server;
}
http.createServer(async(req,res)=>{
 const path=new URL(req.url,'http://localhost').pathname;
 if(req.method==='GET'&&path==='/health')return send(res,200,{status:'ok',oauthConfigured:configured,publicWritesEnabled:false,anonymousAvailabilityEnabled:configured&&anonymousRead});
 if(!configured)return send(res,503,{error:'OAuth is not configured'});
 if(req.method==='GET'&&path==='/.well-known/oauth-protected-resource/mcp')return send(res,200,{resource,authorization_servers:[OAUTH_ISSUER],scopes_supported:[READ_SCOPE],bearer_methods_supported:['header']});
 if(path!=='/mcp')return send(res,404,{error:'Not found'});
 try{
  const token=/^Bearer ([^ ]+)$/i.exec(req.headers.authorization||'')?.[1];
  if(!token && anonymousRead && !req.headers.authorization) {
   // The only registered tool is read-only. Never use this branch for a write.
  } else {
  if(!token||token.length>8192)throw Error('Missing or invalid token');
  const {payload}=await jwtVerify(token,jwks,{algorithms:['RS256'],issuer:OAUTH_ISSUER,audience:resource,requiredClaims:['exp','sub']});
  if(typeof payload.scope!=='string'||!payload.scope.split(/\s+/).includes(READ_SCOPE))
    return send(res,403,{error:'Insufficient scope'},{'WWW-Authenticate':'Bearer error="insufficient_scope", scope="'+READ_SCOPE+'"'});
  }
 }catch{return send(res,401,{error:'Unauthorized'},{'WWW-Authenticate':'Bearer resource_metadata="'+metadata+'"'});}
 if(req.method!=='POST')return send(res,405,{error:'Method not allowed'},{Allow:'POST'});
 const server=availabilityServer();
 const transport=new StreamableHTTPServerTransport({sessionIdGenerator:undefined,enableJsonResponse:true});
 res.on('close',()=>{void transport.close().then(()=>server.close()).catch(()=>{});});
 try{await server.connect(transport);await transport.handleRequest(req,res);}catch{if(!res.headersSent)send(res,500,{error:'Request failed'});}
}).listen(Number(process.env.PORT||10000),'0.0.0.0');
