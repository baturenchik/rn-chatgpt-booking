import http from 'node:http';
import {pathToFileURL} from 'node:url';
import {createHash,createHmac} from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { z } from 'zod';
const { PUBLIC_ORIGIN, OAUTH_ISSUER, OAUTH_JWKS_URL, BOOKING_READ_TOKEN } = process.env;
const BACKEND = 'https://rn-booking-test.onrender.com';
// Only the exact Auth0 subject of the pre-created demo user can enter demo mode.
const demoSubject = process.env.REVIEWER_DEMO_SUBJECT || '';
const demoHoldsEnabled = process.env.ENABLE_REVIEWER_DEMO_HOLDS === 'true' && /^auth0\|[A-Za-z0-9_-]+$/.test(demoSubject);
const testerSubject = process.env.OROVILLE_HOLD_TEST_SUBJECT || '';
const isDemo = sub => /^auth0\|[A-Za-z0-9_-]+$/.test(demoSubject) && sub === demoSubject;
const pacificHour = new Intl.DateTimeFormat('en-US',{timeZone:'America/Los_Angeles',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
function demoTimes(a,b) {
 const options=[];
 for(let t=Math.ceil(a/1800000)*1800000;t+1800000<=b&&options.length<6;t+=1800000){
  if(!['12:00','13:30','15:00'].includes(pacificHour.format(t))) continue;
  options.push({start:new Date(t).toISOString(),end:new Date(t+1800000).toISOString()});
 }
 return {timeZone:'America/Los_Angeles',clustered:options,other:[],demo:true,notice:'Reviewer demo: sample times only. No live calendar was accessed.'};
}
const READ_SCOPE = 'consultations:read';
const HOLD_SCOPE = 'consultations:hold';
const holdToken=process.env.CHATGPT_HOLD_TOKEN;
const holdHmac=process.env.CUSTOMER_HASH_SECRET;
const testHoldsEnabled=process.env.ENABLE_OROVILLE_TEST_HOLDS==='true'&&/^email\|[A-Za-z0-9_-]+$/.test(testerSubject)&&holdToken?.length>=32&&holdHmac?.length>=32&&holdToken!==BOOKING_READ_TOKEN&&holdHmac!==holdToken;
const DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00Z$/;
function https(value) {
  const u = new URL(value);
  if(u.protocol !== 'https:' || u.username || u.password || u.hash) throw new Error('HTTPS origin required');
  return u;
}
const anonymousRead = process.env.ENABLE_ANONYMOUS_AVAILABILITY === 'true';
const configured = Boolean(PUBLIC_ORIGIN && OAUTH_ISSUER && OAUTH_JWKS_URL && BOOKING_READ_TOKEN?.length >= 32);
const origin = configured ? https(PUBLIC_ORIGIN).origin : '';
const resource = origin + '/mcp';
const metadata = origin + '/.well-known/oauth-protected-resource/mcp';
const jwks = configured ? createRemoteJWKSet(https(OAUTH_JWKS_URL)) : null;
const send = (res,code,data,headers={})=>{res.writeHead(code,{'Content-Type':'application/json','Cache-Control':'no-store',...headers});res.end(JSON.stringify(data));};
export function availabilityServer(access) {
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
   if(access?.demo) {
    const out=demoTimes(a,b);
    return {structuredContent:out,content:[{type:'text',text:JSON.stringify(out)}]};
   }
   const u=new URL('/oroville/availability',BACKEND);u.searchParams.set('start',start);u.searchParams.set('end',end);
   const r=await fetch(u,{headers:{Authorization:'Bearer '+BOOKING_READ_TOKEN},signal:AbortSignal.timeout(12000),redirect:'error'});
   if(!r.ok)throw Error('Availability unavailable');
   const d=await r.json();
   const slot=z.object({start:z.string().datetime(),end:z.string().datetime()});
   const result=z.object({clustered:z.array(slot),fallback:z.array(slot)}).parse(d);
   const out={timeZone:'America/Los_Angeles',clustered:result.clustered.slice(0,6),other:result.fallback.slice(0,6),notice:'Times only. No hold or appointment was created.'};
   return {structuredContent:out,content:[{type:'text',text:JSON.stringify(out)}]};
  }catch{return {isError:true,content:[{type:'text',text:'Live availability could not be verified. Do not guess times or confirm a booking.'}]};}
 });
 if(demoHoldsEnabled||testHoldsEnabled) server.registerTool('request_oroville_consultation_hold',{
  title:'Request an Oroville consultation hold',
  description:'Request a 30-minute slot only after the customer explicitly agrees to the exact time. The hold is pending provider confirmation, not an appointment. Do not collect medical information.',
  inputSchema:{start:z.string().regex(DATE),confirm:z.literal(true)},
  annotations:{readOnlyHint:false,destructiveHint:false,openWorldHint:true,idempotentHint:false},
  _meta:{securitySchemes:[{type:'oauth2',scopes:testHoldsEnabled?[READ_SCOPE,HOLD_SCOPE,'openid','email']:[READ_SCOPE]}]}
 },async({start})=>{
  const fail=message=>({isError:true,content:[{type:'text',text:message}]});
  if(!access?.scopes?.includes(READ_SCOPE))return fail('Connect with an authorized account before requesting a hold.');
  if(access.demo) {
   if(!demoHoldsEnabled)return fail('Reviewer demo holds are disabled.');
   const t=Date.parse(start);
   if(!Number.isFinite(t)||new Date(t).toISOString().replace('.000','')!==start||!demoTimes(t,t+1800000).clustered.length)return fail('That time is not an available Oroville sample slot. No hold was created.');
   const ref='DEMO-'+createHash('sha256').update(start).digest('hex').slice(0,10).toUpperCase();
   const result={reference:ref,status:'Pending provider confirmation (simulation only)',requestedTime:start,demo:true,emailSent:false,notice:'Reviewer demo: no real hold was placed, no live calendar was accessed, and no email was sent.'};
   return {structuredContent:result,content:[{type:'text',text:JSON.stringify(result)}]};
  }
  if(!testHoldsEnabled||access.sub!==testerSubject)return fail('Live holds are not enabled for this account. No hold was created.');
  if(!access?.scopes?.includes(HOLD_SCOPE))return {...fail('Verify your email before requesting a hold.'),_meta:{'mcp/www_authenticate':['Bearer resource_metadata="'+metadata+'", error="insufficient_scope", scope="openid email consultations:read consultations:hold"']}};
  try{
   const profile=await fetch(new URL('/userinfo',OAUTH_ISSUER),{headers:{Authorization:'Bearer '+access.token},signal:AbortSignal.timeout(8000),redirect:'error'});
   if(!profile.ok)return fail('Email verification for this request could not be confirmed.');
   const user=await profile.json();
   if(user.email_verified!==true||user.sub!==access.sub||typeof user.email!=='string'||!user.email.includes('@'))return fail('Please verify your email before requesting a hold.');
   const account=createHmac('sha256',holdHmac).update(user.email.trim().toLowerCase()).digest('hex');
   const u=new URL('/oroville/hold',BACKEND);u.searchParams.set('start',start);
   const response=await fetch(u,{method:'POST',headers:{Authorization:'Bearer '+holdToken,'X-Confirm-Hold':'yes','X-Verified-Customer':account},signal:AbortSignal.timeout(24000),redirect:'error'});
   if(!response.ok)return fail(response.status===409?'The slot is unavailable or you already have an active hold.':'A hold could not be confirmed. Do not claim a booking.');
   const saved=z.object({reference:z.string().regex(/^RN-[0-9A-F]{10}$/),status:z.literal('pending_provider_confirmation')}).parse(await response.json());
   const result={reference:saved.reference,status:'Pending provider confirmation',requestedTime:start,emailSent:false};
   return {structuredContent:result,content:[{type:'text',text:JSON.stringify(result)}]};
  }catch{return fail('A hold could not be confirmed. Do not claim a booking or email receipt.');}
 });
 return server;
}
if(process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) http.createServer(async(req,res)=>{
 const path=new URL(req.url,'http://localhost').pathname;
 if(req.method==='GET'&&path==='/health')return send(res,200,{status:'ok',oauthConfigured:configured,publicWritesEnabled:false,reviewerDemoHoldsEnabled:configured&&Boolean(demoHoldsEnabled),privateTestHoldsEnabled:configured&&Boolean(testHoldsEnabled),anonymousAvailabilityEnabled:configured&&anonymousRead});
 if(req.method==='GET'&&path==='/.well-known/openai-apps-challenge'&&process.env.OPENAI_APPS_CHALLENGE){
  res.writeHead(200,{'Content-Type':'text/plain','Cache-Control':'no-store'});return res.end(process.env.OPENAI_APPS_CHALLENGE);
 }
 if(!configured)return send(res,503,{error:'OAuth is not configured'});
 if(req.method==='GET'&&path==='/.well-known/oauth-protected-resource/mcp')return send(res,200,{resource,authorization_servers:[OAUTH_ISSUER],scopes_supported:testHoldsEnabled?[READ_SCOPE,HOLD_SCOPE,'openid','email']:[READ_SCOPE],bearer_methods_supported:['header']});
 if(path!=='/mcp')return send(res,404,{error:'Not found'});
 let access;
 try{
  const token=/^Bearer ([^ ]+)$/i.exec(req.headers.authorization||'')?.[1];
  if(!token && anonymousRead && !req.headers.authorization) {
   // The only registered tool is read-only. Never use this branch for a write.
  } else {
  if(!token||token.length>8192)throw Error('Missing or invalid token');
  const {payload}=await jwtVerify(token,jwks,{algorithms:['RS256'],issuer:OAUTH_ISSUER,audience:resource,requiredClaims:['exp','sub']});
  if(typeof payload.scope!=='string'||!payload.scope.split(/\s+/).includes(READ_SCOPE))
    return send(res,403,{error:'Insufficient scope'},{'WWW-Authenticate':'Bearer error="insufficient_scope", scope="'+READ_SCOPE+'"'});
  const demo=isDemo(payload.sub);
  // Database/password identities are never treated as live customers.
  if(payload.sub.startsWith('auth0|')&&!demo)return send(res,403,{error:'Account not permitted'});
  access={token,sub:payload.sub,demo,scopes:payload.scope.split(/\s+/)};
  }
 }catch{return send(res,401,{error:'Unauthorized'},{'WWW-Authenticate':'Bearer resource_metadata="'+metadata+'"'});}
 if(req.method!=='POST')return send(res,405,{error:'Method not allowed'},{Allow:'POST'});
 const server=availabilityServer(access);
 const transport=new StreamableHTTPServerTransport({sessionIdGenerator:undefined,enableJsonResponse:true});
 res.on('close',()=>{void transport.close().then(()=>server.close()).catch(()=>{});});
 try{await server.connect(transport);await transport.handleRequest(req,res);}catch{if(!res.headersSent)send(res,500,{error:'Request failed'});}
}).listen(Number(process.env.PORT||10000),'0.0.0.0');
