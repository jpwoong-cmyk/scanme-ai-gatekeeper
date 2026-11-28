// Shared deterministic policy. No network, no AI, no user-controlled prompt.
export const POLICY_VERSION = '2026-11-28-v1';
const KNOWN = new Map([
  ['google.com','Google'], ['www.google.com','Google'], ['google.com.sg','Google'], ['www.google.com.sg','Google'],
  ['facebook.com','Facebook'], ['www.facebook.com','Facebook'], ['m.facebook.com','Facebook'],
  ['instagram.com','Instagram'], ['www.instagram.com','Instagram'],
  ['youtube.com','YouTube'], ['www.youtube.com','YouTube'], ['m.youtube.com','YouTube'],
  ['microsoft.com','Microsoft'], ['www.microsoft.com','Microsoft'],
  ['apple.com','Apple'], ['www.apple.com','Apple'],
  ['github.com','GitHub'], ['www.github.com','GitHub'],
  ['linkedin.com','LinkedIn'], ['www.linkedin.com','LinkedIn'],
  ['wikipedia.org','Wikipedia'], ['www.wikipedia.org','Wikipedia'],
  ['gov.sg','Gov.sg'], ['www.gov.sg','Gov.sg']
]);
const SHORT = new Set(['bit.ly','tinyurl.com','t.co','cutt.ly','is.gd','rb.gy','rebrand.ly','shorturl.at','ow.ly','tiny.cc','buff.ly','lnkd.in','youtu.be','goo.gl']);
const CONTROL = /[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069]/u;
const REDIRECT_KEYS = /^(?:url|u|q|next|redirect(?:_uri|_url|_to)?|return(?:_to|_url)?|destination|dest|target|continue|out|link|to)$/i;
const PRIVATE_KEYS = /(?:token|secret|password|passwd|session|credential|auth|signature|^sig$|^code$|^key$|^otp$|^state$|^samlresponse$|^assertion$|^ticket$|^jwt$|^api[_-]?key$|^x-amz-)/i;
const PRIVATE_PATH = /(?:^|\/)(?:reset(?:-password)?|password-reset|magic-link|magiclink|invite|invitation|verify-email|activate|activation|oauth|sso|session|private)(?:\/|$)/i;
const BRAND = /(?:google|facebook|instagram|youtube|microsoft|apple|github|linkedin|singpass|paynow|dbs|ocbc|uob)/i;
const OFFICIAL_FAMILIES = ['google.com','google.com.sg','facebook.com','instagram.com','youtube.com','microsoft.com','apple.com','github.com','linkedin.com','singpass.gov.sg','dbs.com.sg','dbs.com','ocbc.com','uob.com.sg','uobgroup.com'];
export function parseLink(raw) {
  if(typeof raw !== 'string' || raw.length === 0 || raw.length > 2048 || CONTROL.test(raw) || !/^https?:\/\//i.test(raw)) throw Error('Only valid HTTP(S) addresses can be investigated.');
  const url = new URL(raw), host=url.hostname.toLowerCase().replace(/\.$/,'');
  if(!['https:','http:'].includes(url.protocol) || url.username || url.password || !host.includes('.') || host.startsWith('[') || /^\d+(?:\.\d+){3}$/.test(host) || /(?:^|\.)(?:localhost|local|internal|test|invalid|onion|lan|home|arpa)$/i.test(host) || !/^[a-z0-9.-]+$/.test(host) || host.length>253 || host.split('.').some(x=>!x||x.length>63)) throw Error('This address is blocked from online investigation.');
  const hadFragment = url.hash !== '';
  url.hash='';
  return {url, host, hadFragment};
}
export function classify(parsed){
  const {url,host,hadFragment}=parsed;
  const known=KNOWN.get(host)||null;
  const signals=[];
  if(url.protocol!=='https:') signals.push('http');
  if(host.includes('xn--')) signals.push('punycode');
  if(SHORT.has(host)) signals.push('shortener');
  if(host.split('.').length>5) signals.push('many_subdomains');
  if(host.length>100) signals.push('long_host');
  if(url.port && url.port!=='443' && url.port!=='80') signals.push('unusual_port');
  if(/%(?:00|0a|0d|09)/i.test(url.href)) signals.push('encoded_control');
  let path=url.pathname;
  try {path=decodeURIComponent(path);}catch{signals.push('encoded_path');}
  if(/(?:^|\/)(?:url|redirect|out|away|external|link|go|l\.php|aclk)(?:\/|$)/i.test(path) || [...url.searchParams.keys()].some(k=>REDIRECT_KEYS.test(k)) || [...url.searchParams.values()].some(v=>/https?:\/\//i.test(v))) signals.push('redirect_hint');
  if(/(?:login|verify|password|account|wallet|payment|checkout|secure)/i.test(host+' '+path)) signals.push('account_words');
  if(BRAND.test(host) && !OFFICIAL_FAMILIES.some(d=>host===d||host.endsWith('.'+d))) signals.push('possible_brand_lookalike');
  // Conservative privacy policy. Not all secrets are detectable; disclosure is still required.
  const privateLink=PRIVATE_PATH.test(path) || [...url.searchParams.keys()].some(k=>PRIVATE_KEYS.test(k)) || [...url.searchParams.values()].some(v=>v.length>80) || path.split('/').some(s=>s.length>=32 && /^[A-Za-z0-9_-]+$/.test(s)) || hadFragment;
  const homepage=Boolean(known && url.protocol==='https:' && !url.port && url.pathname==='/' && !url.search && !hadFragment && !signals.length);
  // Only root, queryless addresses are shared-cache candidates. Never cache deep links.
  const cacheable=!privateLink && !url.search && url.pathname==='/' && !url.port && !hadFragment && !host.split('.').some(x=>x.length>=32);
  return {known,homepage,privateLink,cacheable,signals};
}
export const SIGNAL_LABELS = Object.freeze({http:'HTTP scheme; no HTTPS specified',punycode:'Encoded domain name',shortener:'Known URL shortener; destination concealed',many_subdomains:'Many subdomains',long_host:'Long hostname',unusual_port:'Unusual network port',encoded_control:'Encoded control character',encoded_path:'Unusual path encoding',redirect_hint:'Redirect-like URL pattern; final destination not checked',account_words:'Account or payment wording; not proof of abuse',possible_brand_lookalike:'Brand-like hostname outside configured official domain families'});
export function decide(flags,dns,rep){
  if(rep==='match') return 'threat';
  if(flags.homepage) return 'recognised';
  if(flags.signals.includes('encoded_control')) return 'blocked_pattern';
  if(flags.privateLink) return 'private';
  if(dns==='nxdomain') return 'dns_missing';
  // An LLM cannot manufacture evidence. Use it only to interpret concrete signals.
  if(flags.signals.length) return 'ai_candidate';
  return rep==='no_match' ? 'no_match' : 'insufficient';
}
