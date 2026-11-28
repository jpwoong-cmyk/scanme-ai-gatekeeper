// One SQLite-backed Durable Object owns all counters for this deployment.
export const RESERVE = 125; // conservative application accounting units, not measured provider usage
export const DAILY_BUDGET = 5000;
export const MAX_CALLS = 40;
export const IP_LIMIT = 10;
export const ONLINE_DAILY_LIMIT = 500;
export const SESSION_LIMIT = 5;
export class Ledger {
  constructor(storage){
    this.storage=storage; this.sql=storage.sql;
    this.sql.exec('CREATE TABLE IF NOT EXISTS counters (k TEXT PRIMARY KEY, n INTEGER NOT NULL, expiry INTEGER NOT NULL)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS reports (k TEXT PRIMARY KEY, data TEXT NOT NULL, expiry INTEGER NOT NULL)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS locks (k TEXT PRIMARY KEY, owner TEXT NOT NULL, expiry INTEGER NOT NULL)');
  }
  row(table,k){return this.sql.exec(`SELECT * FROM ${table} WHERE k = ?`,k).toArray()[0];}
  counter(k,now){const r=this.row('counters',k);return r&&r.expiry>now?r.n:0;}
  bump(k,delta,expiry,now){const n=this.counter(k,now)+delta;this.sql.exec('INSERT INTO counters VALUES (?,?,?) ON CONFLICT(k) DO UPDATE SET n=excluded.n, expiry=excluded.expiry',k,n,expiry);return n;}
  sweep(now){for(const t of ['counters','reports','locks'])this.sql.exec(`DELETE FROM ${t} WHERE expiry <= ?`,now);}
  // UTC fixed-window, not a rolling window. Requests are counted before cache and provider calls.
  admit(ip,session,urlKey,owner,now=Date.now()){
    return this.storage.transactionSync(()=>{
      this.sweep(now);
      const hour=Math.floor(now/3600000),ipKey=`ip:${hour}:${ip}`,day=Math.floor(now/86400000),onlineKey='online:'+day;
      if(this.counter(onlineKey,now)>=ONLINE_DAILY_LIMIT)return 'online_limit';
      if(this.counter(ipKey,now)>=IP_LIMIT)return 'ip_limit';
      this.bump(ipKey,1,(hour+1)*3600000,now);
      this.bump(onlineKey,1,(day+1)*86400000,now);
      if(this.row('locks','session:'+session)||this.row('locks','url:'+urlKey))return 'busy';
      const expiry=now+120000;
      this.sql.exec('INSERT INTO locks VALUES (?,?,?)','session:'+session,owner,expiry);
      this.sql.exec('INSERT INTO locks VALUES (?,?,?)','url:'+urlKey,owner,expiry);
      return 'ok';
    });
  }
  release(session,urlKey,owner){this.storage.transactionSync(()=>{this.sql.exec('DELETE FROM locks WHERE k = ? AND owner = ?','session:'+session,owner);this.sql.exec('DELETE FROM locks WHERE k = ? AND owner = ?','url:'+urlKey,owner);});}
  reserve(session,now=Date.now()){
    return this.storage.transactionSync(()=>{
      const day=Math.floor(now/86400000),expiry=(day+1)*86400000;
      const budget='budget:'+day,calls='calls:'+day,sk=`session:${day}:${session}`;
      if(this.counter(sk,now)>=SESSION_LIMIT)return 'session_limit';
      if(this.counter(budget,now)+RESERVE>DAILY_BUDGET||this.counter(calls,now)>=MAX_CALLS)return 'budget_limit';
      this.bump(budget,RESERVE,expiry,now);this.bump(calls,1,expiry,now);this.bump(sk,1,expiry,now);
      return 'ok';
    });
  }
  getReport(key,now=Date.now()){const r=this.row('reports',key);return r&&r.expiry>now?{...JSON.parse(r.data),cachedUntil:new Date(r.expiry).toISOString()}:null;}
  putReport(key,report,ttl,now=Date.now()){this.sql.exec('INSERT INTO reports VALUES (?,?,?) ON CONFLICT(k) DO UPDATE SET data=excluded.data, expiry=excluded.expiry',key,JSON.stringify(report),now+ttl);}
}
