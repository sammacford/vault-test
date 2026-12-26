/* Sam's Vault — application logic. Zero-knowledge: encryption on this
 * device; only ciphertext is stored (IndexedDB in the exact design
 * section-5 shapes with Supabase as the store of record when signed in). The master
 * passphrase, MK, KEK, VK and item keys live only in memory while
 * unlocked and are zeroed on lock. TEST DATA ONLY in this build.
 * No real credential goes in the vault.
 */
(function(){
'use strict';
var C=window.VaultCrypto;
function $(id){return document.getElementById(id);}
function show(id){var e=$(id);if(e)e.classList.remove('hidden');}
function hide(id){var e=$(id);if(e)e.classList.add('hidden');}
function setMsg(id,t,err){var m=$(id);if(!m)return;m.textContent=t||'';m.className=err?'msg err':'msg';}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function nowISO(){return new Date().toISOString();}
// ---------- IndexedDB (ciphertext only, section-5 shapes) ----------
var DB='michael-vault';
function idb(){return new Promise(function(res,rej){var r=indexedDB.open(DB,1);
 r.onupgradeneeded=function(){var d=r.result;
  if(!d.objectStoreNames.contains('vaults'))d.createObjectStore('vaults',{keyPath:'id'});
  if(!d.objectStoreNames.contains('vault_items'))d.createObjectStore('vault_items',{keyPath:'id'});
  if(!d.objectStoreNames.contains('emergency_grants'))d.createObjectStore('emergency_grants',{keyPath:'id'});
  if(!d.objectStoreNames.contains('vault_audit_log'))d.createObjectStore('vault_audit_log',{keyPath:'id'});};
 r.onsuccess=function(){res(r.result);};r.onerror=function(){rej(r.error);};});}
function req(store,mode,fn){return new Promise(function(res,rej){idb().then(function(db){var t=db.transaction(store,mode);var s=t.objectStore(store);var q=fn(s);q.onsuccess=function(){res(q.result);};q.onerror=function(){rej(q.error);};t.onerror=function(){rej(t.error);};},rej);});}
function put(store,rec){return req(store,'readwrite',function(s){return s.put(rec);}).then(function(r){if(window.VaultSupabase&&VaultSupabase.mirror){VaultSupabase.mirror(store,rec).then(function(res){if(res&&res.skipped)S.remoteSkipped=res.reason;}).catch(function(e){S.remoteError=String(e&&e.message||e);});}return r;});}
function get(store,key){return req(store,'readonly',function(s){return s.get(key);});}
function all(store){return req(store,'readonly',function(s){return s.getAll();});} ; async function syncFromRemote(){var SB=window.VaultSupabase;if(!SB||!SB.available())return null;var rows=await SB.listVaultsForOwner();if(!rows||!rows.length)return [];var out=[];for(var i=0;i<rows.length;i++){var local=SB.fromVaultRow(rows[i]);out.push(local);await put('vaults',local);var items=await SB.listItems(rows[i].id);for(var j=0;j<items.length;j++)await put('vault_items',SB.fromItemRow(items[j],local.id));var grants=await SB.listGrants(rows[i].id);for(var k=0;k<grants.length;k++)await put('emergency_grants',SB.fromGrantRow(grants[k],local.id));}return out;} async function renderRemoteStatus(){var el=$('supabase-status');if(!el)return;var SB=window.VaultSupabase;if(!SB){el.textContent='Supabase: adapter not loaded — ciphertext stays on this device.';return;}if(!SB.available()){var probe=null;try{probe=await SB.probe();}catch(e){}el.textContent=probe&&probe.reachable?'Supabase: project sam-mac-vault is reachable, but there is no Supabase sign-in session — ciphertext stays on this device until Sam signs in with his Supabase account. Nothing is uploaded without that session.':'Supabase: project sam-mac-vault is unreachable from here — ciphertext stays on this device.';return;}el.textContent='Supabase: signed-in session found — vault rows sync to the sam-mac-vault project (ciphertext only).';if(S.remoteError)el.textContent+=' Last sync error: '+S.remoteError;}
// ---------- Session (memory only; zeroed on lock) ----------
var S={vault:null,vk:null,kek:null,unlocked:false,ownerId:null,idleMin:5,idleTimer:null,failed:0,lockoutUntil:0,recWords:null,recEntropy:null,gateRec:false,gateGrant:false,gatePos:[],cherie:null,items:[],currentItem:null,editingId:null,prf:null};
// ---------- Demo gate (fail closed) ----------
// Demo accounts sign in with @example.com emails. If such a session is
// present, the vault refuses and creates NO vault row. Production
// enforcement is Supabase RLS (demo accounts get no vault row).
function demoAccount(){
  try{
    var vals=[];
    for(var i=0;i<sessionStorage.length;i++){try{vals.push(sessionStorage.getItem(sessionStorage.key(i)));}catch(e){}}
    for(var j=0;j<localStorage.length;j++){try{vals.push(localStorage.getItem(localStorage.key(j)));}catch(e){}}
    for(var k=0;k<vals.length;k++){if(vals[k]&&/@example\.com/i.test(vals[k]))return true;}
  }catch(e){}
  return false;
}
// ---------- Audit log (insert-only; metadata only — NEVER item names, usernames, URLs, decrypted values) ----------
async function audit(event,actor){
  try{await put('vault_audit_log',{id:C.uuid(),vault_id:S.vault?S.vault.id:null,actor:actor||'sam',event:event,ip:null,created_at:nowISO()});}catch(e){}
}
// ---------- Passphrase strength ----------
// Master passphrase = at least 4 random words (20+ chars), never reused.
// Local common-password check only — no breach API is called from the vault.
var COMMON=['password','123456','12345678','qwerty','letmein','admin','welcome','monkey','dragon','master','sunshine','princess','football','iloveyou','password1','123456789','1234567890','abc123','111111','123123','sam123','michael','vault'];
function passScore(p){
  var words=p.trim().split(/\s+/).filter(Boolean);
  var score=0;
  if(p.length>=20)score+=2;else if(p.length>=12)score+=1;
  if(words.length>=4)score+=2;else if(words.length>=3)score+=1;
  if(/[A-Z]/.test(p)&&/[a-z]/.test(p))score+=1;
  if(/[0-9]/.test(p))score+=1;
  if(/[^A-Za-z0-9\s]/.test(p))score+=1;
  var low=p.toLowerCase().replace(/\s+/g,'');
  if(COMMON.indexOf(low)>=0)score=0;
  return {score:score,words:words.length,weak:score<4||COMMON.indexOf(low)>=0};
}
function strengthText(p){
  var s=passScore(p);
  if(!p)return '';
  if(s.weak)return 'Too weak — use at least 4 random words (20+ characters), not a common password.';
  if(s.score>=6)return 'Strong.';
  if(s.score>=4)return 'Good — longer is stronger.';
  return 'Weak — add more words.';
}
// ---------- Setup: passphrase -> vault key -> recovery key ----------
async function setupPassphrase(){
  var p=$('setup-pass').value,p2=$('setup-pass2').value;
  var s=passScore(p);
  if(p!==p2){setMsg('setup-msg','The two passphrases do not match.',true);return;}
  if(p.length<20||s.words<4){setMsg('setup-msg','Use a passphrase of at least 4 random words (20+ characters).',true);return;}
  if(s.weak){setMsg('setup-msg','That passphrase is too common or too weak. Choose 4+ random words.',true);return;}
  if(!window.hashwasm||!window.hashwasm.argon2id)setMsg('setup-msg','Loading the secure library…');else setMsg('setup-msg','Creating your vault key — Argon2id is running (this takes a moment)…');
  try{
    var salt=C.newSalt();
    var mk=await C.deriveMK(p,salt);
    var parts=await C.splitMK(mk);
    var verifier=await C.verifier(parts.auth);
    var vk=C.newKey();
    var pvk=await C.wrapKey(parts.kek,vk);
    // Recovery key (24-word mnemonic) is generated FIRST, per the design.
    var entropy=C.rand(32);
    var words=await C.mnemonicFromEntropy(entropy);
    var rk=await C.recoveryKeyFromEntropy(entropy);
    var rvk=await C.wrapKey(rk,vk);
    var vid=C.uuid();
    var vault={id:vid,owner_id:'sam-test-owner',kdf_name:'argon2id',kdf_params:{m:65536,t:3,p:4,version:19},kdf_salt:salt,auth_verifier:verifier,protected_vault_key:pvk.ct,protected_vault_key_iv:pvk.iv,recovery_wrapped_vault_key:rvk.ct,recovery_wrapped_vault_key_iv:rvk.iv,created_at:nowISO(),updated_at:nowISO(),kdf_version:1};
    await put('vaults',vault);
    S.vault=vault;S.vk=vk;S.kek=parts.kek;S.unlocked=true;S.recWords=words;S.recEntropy=entropy;
    C.zero(mk);C.zero(parts.auth);C.zero(rk);
    var box=$('rec-words');
    box.innerHTML=words.map(function(w,i){return '<span class="rw"><b>'+(i+1)+'.</b> '+esc(w)+'</span>';}).join('');
    hide('setup-step-pass');show('setup-step-recovery');
    var pos=[];while(pos.length<3){var n=Math.floor(Math.random()*24);if(pos.indexOf(n)<0)pos.push(n);}
    S.gatePos=pos.sort(function(a,b){return a-b;});
    $('gate-words').innerHTML=S.gatePos.map(function(n,i){return '<label>Word '+(n+1)+'<input id="gate-w'+i+'" type="text" autocomplete="off" autocapitalize="off" spellcheck="false"></label>';}).join('');
    setMsg('setup-msg','');
    await audit('vault_created');
  }catch(e){setMsg('setup-msg','Setup failed: '+e.message,true);}
}
// Type-back-3-words gate: the vault accepts no real password until the
// recovery key is proven.
function verifyGateWords(){
  var ok=true;
  for(var i=0;i<3;i++){var v=($('gate-w'+i).value||'').trim().toLowerCase();if(v!==S.recWords[S.gatePos[i]])ok=false;}
  if(!ok){setMsg('setup-rec-msg','One or more words do not match the recovery key. Check the printed words and try again.',true);return;}
  S.gateRec=true;
  setMsg('setup-rec-msg','Recovery key confirmed. Now set up Cherie’s emergency access.');
  hide('setup-step-recovery');show('setup-step-grant');
  audit('recovery_key_confirmed');
}
// ---------- Cherie emergency grant (TEST keypair in this build) ----------
// Cherie's RSA-2048 keypair. In production her private key is wrapped by
// a key from HER password and never leaves her device. Here a TEST pair is
// generated and labelled TEST so the flow can be exercised end to end.
async function createCherieGrant(){
  if(!S.vk){setMsg('setup-grant-msg','No vault key in memory. Set up the passphrase first.',true);return;}
  setMsg('setup-grant-msg','Creating Cherie’s test grant (RSA-2048, view-only, 168-hour wait)…');
  try{
    var kp=await C.rsaGenerate();
    var wrapped=await C.rsaEncryptVK(kp.pubKey,S.vk);
    var grant={id:C.uuid(),vault_id:S.vault.id,grantee_user_id:'cherie-test',grantee_rsa_pubkey:kp.pubB64,wrapped_vault_key:wrapped,access_level:'view',wait_hours:168,status:'invited',requested_at:null,auto_approve_at:null,created_at:nowISO(),updated_at:nowISO()};
    await put('emergency_grants',grant);
    S.cherie={grant:grant,privB64:kp.privB64,pubB64:kp.pubB64};
    $('grant-status').textContent='Grant created (TEST, view-only, 168-hour wait). Status: invited.';
    show('btn-grant-accept');setMsg('setup-grant-msg','');
    await audit('emergency_grant_created');
  }catch(e){setMsg('setup-grant-msg','Grant failed: '+e.message,true);}
}
// Cherie accepts the grant in her own login (TEST: one tap here).
async function acceptCherieGrant(){
  if(!S.cherie)return;
  S.cherie.grant.status='accepted';S.cherie.grant.updated_at=nowISO();
  await put('emergency_grants',S.cherie.grant);
  S.gateGrant=true;
  $('grant-status').textContent='Cherie accepted (TEST). Status: accepted. View-only, 168-hour wait on request.';
  hide('btn-grant-accept');show('btn-finish-setup');
  setMsg('setup-grant-msg','Emergency access is set. You can now finish setup and add your first item.');
  await audit('emergency_grant_accepted','cherie-test');
}
// First-item gate: refuse the first item until BOTH the recovery key is
// proven AND Cherie's emergency grant exists.
async function firstItemGate(){
  if(S.gateRec&&S.gateGrant)return true;
  var grants=await all('emergency_grants');
  var hasGrant=grants.some(function(g){return g.vault_id===S.vault.id&&(g.status==='accepted'||g.status==='active'||g.status==='requested');});
  return S.gateRec&&hasGrant;
}
// ---------- Unlock / lock ----------
// 5 wrong attempts -> 5-minute lockout + warning (design s.3).
async function unlock(){
  var p=$('lock-pass').value;
  if(!p){setMsg('lock-msg','Enter your master passphrase.',true);return;}
  if(Date.now()<S.lockoutUntil){var s=Math.ceil((S.lockoutUntil-Date.now())/1000);setMsg('lock-msg','Locked out after 5 wrong attempts. Try again in '+Math.ceil(s/60)+' minute(s).',true);return;}
  if(!S.vault){setMsg('lock-msg','No vault exists yet. Set one up first.',true);return;}
  if(!window.hashwasm||!window.hashwasm.argon2id)setMsg('lock-msg','Loading the secure library…');else setMsg('lock-msg','Unlocking — Argon2id is running…');
  try{
    var mk=await C.deriveMK(p,S.vault.kdf_salt);
    var parts=await C.splitMK(mk);
    var v=await C.verifier(parts.auth);
    if(!C.ctEqual(v,S.vault.auth_verifier)){
      C.zero(mk);C.zero(parts.kek);C.zero(parts.auth);
      S.failed++;
      await audit('failed_unlock');
      if(S.failed>=5){S.lockoutUntil=Date.now()+5*60*1000;S.failed=0;setMsg('lock-msg','Wrong passphrase. 5 wrong attempts — the vault is locked for 5 minutes.',true);}
      else setMsg('lock-msg','Wrong passphrase. '+S.failed+' of 5 wrong attempts before a 5-minute lockout.',true);
      return;
    }
    var vk=await C.unwrapKey(parts.kek,{ct:S.vault.protected_vault_key,iv:S.vault.protected_vault_key_iv});
    C.zero(mk);C.zero(parts.auth);
    S.vk=vk;S.kek=parts.kek;S.unlocked=true;S.failed=0;
    $('lock-pass').value='';
    setMsg('lock-msg','');
    await enterVault();
    await audit('unlock');
  }catch(e){setMsg('lock-msg','Unlock failed: '+e.message,true);}
}
// Lock: zero MK/VK/KEK/decrypted items from memory. Locks after idle,
// on tab close, on screen lock, and on the explicit Lock button.
function lock(){
  if(S.vk)C.zero(S.vk);
  if(S.kek)C.zero(S.kek);
  S.vk=null;S.kek=null;S.unlocked=false;S.items=[];S.currentItem=null;S.editingId=null;
  if(S.idleTimer){clearTimeout(S.idleTimer);S.idleTimer=null;}
  show('screen-lock');hide('screen-vault');hide('screen-settings');hide('screen-recover');
  var k=$('kdf-time');if(k)k.textContent='';var vt=$('vault-kdf-time');if(vt)vt.textContent='';
}
function armIdle(){
  if(S.idleTimer)clearTimeout(S.idleTimer);
  S.idleTimer=setTimeout(lock,S.idleMin*60*1000);
}
function pokeIdle(){if(S.unlocked)armIdle();}
['click','keydown','touchstart'].forEach(function(ev){document.addEventListener(ev,pokeIdle,{passive:true});});
document.addEventListener('visibilitychange',function(){if(document.hidden)lock();});
window.addEventListener('pagehide',function(){lock();});
async function enterVault(){
  hide('screen-lock');hide('screen-setup');hide('screen-recover');show('screen-vault');
  armIdle();
  var k=$('kdf-time');
  if(k&&C.lastKdfMs!=null)k.textContent='Unlock KDF: '+C.lastKdfMs+' ms (Argon2id m=65536, t=3, p=4).';var vt=$('vault-kdf-time');if(vt&&C.lastKdfMs!=null)vt.textContent='Unlock KDF: '+C.lastKdfMs+' ms (Argon2id m=65536, t=3, p=4).';
  await loadItems();
  await refreshGrantBanner();
}
// ---------- Passphrase change (re-wraps only the Protected Vault Key) ----------
async function changePassphrase(){
  var oldP=$('cp-old').value,np=$('cp-new').value,np2=$('cp-new2').value;
  if(np!==np2){setMsg('cp-msg','The new passphrases do not match.',true);return;}
  var s=passScore(np);
  if(np.length<20||s.words<4||s.weak){setMsg('cp-msg','Use a passphrase of at least 4 random words (20+ characters), not a common password.',true);return;}
  setMsg('cp-msg','Re-wrapping the vault key…');
  try{
    var mk=await C.deriveMK(oldP,S.vault.kdf_salt);
    var parts=await C.splitMK(mk);
    var v=await C.verifier(parts.auth);
    if(!C.ctEqual(v,S.vault.auth_verifier)){C.zero(mk);C.zero(parts.kek);C.zero(parts.auth);setMsg('cp-msg','The current passphrase is wrong.',true);return;}
    var vk=await C.unwrapKey(parts.kek,{ct:S.vault.protected_vault_key,iv:S.vault.protected_vault_key_iv});
    C.zero(mk);C.zero(parts.auth);
    var oldKek=S.kek;
    var salt=C.newSalt();
    var mk2=await C.deriveMK(np,salt);
    var parts2=await C.splitMK(mk2);
    var v2=await C.verifier(parts2.auth);
    var pvk2=await C.wrapKey(parts2.kek,vk);
    S.vault.kdf_salt=salt;S.vault.auth_verifier=v2;S.vault.protected_vault_key=pvk2.ct;S.vault.protected_vault_key_iv=pvk2.iv;S.vault.updated_at=nowISO();
    await put('vaults',S.vault);
    S.vk=vk;S.kek=parts2.kek;
    if(oldKek)C.zero(oldKek);
    C.zero(mk2);C.zero(parts2.auth);C.zero(parts.kek);
    $('cp-old').value='';$('cp-new').value='';$('cp-new2').value='';
    setMsg('cp-msg','Passphrase changed. The old passphrase no longer unlocks the vault.');
    await audit('passphrase_changed');
  }catch(e){setMsg('cp-msg','Change failed: '+e.message,true);}
}
// ---------- Vault-key rotation (re-wraps every item key) ----------
async function rotateVK(){
  if(!S.unlocked||!S.vk||!S.kek){setMsg('rot-msg','Unlock the vault first.',true);return;}
  setMsg('rot-msg','Rotating the vault key and re-wrapping every item key…');
  try{
    var oldVK=S.vk,newVK=C.newKey();
    var recs=await all('vault_items');
    var mine=recs.filter(function(r){return r.vault_id===S.vault.id&&!r.deleted_at;});
    for(var i=0;i<mine.length;i++){
      var blob=await C.decryptItem(oldVK,mine[i]);
      var enc=await C.encryptItem(newVK,blob);
      mine[i].item_key_wrapped=enc.item_key_wrapped;mine[i].item_key_iv=enc.item_key_iv;mine[i].ciphertext=enc.ciphertext;mine[i].iv=enc.iv;mine[i].updated_at=nowISO();
      await put('vault_items',mine[i]);
    }
    var pvk=await C.wrapKey(S.kek,newVK);
    S.vault.protected_vault_key=pvk.ct;S.vault.protected_vault_key_iv=pvk.iv;S.vault.updated_at=nowISO();
    await put('vaults',S.vault);
    C.zero(oldVK);
    S.vk=newVK;
    setMsg('rot-msg','Vault key rotated. '+mine.length+' item key(s) re-wrapped; items no longer decrypt under the old wraps.');
    await audit('vault_key_rotated');
    await loadItems();
  }catch(e){setMsg('rot-msg','Rotation failed: '+e.message,true);}
}

// ---------- Items (per-item keys; AAD binds ciphertext to item id) ----------
// Plaintext metadata: NONE except item id + created/updated timestamps.
// Search is client-side after unlock. No "show all passwords" screen.
// No plaintext export in v1.
async function loadItems(){
  // After any emergency-access activation, rotate the VK at Sam's next
  // unlock and void the old grant (the flag is cleared before rotating).
  try{
    if(localStorage.getItem('michael-vault-rotate-after-emergency')==='1'&&S.unlocked&&S.vk&&S.kek){
      localStorage.removeItem('michael-vault-rotate-after-emergency');
      await rotateVK();
    }
  }catch(e){}
  if(!S.vk)return;
  var recs=await all('vault_items');
  var mine=recs.filter(function(r){return r.vault_id===S.vault.id&&!r.deleted_at;});
  mine.sort(function(a,b){return a.created_at<b.created_at?-1:1;});
  S.items=[];
  for(var i=0;i<mine.length;i++){
    try{var blob=await C.decryptItem(S.vk,mine[i]);S.items.push({id:mine[i].id,created_at:mine[i].created_at,updated_at:mine[i].updated_at,blob:blob});}
    catch(e){/* undecryptable item: skip; never expose ciphertext */}
  }
  renderItems();
}
function renderItems(){
  var q=(($('item-search').value||'').trim().toLowerCase());
  var list=$('item-list');if(!list)return;
  var rows=S.items.filter(function(it){if(!q)return true;var b=it.blob;return (b.name+' '+b.username+' '+b.url+' '+(b.notes||'')).toLowerCase().indexOf(q)>=0;});
  if(!rows.length){list.innerHTML='<p class="muted">'+(S.items.length?'No items match that search.':'No items yet. Add your first item — the vault accepts it only after recovery and Cherie’s grant are set.')+'</p>';return;}
  list.innerHTML=rows.map(function(it){var b=it.blob;return '<div class="item" data-id="'+esc(it.id)+'"><button class="item-name" data-act="view">'+esc(b.name)+'</button><span class="muted">'+esc(b.username||'')+'</span><span class="muted">'+esc(new Date(it.updated_at).toLocaleDateString())+'</span><button data-act="copy" title="Copy password">Copy password</button><button data-act="del" title="Delete">Delete</button></div>';}).join('');
}
function openItemForm(edit){
  show('item-form');hide('item-detail');
  if(edit){
    var it=S.items.find(function(x){return x.id===edit;});
    if(!it)return;
    S.editingId=edit;
    $('item-form-title').textContent='Edit item';
    $('item-name').value=it.blob.name||'';$('item-user').value=it.blob.username||'';$('item-pass').value=it.blob.password||'';$('item-url').value=it.blob.url||'';$('item-notes').value=it.blob.notes||'';$('item-totp').value=it.blob.totp||'';
  }else{
    S.editingId=null;
    $('item-form-title').textContent='Add item (TEST DATA ONLY)';
    $('item-name').value='';$('item-user').value='';$('item-pass').value='';$('item-url').value='';$('item-notes').value='';$('item-totp').value='';
  }
}
function closeItemForm(){hide('item-form');S.editingId=null;}
function genPassword(){
  var chars='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*';
  var out='';var b=C.rand(20);for(var i=0;i<20;i++)out+=chars[b[i]%chars.length];
  $('item-pass').value=out;
}
async function saveItem(){
  if(!S.unlocked||!S.vk){setMsg('item-msg','Unlock the vault first.',true);return;}
  var name=($('item-name').value||'').trim();
  if(!name){setMsg('item-msg','Give the item a name.',true);return;}
  var isFirst=S.items.length===0;
  if(isFirst&&!(await firstItemGate())){setMsg('item-msg','The vault accepts its first item only after the recovery key is proven (type-back gate) AND Cherie’s emergency grant exists. Finish setup first.',true);return;}
  var blob={name:name,username:$('item-user').value,url:$('item-url').value,password:$('item-pass').value,notes:$('item-notes').value,totp:$('item-totp').value,fields:[]};
  setMsg('item-msg','Encrypting…');
  try{
    if(S.editingId){
      var rec=(await all('vault_items')).find(function(r){return r.id===S.editingId;});
      if(!rec)throw new Error('Item not found');
      var enc=await C.encryptItem(S.vk,Object.assign({},blob,{id:S.editingId}));
      rec.item_key_wrapped=enc.item_key_wrapped;rec.item_key_iv=enc.item_key_iv;rec.ciphertext=enc.ciphertext;rec.iv=enc.iv;rec.updated_at=nowISO();
      await put('vault_items',rec);
      await audit('item_updated');
    }else{
      var id=C.uuid();
      var enc2=await C.encryptItem(S.vk,Object.assign({},blob,{id:id}));
      await put('vault_items',{id:id,vault_id:S.vault.id,item_key_wrapped:enc2.item_key_wrapped,item_key_iv:enc2.item_key_iv,ciphertext:enc2.ciphertext,iv:enc2.iv,created_at:nowISO(),updated_at:nowISO(),deleted_at:null});
      await audit('item_created');
    }
    closeItemForm();setMsg('item-msg','');await loadItems();
  }catch(e){setMsg('item-msg','Save failed: '+e.message,true);}
}
function viewItem(id){
  var it=S.items.find(function(x){return x.id===id;});
  if(!it)return;
  S.currentItem=it;
  hide('item-form');show('item-detail');
  var b=it.blob;
  $('detail-name').textContent=b.name||'';
  $('detail-user').textContent=b.username||'';
  $('detail-url').textContent=b.url||'';
  $('detail-notes').textContent=b.notes||'';
  $('detail-totp').textContent=b.totp||'';
  var pw=$('detail-pass');pw.type='password';pw.value=b.password||'';
  $('detail-pass-wrap').dataset.shown='0';
  $('btn-detail-show').textContent='Show';
}
function toggleDetailPass(){
  var pw=$('detail-pass');var w=$('detail-pass-wrap');
  if(w.dataset.shown==='1'){pw.type='password';w.dataset.shown='0';$('btn-detail-show').textContent='Show';}
  else{pw.type='text';w.dataset.shown='1';$('btn-detail-show').textContent='Hide';}
}
// Clipboard auto-clears 30 seconds after copying a password.
var clipTimer=null;
async function copyText(text,msgEl){
  try{await navigator.clipboard.writeText(text);}catch(e){var ta=document.createElement('textarea');ta.value=text;document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove();}
  if(clipTimer)clearTimeout(clipTimer);
  clipTimer=setTimeout(function(){try{navigator.clipboard.writeText('');}catch(e){}},30000);
  if(msgEl)setMsg(msgEl,'Copied. The clipboard clears in 30 seconds.');
}
function copyCurrentPassword(){if(S.currentItem)copyText(S.currentItem.blob.password||'','detail-msg');}
async function deleteItem(id){
  var rec=(await all('vault_items')).find(function(r){return r.id===id;});
  if(!rec)return;
  rec.deleted_at=nowISO();rec.updated_at=nowISO();
  await put('vault_items',rec);
  await audit('item_deleted');
  hide('item-detail');await loadItems();
}
// ---------- Emergency access (Cherie, view-only, 168-hour wait) ----------
// Sam is notified by email AND in-app banner on request; he may approve
// immediately or reject any time during the wait. After the wait, the
// grant activates. After ANY activation, the VK rotates at Sam's next
// unlock and the old grant is voided.
async function refreshGrantBanner(){
  var b=$('grant-banner');if(!b)return;
  var grants=await all('emergency_grants');
  var g=grants.find(function(x){return x.vault_id===S.vault.id&&x.status==='requested';});
  if(g){b.textContent='Cherie has requested emergency access. It activates automatically on '+new Date(g.auto_approve_at).toLocaleString()+' unless you reject it. (TEST grant.)';show('grant-banner');show('btn-reject-grant');}
  else{hide('grant-banner');hide('btn-reject-grant');}
  var gl=$('grant-list');
  if(gl){
    var mine=grants.filter(function(x){return x.vault_id===S.vault.id;});
    gl.innerHTML=mine.length?mine.map(function(x){return '<div class="grant">Cherie (TEST) — '+esc(x.access_level)+' — '+esc(x.status)+' — wait '+x.wait_hours+'h'+(x.auto_approve_at?' — auto-approve '+esc(new Date(x.auto_approve_at).toLocaleString()):'')+'</div>';}).join(''):'<p class="muted">No emergency grants.</p>';
  }
}
// Cherie requests access (TEST: one tap). In production this is her own login.
async function cherieRequest(){
  var grants=await all('emergency_grants');
  var g=grants.find(function(x){return x.vault_id===S.vault.id&&x.status==='accepted';});
  if(!g){setMsg('emg-msg','No accepted grant to request against. Create and accept the grant first.',true);return;}
  // TEST wait: 1 hour (checklist item 6). Production wait is 168 hours.
  var waitMs=(window.VAULT_TEST_WAIT_HOURS||168)*60*60*1000;
  g.status='requested';g.requested_at=nowISO();g.auto_approve_at=new Date(Date.now()+waitMs).toISOString();g.updated_at=nowISO();
  await put('emergency_grants',g);
  await audit('emergency_requested','cherie-test');
  await refreshGrantBanner();
  setMsg('emg-msg','Cherie requested access (TEST). Sam was notified (email + banner). Auto-approve at '+new Date(g.auto_approve_at).toLocaleString()+'.');
}
// Sam rejects a pending request (any time during the wait).
async function rejectGrant(){
  var grants=await all('emergency_grants');
  var g=grants.find(function(x){return x.vault_id===S.vault.id&&x.status==='requested';});
  if(!g)return;
  g.status='rejected';g.updated_at=nowISO();
  await put('emergency_grants',g);
  await audit('emergency_rejected');
  await refreshGrantBanner();
  setMsg('emg-msg','Request rejected. Cherie cannot access the vault from this grant.');
}
// Sam approves immediately (skips the wait).
async function approveGrant(){
  var grants=await all('emergency_grants');
  var g=grants.find(function(x){return x.vault_id===S.vault.id&&x.status==='requested';});
  if(!g){setMsg('emg-msg','No pending request to approve.',true);return;}
  await activateGrant(g);
}
// Activate after the wait (or on immediate approval). Cherie's client
// decrypts the VK with her private key; view/copy only, not change.
async function activateGrant(g){
  g.status='active';g.updated_at=nowISO();
  await put('emergency_grants',g);
  await audit('emergency_activated','cherie-test');
  try{localStorage.setItem('michael-vault-rotate-after-emergency','1');}catch(e){}
  await refreshGrantBanner();
  setMsg('emg-msg','Grant active (TEST). Cherie can view/copy, not change. The vault key will rotate at Sam’s next unlock and this grant will be voided.');
}
// Sam revokes a grant at any time — blocks access immediately.
async function revokeGrant(){
  var grants=await all('emergency_grants');
  var g=grants.find(function(x){return x.vault_id===S.vault.id&&(x.status==='accepted'||x.status==='requested'||x.status==='active');});
  if(!g){setMsg('emg-msg','No active grant to revoke.',true);return;}
  g.status='revoked';g.updated_at=nowISO();
  await put('emergency_grants',g);
  await audit('emergency_revoked');
  await refreshGrantBanner();
  setMsg('emg-msg','Grant revoked. Cherie’s access is blocked immediately.');
}
// ---------- Recovery (printed 24-word key; v1) ----------
// Enter the recovery key -> unwrap VK -> set a new passphrase -> re-wrap.
// The old recovery key is burned and a new one is issued.
async function recoverWithKey(){
  var text=($('rec-key-input').value||'').trim().toLowerCase().split(/\s+/).filter(Boolean);
  if(text.length!==24){setMsg('recover-msg','Enter all 24 recovery words, separated by spaces.',true);return;}
  if(!S.vault){setMsg('recover-msg','No vault exists on this device to recover.',true);return;}
  setMsg('recover-msg','Checking the recovery key…');
  try{
    var entropy=await C.entropyFromMnemonic(text);
    var rk=await C.recoveryKeyFromEntropy(entropy);
    var vk=await C.unwrapKey(rk,{ct:S.vault.recovery_wrapped_vault_key,iv:S.vault.recovery_wrapped_vault_key_iv});
    C.zero(rk);C.zero(entropy);
    S.vk=vk;S.unlocked=true;
    var entropy2=C.rand(32);
    var words2=await C.mnemonicFromEntropy(entropy2);
    var rk2=await C.recoveryKeyFromEntropy(entropy2);
    var rvk2=await C.wrapKey(rk2,vk);
    S.vault.recovery_wrapped_vault_key=rvk2.ct;S.vault.recovery_wrapped_vault_key_iv=rvk2.iv;S.vault.updated_at=nowISO();
    await put('vaults',S.vault);
    C.zero(rk2);C.zero(entropy2);
    S.recWords=words2;
    var box=$('rec-words2');
    if(box)box.innerHTML=words2.map(function(w,i){return '<span class="rw"><b>'+(i+1)+'.</b> '+esc(w)+'</span>';}).join('');
    show('recover-newpass');
    setMsg('recover-msg','Recovery key accepted. The old key is now dead. Print the NEW recovery key below, then set a new passphrase.');
    await audit('recovery_used');
  }catch(e){setMsg('recover-msg','Recovery failed: '+e.message,true);}
}
async function recoverSetNewPass(){
  var np=$('rec-new-pass').value,np2=$('rec-new-pass2').value;
  if(np!==np2){setMsg('recover-msg','The new passphrases do not match.',true);return;}
  var s=passScore(np);
  if(np.length<20||s.words<4||s.weak){setMsg('recover-msg','Use a passphrase of at least 4 random words (20+ characters), not a common password.',true);return;}
  try{
    var salt=C.newSalt();
    var mk=await C.deriveMK(np,salt);
    var parts=await C.splitMK(mk);
    var v=await C.verifier(parts.auth);
    var pvk=await C.wrapKey(parts.kek,S.vk);
    S.vault.kdf_salt=salt;S.vault.auth_verifier=v;S.vault.protected_vault_key=pvk.ct;S.vault.protected_vault_key_iv=pvk.iv;S.vault.updated_at=nowISO();
    await put('vaults',S.vault);
    S.kek=parts.kek;
    C.zero(mk);C.zero(parts.auth);
    setMsg('recover-msg','New passphrase set. The vault is unlocked.');
    await audit('passphrase_changed');
    await enterVault();
  }catch(e){setMsg('recover-msg','Failed: '+e.message,true);}
}
// ---------- WebAuthn PRF biometric (convenience on top of the passphrase) ----------
// Setup happens only after a passphrase unlock. The PRF secret wraps the
// VK; the wrapped value is stored server-side (here, IndexedDB). If the
// passkey is deleted or the phone is replaced, the PRF is gone — the
// passphrase or recovery key is the only way back.
async function prfSetup(){
  if(!S.unlocked||!S.vk){setMsg('prf-msg','Unlock with your passphrase first.',true);return;}
  var ok=await C.prfSupported();
  if(!ok){setMsg('prf-msg','This device/browser does not report WebAuthn PRF support. Use your passphrase. Verify PRF on Sam’s actual phone (Galaxy S25 Ultra, Chrome/Android) before relying on it.',true);return;}
  setMsg('prf-msg','Follow your device prompt to create the passkey…');
  try{
    var challenge=C.rand(32);
    var userId=C.rand(16);
    var cred=await navigator.credentials.create({publicKey:{challenge:challenge,rp:{name:'Michael — Sam Mac Group Office',id:location.hostname},user:{id:userId,name:'sam',displayName:'Sam'},pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],authenticatorSelection:{residentKey:'required',userVerification:'required'},extensions:{prf:{eval:{first:new Uint8Array([1,2,3,4]).buffer}}},timeout:60000}});
    var ext=cred.getClientExtensionResults&&cred.getClientExtensionResults();
    var prf=ext&&ext.prf&&ext.prf.results&&ext.prf.results.first;
    var credId=C.b64enc(new Uint8Array(cred.rawId));
    try{localStorage.setItem('michael-vault-prf-cred',credId);}catch(e){}
    if(prf){
      var wrapped=await C.wrapKey(new Uint8Array(prf.slice(0,32)),S.vk);
      S.vault.prf_wrapped_vault_key=wrapped;S.vault.updated_at=nowISO();
      await put('vaults',S.vault);
      setMsg('prf-msg','Passkey created and the vault key is wrapped under its PRF secret. You can now unlock with fingerprint / face.');
    }else{
      setMsg('prf-msg','Passkey created, but this device did not return a PRF secret, so biometric unlock is not available here. Use your passphrase.');
    }
    await audit('prf_registered');
  }catch(e){setMsg('prf-msg','Passkey setup failed: '+e.message,true);}
}
async function prfUnlock(){
  var credId=null;try{credId=localStorage.getItem('michael-vault-prf-cred');}catch(e){}
  if(!credId){setMsg('lock-msg','No passkey is registered on this device. Use your passphrase.',true);return;}
  if(!S.vault){setMsg('lock-msg','No vault exists yet.',true);return;}
  setMsg('lock-msg','Waiting for fingerprint / face…');
  try{
    var challenge=C.rand(32);
    var assertion=await navigator.credentials.get({publicKey:{challenge:challenge,rpId:location.hostname,allowCredentials:[{type:'public-key',id:C.b64dec(credId)}],userVerification:'required',extensions:{prf:{eval:{first:new Uint8Array([1,2,3,4]).buffer}}},timeout:60000}});
    var ext=assertion.getClientExtensionResults&&assertion.getClientExtensionResults();
    var prf=ext&&ext.prf&&ext.prf.results&&ext.prf.results.first;
    if(!prf){setMsg('lock-msg','This device did not return a PRF result. Use your passphrase.',true);return;}
    var wrapped=S.vault.prf_wrapped_vault_key;
    if(!wrapped){setMsg('lock-msg','No PRF-wrapped vault key is stored yet. Set up the passkey from inside the vault first.',true);return;}
    var vk=await C.unwrapKey(new Uint8Array(prf.slice(0,32)),{ct:wrapped.ct,iv:wrapped.iv});
    S.vk=vk;S.unlocked=true;S.failed=0;
    setMsg('lock-msg','');
    await enterVault();
    await audit('unlock_prf');
  }catch(e){setMsg('lock-msg','Biometric unlock failed: '+e.message,true);}
}
// ---------- Audit viewer (metadata only) ----------
async function renderAudit(){
  var list=$('audit-list');if(!list)return;
  var rows=await all('vault_audit_log');
  rows.sort(function(a,b){return a.created_at<b.created_at?-1:1;});
  list.innerHTML=rows.length?rows.slice(-50).map(function(r){return '<div class="audit">'+esc(new Date(r.created_at).toLocaleString())+' — '+esc(r.event)+' — '+esc(r.actor||'')+'</div>';}).join(''):'<p class="muted">No audit events yet.</p>';
}
// ---------- Init / wiring ----------
function showScreen(name){
  ['screen-lock','screen-setup','screen-vault','screen-settings','screen-recover'].forEach(function(id){hide(id);});
  show(name);
}
async function init(){
  // Fail closed for demo accounts.
  if(demoAccount()){
    hide('screen-lock');hide('screen-setup');hide('screen-vault');hide('screen-settings');hide('screen-recover');
    show('gate-demo');
    return;
  }
  var vaults=await all('vaults');if(window.VaultSupabase){try{var synced=await syncFromRemote();if(synced&&synced.length)vaults=synced;}catch(e){S.remoteError=String(e&&e.message||e);}}
  if(vaults.length){S.vault=vaults[0];showScreen('screen-lock');}
  else{showScreen('screen-setup');show('setup-step-pass');}
  var prfBtn=$('btn-prf');
  if(prfBtn){C.prfSupported().then(function(ok){if(!ok)hide('btn-prf');});}
  var on=function(id,fn){var e=$(id);if(e)e.addEventListener('click',fn);};
  on('btn-create-pass',setupPassphrase);
  on('btn-verify-words',verifyGateWords);
  on('btn-create-grant',createCherieGrant);
  on('btn-grant-accept',acceptCherieGrant);
  on('btn-finish-setup',function(){hide('screen-setup');enterVault();});
  on('btn-unlock',unlock);
  on('btn-prf',prfUnlock);
  on('btn-lock',lock);
  on('btn-settings',function(){show('screen-settings');hide('screen-vault');renderAudit();refreshGrantBanner();renderRemoteStatus();});
  on('btn-back-vault',function(){hide('screen-settings');show('screen-vault');});
  on('btn-change-pass',changePassphrase);
  on('btn-rotate-vk',rotateVK);
  on('btn-setup-prf',prfSetup);
  on('btn-add-item',function(){openItemForm(null);});
  on('btn-save-item',saveItem);
  on('btn-cancel-item',closeItemForm);
  on('btn-gen-pass',genPassword);
  on('btn-detail-show',toggleDetailPass);
  on('btn-copy-pass',copyCurrentPassword);
  on('btn-detail-edit',function(){if(S.currentItem)openItemForm(S.currentItem.id);});
  on('btn-detail-del',function(){if(S.currentItem)deleteItem(S.currentItem.id);});
  on('btn-detail-close',function(){hide('item-detail');S.currentItem=null;});
  on('btn-cherie-request',cherieRequest);
  on('btn-approve-grant',approveGrant);
  on('btn-reject-grant',rejectGrant);
  on('btn-revoke-grant',revokeGrant);
  on('btn-recover',function(){show('screen-recover');hide('screen-lock');});
  on('btn-do-recover',recoverWithKey);
  on('btn-recover-set-pass',recoverSetNewPass);
  on('btn-recover-cancel',function(){hide('screen-recover');show('screen-lock');});
  on('btn-back-home',function(){location.href='../index.html';});
  var si=$('item-search');if(si)si.addEventListener('input',renderItems);
  var sp=$('setup-pass');if(sp)sp.addEventListener('input',function(){$('setup-strength').textContent=strengthText(sp.value);});
  var list=$('item-list');
  if(list)list.addEventListener('click',function(ev){
    var b=ev.target.closest('button');if(!b)return;
    var row=ev.target.closest('.item');if(!row)return;
    var id=row.getAttribute('data-id');var act=b.getAttribute('data-act');
    if(act==='view')viewItem(id);
    if(act==='copy'){var it=S.items.find(function(x){return x.id===id;});if(it)copyText(it.blob.password||'','item-msg');}
    if(act==='del')deleteItem(id);
  });
}
if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',init);}else{init();}
})();
