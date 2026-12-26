/* Sam's Vault — Supabase store adapter (design section 5).
 *
 * Project: sam-mac-vault (ref xwkidpconjyhmktoalwh, us-east-1).
 *   https://xwkidpconjyhmktoalwh.supabase.co
 * The publishable key below is the browser-safe client key: it is
 * governed by Row Level Security and can only ever return rows the
 * signed-in Supabase user owns. It is NOT a secret and NEVER unlocks
 * the vault on its own — the vault still has its own verifier, and
 * every value sent here is ciphertext (or a wrapped key) only.
 *
 * How this adapter is used (see vault.js): IndexedDB on this device
 * stays the vault's local ciphertext cache. Every local write is
 * mirrored to Supabase when — and only when — a Supabase Auth session
 * exists (a signed-in session token in localStorage, put there by a
 * Supabase Auth sign-in, never by the vault). At startup the vault
 * pulls the owner's rows down from Supabase when such a session
 * exists. With no session, mirror/sync are no-ops and the vault
 * keeps working from its local ciphertext cache; Settings shows
 * that state honestly instead of pretending to sync.
 *
 * Why the session gate: the schema's RLS policies require
 * auth.uid() = vaults.owner_id for every row. An anonymous caller
 * (publishable key alone) gets zero rows — verified live Dec 26, 2026:
 * GET /rest/v1/vaults returned [] with no session. So until Sam has
 * a Supabase Auth user and signs the app shell in as him, there is
 * nothing for the client to sync, and this adapter must not fake it.
 * Provisioning that Auth user (email + a password Sam chooses) is a
 * Tiffany/Sam step; this adapter needs no change when it happens.
 *
 * Id mapping: local ids are bare uuids (C.uuid()), the same form
 * Supabase id columns use, so ids pass through unchanged; stripPrefix
 * only tolerates a legacy '<prefix>-<uuid>' form. Wrapped keys
 * are stored in Supabase as one base64 value, IV || ciphertext
 * (the schema's shape); locally the IV sits in a sibling field.
 * Rows that cannot be mapped to a uuid (a TEST grant whose
 * grantee_user_id is a placeholder, not Cherie's real Supabase
 * Auth user id) are skipped, never invented: mirror() returns
 * {skipped:true, reason} for those and the local row stays local.
 */
(function(){
'use strict';
var SB_URL='https://xwkidpconjyhmktoalwh.supabase.co';
var SB_KEY='sb_publishable_ZIAmNU8uVABraGmy3RZvwA_BMfu67QG';
var TOKEN_KEY='sb-xwkidpconjyhmktoalwh-auth-token';
var C=window.VaultCrypto;
var S=window.VaultSupabase={};

function b64dec(s){return C.b64dec(s);}
function b64enc(u){return C.b64enc(u);}
function isUuid(s){return typeof s==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);}
function stripPrefix(id){if(!id)return null;var m=/^(vault|item|grant|audit)-(.+)$/.exec(id);return m?m[2]:id;}
function addPrefix(prefix,id){return id||null;} // Local ids are bare uuids (C.uuid()), the same form Supabase uses: nothing to add.

/* --- Session: read-only. The vault never creates a session. --- */
function sessionToken(){
  try{
    var raw=localStorage.getItem(TOKEN_KEY);
    if(!raw)return null;
    var j=JSON.parse(raw);
    return j.access_token||null;
  }catch(e){return null;}
}
function ownerId(){
  var t=sessionToken();if(!t)return null;
  try{
    var payload=t.split('.')[1].replace(/-/g,'+').replace(/_/g,'/');
    return JSON.parse(atob(payload)).sub||null;
  }catch(e){return null;}
}
S.sessionToken=sessionToken;
S.ownerId=ownerId;
S.available=function(){return !!sessionToken();};

/* --- Transport: plain fetch, no extra dependency. --- */
function req(path,method,body,extraHeaders){
  var h={'apikey':SB_KEY,'Content-Type':'application/json'};
  var t=sessionToken();
  h['Authorization']='Bearer '+(t||SB_KEY);
  if(extraHeaders)for(var k in extraHeaders)h[k]=extraHeaders[k];
  return fetch(SB_URL+'/rest/v1/'+path,{
    method:method||'GET',headers:h,
    body:body?JSON.stringify(body):undefined
  }).then(function(r){
    return r.text().then(function(text){
      var data=null;
      try{data=text?JSON.parse(text):null;}catch(e){}
      if(!r.ok){
        var err=new Error('Supabase '+r.status+': '+((data&&data.message)||text||r.statusText));
        err.status=r.status;err.body=data;throw err;
      }
      return data;
    });
  });
}
S.probe=function(){
  return req('vaults?select=id&limit=1','GET').then(
    function(){return {reachable:true};},
    function(){return {reachable:false};}
  );
};
function upsert(table,row){
  return req(table+'?on_conflict=id','POST',row,{'Prefer':'resolution=merge-duplicates'});
}
S.listVaultsForOwner=function(){
  var o=ownerId();if(!o)return Promise.resolve([]);
  return req('vaults?owner_id=eq.'+encodeURIComponent(o)+'&select=*','GET');
};
S.listItems=function(vaultUuid){
  return req('vault_items?vault_id=eq.'+encodeURIComponent(vaultUuid)+'&select=*&order=created_at','GET');
};
S.listGrants=function(vaultUuid){
  return req('emergency_grants?vault_id=eq.'+encodeURIComponent(vaultUuid)+'&select=*','GET');
};
/* Grantee reads go only through the SECURITY DEFINER function, never a direct SELECT. */
S.emergencyRead=function(grantUuid){
  return req('rpc/vault_emergency_read','POST',{p_grant_id:grantUuid});
};

/* --- Packing: one base64 value, IV (12 bytes) || ciphertext. --- */
function pack(field,rec){
  var ct=rec[field];if(!ct)return null;
  var iv=rec[field+'_iv'];if(!iv)return ct;
  var ivB=b64dec(iv),ctB=b64dec(ct);
  var out=new Uint8Array(ivB.length+ctB.length);
  out.set(ivB,0);out.set(ctB,ivB.length);
  return b64enc(out);
}
function unpack(packed){
  if(!packed)return {iv:null,data:null};
  var raw=b64dec(packed);
  if(raw.length<=12)return {iv:null,data:packed};
  return {iv:b64enc(raw.slice(0,12)),data:b64enc(raw.slice(12))};
}

/* --- Row mapping: local IndexedDB shape <-> Supabase section 5 shape. --- */
S.toVaultRow=function(rec){
  var o=ownerId();if(!o)return null;
  //
  //
  return {
    id:stripPrefix(rec.id),owner_id:o,
    kdf_name:rec.kdf_name,kdf_params:rec.kdf_params,kdf_salt:rec.kdf_salt,
    auth_verifier:rec.auth_verifier,
    protected_vault_key:pack('protected_vault_key',rec),
    recovery_wrapped_vault_key:pack('recovery_wrapped_vault_key',rec),
    created_at:rec.created_at,updated_at:rec.updated_at,
    kdf_version:rec.kdf_version
  };
};
S.fromVaultRow=function(row){
  var pk=unpack(row.protected_vault_key);
  var rk=unpack(row.recovery_wrapped_vault_key);
  return {
    id:addPrefix('vault',row.id),owner_id:'sam-test-owner',
    kdf_name:row.kdf_name,kdf_params:row.kdf_params,kdf_salt:row.kdf_salt,
    auth_verifier:row.auth_verifier,
    protected_vault_key:pk.data,protected_vault_key_iv:pk.iv,
    recovery_wrapped_vault_key:rk.data,recovery_wrapped_vault_key_iv:rk.iv,
    created_at:row.created_at,updated_at:row.updated_at,
    kdf_version:row.kdf_version
  };
};
S.toItemRow=function(rec){
  return {
    id:stripPrefix(rec.id),vault_id:stripPrefix(rec.vault_id),
    item_key_wrapped:pack('item_key_wrapped',rec),
    ciphertext:rec.ciphertext,iv:rec.iv,
    created_at:rec.created_at,updated_at:rec.updated_at,
    deleted_at:rec.deleted_at||null
  };
};
S.fromItemRow=function(row,localVaultId){
  var wk=unpack(row.item_key_wrapped);
  return {
    id:addPrefix('item',row.id),vault_id:localVaultId,
    item_key_wrapped:wk.data,item_key_iv:wk.iv,
    ciphertext:row.ciphertext,iv:row.iv,
    created_at:row.created_at,updated_at:row.updated_at,
    deleted_at:row.deleted_at||null
  };
};
S.toGrantRow=function(rec){
  /* A TEST grant's placeholder grantee id is not a uuid and cannot be
     stored in the uuid column. Skip it; never invent Cherie's id. */
  if(!isUuid(rec.grantee_user_id))return null;
  return {
    id:stripPrefix(rec.id),vault_id:stripPrefix(rec.vault_id),
    grantee_user_id:rec.grantee_user_id,
    grantee_rsa_pubkey:rec.grantee_rsa_pubkey,
    wrapped_vault_key:pack('wrapped_vault_key',rec),
    access_level:rec.access_level||'view',
    wait_hours:rec.wait_hours,
    status:rec.status,requested_at:rec.requested_at||null,
    auto_approve_at:rec.auto_approve_at||null,
    created_at:rec.created_at,updated_at:rec.updated_at
  };
};
S.fromGrantRow=function(row,localVaultId){
  var wk=unpack(row.wrapped_vault_key);
  return {
    id:addPrefix('grant',row.id),vault_id:localVaultId,
    grantee_user_id:row.grantee_user_id,
    grantee_rsa_pubkey:row.grantee_rsa_pubkey,
    wrapped_vault_key:wk.data,wrapped_vault_key_iv:wk.iv,
    access_level:row.access_level,wait_hours:row.wait_hours,
    status:row.status,requested_at:row.requested_at,
    auto_approve_at:row.auto_approve_at,
    created_at:row.created_at,updated_at:row.updated_at
  };
};
S.toAuditRow=function(rec){
  return {
    id:stripPrefix(rec.id),
    vault_id:rec.vault_id?stripPrefix(rec.vault_id):null,
    actor:rec.actor,event:rec.event,ip:rec.ip||'local',
    created_at:rec.created_at
  };
};
S.fromAuditRow=function(row,localVaultId){
  return {
    id:addPrefix('audit',row.id),
    vault_id:row.vault_id?localVaultId:null,
    actor:row.actor,event:row.event,ip:row.ip,
    created_at:row.created_at
  };
};

/* --- Mirror: one local write -> one Supabase upsert, when a session exists. --- */
S.mirror=function(store,rec){
  if(!S.available())return Promise.resolve({synced:false,reason:'no Supabase session'});
  var row=null,table=null;
  if(store==='vaults'){table='vaults';row=S.toVaultRow(rec);}
  else if(store==='vault_items'){table='vault_items';row=S.toItemRow(rec);}
  else if(store==='emergency_grants'){table='emergency_grants';row=S.toGrantRow(rec);}
  else if(store==='vault_audit_log'){table='vault_audit_log';row=S.toAuditRow(rec);}
  else return Promise.resolve({synced:false,reason:'unknown store '+store});
  if(!row)return Promise.resolve({synced:false,skipped:true,reason:store+' row cannot be mapped to a uuid (TEST placeholder id?) — kept local only'});
  return upsert(table,row).then(function(){return {synced:true};});
};
S.lastSkip=null;
})();
