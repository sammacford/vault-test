/* Sam's Vault — isolated crypto module (minimal dependencies).
 * Argon2id via pinned hash-wasm 4.11.0 (SRI pinned in index.html).
 * AES-256-GCM, HKDF-SHA256, HMAC-SHA256, RSA-OAEP/SHA-256 via WebCrypto.
 * BIP39 mnemonic (24 words) — the public English wordlist is loaded at
 * runtime from the pinned CDN (public data, not code); setup fails closed
 * if it cannot load. Vendoring the wordlist removes that fetch.
 * Keys are Uint8Array; callers must zero them after use (VaultCrypto.zero).
 * NEVER log keys, passphrases, recovery words, or decrypted values.
 */
(function () {
  'use strict';
  var V = window.VaultCrypto = {};

  // ---------- encoding ----------
  function b64enc(u8){var s='';for(var i=0;i<u8.length;i++)s+=String.fromCharCode(u8[i]);return btoa(s);}
  function b64dec(b){var s=atob(b);var u=new Uint8Array(s.length);for(var i=0;i<s.length;i++)u[i]=s.charCodeAt(i);return u;}
  function utf8(s){return new TextEncoder().encode(s);}
  function rand(n){var u=new Uint8Array(n);crypto.getRandomValues(u);return u;}
  function zero(u){if(u&&u.fill)u.fill(0);}
  V.b64enc=b64enc; V.b64dec=b64dec; V.rand=rand; V.zero=zero;
  V.uuid=function(){return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g,function(c){var r=rand(1)[0]%16;return (c==='x'?r:(r&0x3|0x8)).toString(16);});};

  // ---------- KDF: Argon2id (hash-wasm), design section 1 params ----------
  V.KDF={name:'argon2id',m:65536,t:3,p:4,version:19,hashLen:32,saltLen:16};
  V.newSalt=function(){return b64enc(rand(16));};
  V.lastKdfMs=null;
  V.waitForArgon2=async function(ms){var e=Date.now()+(ms||15000);while(!window.hashwasm||!window.hashwasm.argon2id){if(Date.now()>e)throw new Error('Argon2 (hash-wasm) did not load. Check your connection and reload. The vault will not use a weaker KDF.');await new Promise(function(r){setTimeout(r,100);});}}; V.deriveMK=async function(pass,saltB64){
    await V.waitForArgon2();
    var t0=performance.now();
    var out=await window.hashwasm.argon2id({password:pass,salt:b64dec(saltB64),parallelism:4,iterations:3,memorySize:65536,hashLength:32,outputType:'binary'});
    V.lastKdfMs=Math.round(performance.now()-t0);
    return out; // Master Key (32 bytes)
  };
  // Documented fallback ONLY if no audited Argon2 WASM is available (design s.1):
  // PBKDF2-HMAC-SHA256, 600,000 iterations. Not used while hash-wasm loads.
  V.pbkdf2Fallback=async function(pass,saltB64){
    var k=await crypto.subtle.importKey('raw',utf8(pass),'PBKDF2',false,['deriveBits']);
    var bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:b64dec(saltB64),iterations:600000,hash:'SHA-256'},k,256);
    return new Uint8Array(bits);
  };
  // ---------- HKDF split: MK -> KEK / AUTH (distinct context strings) ----------
  async function hkdf(mk,info){
    var k=await crypto.subtle.importKey('raw',mk,'HKDF',false,['deriveBits']);
    var bits=await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt:new Uint8Array(0),info:utf8(info)},k,256);
    return new Uint8Array(bits);
  }
  V.splitMK=async function(mk){
    return {kek:await hkdf(mk,'michael-vault-kek-v1'),auth:await hkdf(mk,'michael-vault-auth-v1')};
  };
  // ---------- Server verifier: HMAC-SHA256(key=AUTH, "michael-vault-auth-v1") ----------
  V.verifier=async function(auth){
    var k=await crypto.subtle.importKey('raw',auth,{name:'HMAC',hash:'SHA-256'},false,['sign']);
    var s=await crypto.subtle.sign('HMAC',k,utf8('michael-vault-auth-v1'));
    return b64enc(new Uint8Array(s));
  };
  // Constant-time comparison of two base64 strings (verifier check).
  V.ctEqual=function(a,b){
    if(typeof a!=='string'||typeof b!=='string')return false;
    if(a.length!==b.length)return false;
    var d=0;for(var i=0;i<a.length;i++)d|=(a.charCodeAt(i)^b.charCodeAt(i));
    return d===0;
  };
  // ---------- AES-256-GCM ----------
  async function aesEnc(key,pt,aad){
    var k=await crypto.subtle.importKey('raw',key,{name:'AES-GCM',length:256},false,['encrypt']);
    var iv=rand(12); // 96-bit IV, fresh per encryption
    var p={name:'AES-GCM',iv:iv,tagLength:128};
    if(aad)p.additionalData=utf8(aad);
    var ct=await crypto.subtle.encrypt(p,k,pt);
    return {ct:b64enc(new Uint8Array(ct)),iv:b64enc(iv)};
  }
  async function aesDec(key,ctB64,ivB64,aad){
    var k=await crypto.subtle.importKey('raw',key,{name:'AES-GCM',length:256},false,['decrypt']);
    var p={name:'AES-GCM',iv:b64dec(ivB64),tagLength:128};
    if(aad)p.additionalData=utf8(aad);
    var pt=await crypto.subtle.decrypt(p,k,b64dec(ctB64));
    return new Uint8Array(pt);
  }
  V.aesEnc=aesEnc; V.aesDec=aesDec;
  V.newKey=function(){return rand(32);};
  V.wrapKey=async function(wk,key){return await aesEnc(wk,key,null);};
  V.unwrapKey=async function(wk,w){return await aesDec(wk,w.ct,w.iv,null);};
  // ---------- Item blob ----------
  // One JSON blob per item, encrypted under a fresh per-item key (IK).
  // AAD binds the ciphertext to the item id + version: "vault-item-v1:"+id.
  V.encryptItem=async function(vk,item){
    var ik=rand(32);
    var blob=utf8(JSON.stringify(item));
    var enc=await aesEnc(ik,blob,'vault-item-v1:'+item.id);
    var wrapped=await V.wrapKey(vk,ik);
    zero(ik);
    return {item_key_wrapped:wrapped.ct,item_key_iv:wrapped.iv,ciphertext:enc.ct,iv:enc.iv};
  };
  V.decryptItem=async function(vk,rec){
    var ik=await V.unwrapKey(vk,{ct:rec.item_key_wrapped,iv:rec.item_key_iv});
    try{
      var pt=await aesDec(ik,rec.ciphertext,rec.iv,'vault-item-v1:'+rec.id);
      return JSON.parse(new TextDecoder().decode(pt));
    } finally { zero(ik); }
  };
  // ---------- RSA-OAEP (Cherie emergency grant) ----------
  V.rsaGenerate=async function(){
    var kp=await crypto.subtle.generateKey({name:'RSA-OAEP',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['encrypt','decrypt']);
    var pub=await crypto.subtle.exportKey('spki',kp.publicKey);
    var priv=await crypto.subtle.exportKey('pkcs8',kp.privateKey);
    return {pubB64:b64enc(new Uint8Array(pub)),privB64:b64enc(new Uint8Array(priv)),pubKey:kp.publicKey,privKey:kp.privateKey};
  };
  V.rsaImportPub=async function(pubB64){
    return await crypto.subtle.importKey('spki',b64dec(pubB64),{name:'RSA-OAEP',hash:'SHA-256'},true,['encrypt']);
  };
  V.rsaImportPriv=async function(privB64){
    return await crypto.subtle.importKey('pkcs8',b64dec(privB64),{name:'RSA-OAEP',hash:'SHA-256'},true,['decrypt']);
  };
  V.rsaEncryptVK=async function(pubKey,vk){
    var ct=await crypto.subtle.encrypt({name:'RSA-OAEP'},pubKey,vk);
    return b64enc(new Uint8Array(ct));
  };
  V.rsaDecryptVK=async function(privKey,wrappedB64){
    var pt=await crypto.subtle.decrypt({name:'RSA-OAEP'},privKey,b64dec(wrappedB64));
    return new Uint8Array(pt);
  };
  // Wrap Cherie's RSA private key under a key from her own password
  // (PBKDF2-HMAC-SHA256, 600,000 iterations, design s.1 fallback params).
  // Her private key never leaves her device unwrapped.
  V.wrapPrivKey=async function(password,privB64){
    var salt=rand(16);
    var k=await crypto.subtle.importKey('raw',utf8(password),'PBKDF2',false,['deriveBits']);
    var bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:salt,iterations:600000,hash:'SHA-256'},k,256);
    var enc=await aesEnc(new Uint8Array(bits),b64dec(privB64),null);
    return {salt:b64enc(salt),ct:enc.ct,iv:enc.iv};
  };
  V.unwrapPrivKey=async function(password,wrapped){
    var k=await crypto.subtle.importKey('raw',utf8(password),'PBKDF2',false,['deriveBits']);
    var bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:b64dec(wrapped.salt),iterations:600000,hash:'SHA-256'},k,256);
    var pt=await aesDec(new Uint8Array(bits),wrapped.ct,wrapped.iv,null);
    return b64enc(pt);
  };
  // ---------- BIP39 mnemonic (24 words, 256-bit entropy) ----------
  V.WORDLIST_URL='https://cdn.jsdelivr.net/npm/bip39@3.1.0/src/wordlists/english.json';
  var _wl=null;
  V.loadWordlist=async function(){
    if(_wl)return _wl;
    var r=await fetch(V.WORDLIST_URL,{cache:'force-cache'});
    if(!r.ok)throw new Error('BIP39 wordlist fetch failed');
    var list=await r.json();
    if(!Array.isArray(list)||list.length!==2048||list[0]!=='abandon')throw new Error('BIP39 wordlist invalid');
    _wl=list;return _wl;
  };
  V.mnemonicFromEntropy=async function(entropy){
    var wl=await V.loadWordlist();
    var h=await crypto.subtle.digest('SHA-256',entropy);
    var hash=new Uint8Array(h);
    var bits=[];
    for(var i=0;i<entropy.length;i++)for(var b=7;b>=0;b--)bits.push((entropy[i]>>b)&1);
    for(var b=7;b>=0;b--)bits.push((hash[0]>>b)&1); // first 8 bits = checksum
    var words=[];
    for(var w=0;w<24;w++){var idx=0;for(var k=0;k<11;k++)idx=(idx<<1)|bits[w*11+k];words.push(wl[idx]);}
    return words;
  };
  V.entropyFromMnemonic=async function(words){
    var wl=await V.loadWordlist();
    if(!words||words.length!==24)throw new Error('Recovery key must be 24 words');
    var idx=words.map(function(w){var i=wl.indexOf(w.toLowerCase().trim());if(i<0)throw new Error('Unknown recovery word: '+w);return i;});
    var bits=[];
    idx.forEach(function(n){for(var b=10;b>=0;b--)bits.push((n>>b)&1);});
    var entropy=new Uint8Array(32);
    for(var i=0;i<32;i++){var v=0;for(var b=0;b<8;b++)v=(v<<1)|bits[i*8+b];entropy[i]=v;}
    var cs=0;for(var b=0;b<8;b++)cs=(cs<<1)|bits[256+b];
    var h=await crypto.subtle.digest('SHA-256',entropy);
    var expect=(new Uint8Array(h))[0];
    if(cs!==expect)throw new Error('Recovery key checksum mismatch');
    return entropy;
  };
  // Recovery wrapping: VK wrapped under a key derived from the recovery
  // entropy via HKDF-SHA256.
  V.recoveryKeyFromEntropy=async function(entropy){
    var k=await crypto.subtle.importKey('raw',entropy,'HKDF',false,['deriveBits']);
    var bits=await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt:new Uint8Array(0),info:utf8('michael-vault-recovery-v1')},k,256);
    return new Uint8Array(bits);
  };
  // ---------- WebAuthn PRF (biometric convenience, on top of passphrase) ----------
  // True only if this browser/device reports PRF support. Verify on Sam's
  // actual phone (Galaxy S25 Ultra, Chrome/Android) before promising it.
  V.prfSupported=async function(){
    try{
      if(!window.PublicKeyCredential)return false;
      if(!PublicKeyCredential.getClientCapabilities)return false;
      var caps=await PublicKeyCredential.getClientCapabilities();
      return !!(caps&&caps.prf);
    }catch(e){return false;}
  };
})();
