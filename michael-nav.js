/* Michael's office — three-button nav (Sam's order, Dec 26, 2026).
 *
 * Adds three plain buttons to Michael's office (the Top CEO view):
 *   "Recaps from Michael" — a recaps view built from the recap material
 *     Michael already shows on his office page: the Money spotlight and
 *     the "Reports due" organisation recap (filed on time / filed late /
 *     missing / slipping / who needs a word).
 *   "Recommendations from Michael" — a recommendations view built from
 *     the advice material Michael already shows: Advice by company and
 *     Advertising advice.
 *   "Vault" — opens Sam's Vault (full/vault/).
 * Neither a recaps view nor a recommendations view existed as its own
 * screen before this file, so both views are built here. They reuse
 * Michael's own rendered sections: sections are only hidden and shown,
 * never copied, so company buttons and read-aloud keep working exactly
 * as they do on Michael's office, and the views always match what
 * Michael's office shows. Plain buttons, no circles, no clutter.
 * Loaded after the app's own script (defer); none of the app's own
 * code is changed.
 */
(function(){
'use strict';
var main=document.querySelector('main');
if(!main)return;
/* Button row + view styles, in the app's own plain style. */
var st=document.createElement('style');
st.textContent=
'.mnav{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0 18px}'+'
'+'.mnav button{flex:1 1 170px;background:#0b1220;color:#fff;border:1px solid #0b1220;border-radius:10px;padding:13px 14px;font:700 16px/1.3 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;cursor:pointer;text-align:center}'+'
'+'.mnav button:active{opacity:.85}'+'
'+'.mnav-hide{display:none!important}';
document.head.appendChild(st);

function isOffice(){
  var h1=main.querySelector('h1');
  return !!h1&&h1.textContent.trim()==='Michael\u2019s office';
}
function eyebrowText(){
  var e=main.querySelector('.eyebrow');
  return e?e.textContent.trim():'';
}
function inject(){
  if(!isOffice()||main.querySelector('.mnav'))return;
  var h1=main.querySelector('h1');
  var nav=document.createElement('div');
  nav.className='mnav';
  nav.setAttribute('role','group');
  nav.setAttribute('aria-label','Michael');
  var b1=document.createElement('button');
  b1.type='button';b1.textContent='Recaps from Michael';b1.setAttribute('data-mnav','recaps');
  var b2=document.createElement('button');
  b2.type='button';b2.textContent='Recommendations from Michael';b2.setAttribute('data-mnav','recs');
  var b3=document.createElement('button');
  b3.type='button';b3.textContent='Vault';b3.setAttribute('data-mnav','vault');
  nav.appendChild(b1);nav.appendChild(b2);nav.appendChild(b3);
  h1.after(nav);
  nav.addEventListener('click',function(ev){
    var b=ev.target&&ev.target.closest?ev.target.closest('button[data-mnav]'):null;
    if(!b)return;
    var which=b.getAttribute('data-mnav');
    if(which==='vault'){window.location.href='vault/';return;}
    if(which==='recaps')openView('recaps');
    if(which==='recs')openView('recs');
  });
}
/* Find the .heading div whose h2 reads the given text. */
function headingDiv(text){
  var hs=main.querySelectorAll('.heading');
  for(var i=0;i<hs.length;i++){
    var h=hs[i].querySelector('h2');
    if(h&&h.textContent.trim()===text)return hs[i];
  }
  return null;
}
function moneyArticle(){
  var arts=main.querySelectorAll('article');
  for(var i=0;i<arts.length;i++){
    var h=arts[i].querySelector('h3');
    if(h&&h.textContent.trim()==='Money spotlight')return arts[i];
  }
  return null;
}
/* The sections each view shows, as the office page's own child nodes. */
function targetsFor(kind){
  var kids=Array.prototype.slice.call(main.children);
  var out=[];
  var org=document.getElementById('org');
  var ads=document.getElementById('ads');
  var adv=headingDiv('Advice by company');
  var money=moneyArticle();
  var i;
  if(kind==='recaps'){
    if(money)out.push(money);
    var start=org?kids.indexOf(org):-1;
    var end=ads?kids.indexOf(ads):kids.length;
    if(start>=0){for(i=start;i<end;i++)out.push(kids[i]);}
    return out;
  }
  var a=adv?kids.indexOf(adv):-1;
  var o=org?kids.indexOf(org):kids.length;
  if(a>=0){for(i=a;i<o;i++)out.push(kids[i]);}
  var d=ads?kids.indexOf(ads):-1;
  if(d>=0){for(i=d;i<kids.length;i++)out.push(kids[i]);}
  return out;
}
var chrome=null;
function openView(kind){
  if(chrome)return;
  var targets=targetsFor(kind);
  if(!targets.length)return;
  try{if(window.speechSynthesis)window.speechSynthesis.cancel();}catch(e){}
  var title=kind==='recaps'?'Recaps from Michael':'Recommendations from Michael';
  var intro=kind==='recaps'?
    'Michael\u2019s daily recap \u2014 the reports that came in, the money they show, and what is still missing.':
    'Michael\u2019s recommendations \u2014 his advice for each company, and his advertising advice.';
  var back=document.createElement('button');
  back.type='button';back.className='back';back.textContent='\u2039 Back to Michael\u2019s office';
  back.addEventListener('click',closeView);
  var eye=document.createElement('div');eye.className='eyebrow';eye.textContent=eyebrowText();
  var h1=document.createElement('h1');h1.textContent=title;
  var p=document.createElement('p');p.textContent=intro;
  chrome=[back,eye,h1,p];
  var kids=Array.prototype.slice.call(main.children);
  kids.forEach(function(k){if(targets.indexOf(k)<0)k.classList.add('mnav-hide');});
  main.insertBefore(p,main.firstChild);
  main.insertBefore(h1,p);
  main.insertBefore(eye,h1);
  main.insertBefore(back,eye);
  document.title=title+' | Sam Mac Group Office';
  window.scrollTo(0,0);
}
function closeView(){
  if(!chrome)return;
  chrome.forEach(function(n){if(n.parentNode)n.parentNode.removeChild(n);});
  chrome=null;
  var hidden=main.querySelectorAll('.mnav-hide');
  for(var i=0;i<hidden.length;i++)hidden[i].classList.remove('mnav-hide');
  document.title='Michael\u2019s office | Sam Mac Group Office';
  window.scrollTo(0,0);
}
/* Michael's office re-renders whenever Sam navigates, so re-inject after every render. */
var obs=new MutationObserver(function(){inject();});
obs.observe(main,{childList:true});
inject();
})();
