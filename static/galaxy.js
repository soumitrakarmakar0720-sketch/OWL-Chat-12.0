(()=>{
const req=(k,i=0,d)=>api('/api/galaxy/'+k+'/'+i,d), act=(d,t,f)=>btn121(d,t,async()=>{try{await f()}catch(e){owlNotice(e.message)}});
async function sessions(){let d=dialog122('Active sessions');let r=await req('sessions');infinityLine(d,r.count+' active login sessions');act(d,'Sign out all other sessions',async()=>{if(await owlConfirm('Revoke other sessions?')){let r=await req('sessions',0,{});infinityLine(d,r.count+' remaining session')}})}
const old=view122;view122=async function(r){await old(r);let d=[...document.querySelectorAll('dialog.story122[open]')].at(-1);if(!d)return;let b=act(d,'♡ Like story',async()=>{let x=await req('story',r.id,{action:'like'});b.textContent=(x.liked?'♥':'♡')+' '+x.likes+' likes'});req('story',r.id).then(x=>b.textContent=(x.liked?'♥':'♡')+' '+x.likes+' likes').catch(()=>{});};
const prefs=chatPrefs;chatPrefs=async function(){await prefs();let d=[...document.querySelectorAll('dialog[open]')].at(-1),p=peer;if(!d||!p)return;act(d,'Export loaded chat text',()=>{let text=$('messages').innerText;let url=URL.createObjectURL(new Blob([text],{type:'text/plain'}));let a=document.createElement('a');a.href=url;a.download='owl-chat-'+p.id+'.txt';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)});};
window.owlGalaxyActions=function(d){act(d,'Active sessions',sessions);};
})();
