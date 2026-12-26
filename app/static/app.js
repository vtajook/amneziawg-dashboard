(function(){
var r=document.documentElement;try{var th=localStorage.getItem('theme');if(th)r.setAttribute('data-theme',th)}catch(e){}
window.toggleTheme=function(){var n=r.getAttribute('data-theme')==='dark'?'light':'dark';r.setAttribute('data-theme',n);try{localStorage.setItem('theme',n)}catch(e){}};
document.addEventListener('click',function(e){
var c=e.target.closest('[data-confirm]');if(c&&!confirm(c.getAttribute('data-confirm'))){e.preventDefault();return}
var b=e.target.closest('[data-copy]');if(b){var t=document.querySelector(b.getAttribute('data-copy'));var v=t.value||t.textContent;
(navigator.clipboard?navigator.clipboard.writeText(v):Promise.reject()).catch(function(){var a=document.createElement('textarea');a.value=v;document.body.appendChild(a);a.select();document.execCommand('copy');a.remove()});
var o=b.textContent;b.textContent='✓';setTimeout(function(){b.textContent=o},1200)}
var s=e.target.closest('[data-selall]');if(s){document.querySelectorAll('input[name=ids]').forEach(function(x){x.checked=s.checked})}
});
})();
/* live refresh: online state, usage, stats and traffic without reloading the page */
(function(){
function q(s,r){return (r||document).querySelectorAll(s)}
function tick(){
  if(document.hidden)return;
  var rows=q('[data-pid]'),ids=[];rows.forEach(function(r){ids.push(r.getAttribute('data-pid'))});
  var wantStats=q('[data-live-stat],[data-live-rate],[data-live-iface]').length>0;
  if(!ids.length&&!wantStats)return;
  fetch('/api/live?ids='+ids.join(',')+(wantStats?'&stats=1':''),{credentials:'same-origin'}).then(function(r){return r.ok?r.json():null}).then(function(j){
    if(!j)return;
    rows.forEach(function(r){var d=j.peers[r.getAttribute('data-pid')];if(!d)return;
      var e=r.querySelector('[data-f=dot]');if(e)e.classList.toggle('on',d.online);
      e=r.querySelector('[data-f=state]');if(e){if(e.classList.contains('bd'))e.className='bd '+d.state;e.textContent=d.state_t}
      e=r.querySelector('[data-f=used]');if(e)e.textContent=d.used;
      e=r.querySelector('[data-f=seen]');if(e)e.textContent=d.seen;
      e=r.querySelector('[data-f=speed]');if(e)e.textContent=d.speed||(e.tagName==='B'?'–':'');
      e=r.querySelector('[data-f=down]');if(e&&d.down)e.textContent=d.down;
      e=r.querySelector('[data-f=up]');if(e&&d.up)e.textContent=d.up;
      e=r.querySelector('[data-f=limit]');if(e){e.hidden=!d.limit;e.textContent=d.limit?d.limit+' Mbit':''}});
    if(j.stats)q('[data-live-stat]').forEach(function(e){var k=e.getAttribute('data-live-stat');if(k==='limited'){if(j.limited!=null)e.textContent=j.limited}else if(j.stats[k]!=null)e.textContent=j.stats[k]});
    if(j.rates)q('[data-live-rate]').forEach(function(e){var k=e.getAttribute('data-live-rate').split('.');if(j.rates[k[0]])e.textContent=j.rates[k[0]][k[1]]});
    if(j.ifaces)q('[data-live-iface]').forEach(function(e){var v=j.ifaces[e.getAttribute('data-live-iface')];if(v!=null)e.classList.toggle('on',v)});
  }).catch(function(){});
}
document.addEventListener('DOMContentLoaded',function(){var fast=document.querySelector('[data-live-rate]');setInterval(tick,fast?4000:8000);if(fast)tick();document.addEventListener('visibilitychange',function(){if(!document.hidden)tick()})});
})();
