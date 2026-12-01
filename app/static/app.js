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
