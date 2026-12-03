(function(){
  var L=localStorage.getItem('lang')||'ar';
  function apply(){
    document.documentElement.lang=L;document.documentElement.dir=L==='ar'?'rtl':'ltr';
    document.querySelectorAll('[data-ar]').forEach(function(e){
      var v=e.getAttribute('data-'+L); if(v===null)return;
      if(e.hasAttribute('data-html')) e.innerHTML=v; else e.textContent=v;});
    document.querySelectorAll('[data-ph-ar]').forEach(function(e){e.placeholder=e.getAttribute('data-ph-'+L)});
    var b=document.getElementById('langbtn'); if(b) b.textContent=L==='ar'?'English':'عربي';
    document.title=L==='ar'?(document.documentElement.getAttribute('data-title-ar')||document.title):(document.documentElement.getAttribute('data-title-en')||document.title);
    window.LANG=L; document.dispatchEvent(new Event('langchange'));
  }
  window.getLang=function(){return L};
  document.addEventListener('DOMContentLoaded',function(){
    var b=document.getElementById('langbtn');
    if(b) b.onclick=function(){L=L==='ar'?'en':'ar';localStorage.setItem('lang',L);apply()};
    apply();
  });
})();
