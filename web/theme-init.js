// Apply the saved preference before the stylesheet or dashboard can render.
(()=>{try{
 const value=localStorage.getItem('ai-commander.dashboard.theme');
 if(value==='light'||value==='dark')document.documentElement.dataset.theme=value;
}catch{}})();
