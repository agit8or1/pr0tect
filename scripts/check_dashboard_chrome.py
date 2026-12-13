"""Run the disposable offline snapshot through Chrome with an in-page QA probe."""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PROBE = """
(() => {
 const doc=document.documentElement;
 const select=q=>document.querySelector(q);
 const click=k=>select('[data-action="'+k+'"]').click();
 for(const theme of ['dark','light']){
   if(theme!==doc.dataset.theme)click('theme');
   doc.dataset.qa=theme+'-sizing';
   click('sizing');
   const size=k=>select('[data-sz="'+k+'"]').click();
   const set=(id,value)=>{
     const field=select('#sz-'+id);
     field.value=value;
     field.dispatchEvent(new Event('input',{bubbles:true}));
   };
   const preview=()=>select('#sz-preview').innerText;
   const allocated=()=>select('.sz-big>div').textContent;
   const fits=()=>select('#workspacePage').scrollWidth<=select('#workspacePage').clientWidth+1;
   size('reset');
   if(!fits()||!preview().includes('Small test')||select('[data-sz="detect"]'))return;
   size('preset-large');
   if(!fits()||allocated()!=='40 vCPU'||!preview().includes('Unverified scaling'))return;
   size('next');
   set('ram','16');
   if(!fits()||!preview().includes('Shortfall'))return;
   set('ram','');
   size('next');
   if(!select('#sz-message').textContent||select('[data-sz="download"]'))return;
   set('ram','256');
   size('custom');
   set('testRate','125');
   if(allocated()!=='64 vCPU'||!fits())return;
   size('custom');
   size('next');
   if(!select('[data-sz="download"]')||!fits()||!preview().includes('200-connection limit'))return;
   size('back');
   size('back');
   size('direct');
   set('rate','10');
   set('connections','25');
   if(!fits()||!preview().includes('Small test'))return;
   for(const [page,heading,action,detail] of [
     ['rules','Method replay','methodReplay','Projected decisions'],
     ['certificates','Expiry queue','identity:0','SHA-256'],
     ['intel','Earlier activity','earliest','Version evidence'],
     ['intel','Service exposure','buildEvidence','demo-1'],
     ['intel','Advisory signals','signalEvidence','30 days'],
     ['intel','Listener coverage','decisions','Policy digest'],
     ['intel','Evidence gaps','reviewScope','Known collection gaps'],
     ['intel','Last observed','latest','Version evidence'],
     ['intel','Advisory sources','source:0','Snapshot SHA-256']]){
     doc.dataset.qa=theme+'-'+page+'-'+action;
     click(page);
     const view=select('#workspacePage');
     if(view.hidden || !view.innerText.includes(heading) || view.scrollWidth>view.clientWidth+1)return;
     click(action);
     const panel=select('#sheet');
     if(!panel.open || !panel.innerText.includes(detail) || panel.scrollWidth>panel.clientWidth+1)return;
     panel.close();
   }
 }
 doc.dataset.qa='passed';
})();
"""


def check(path):
    html = path.read_text(encoding='utf-8')
    # Append to the inline script in a private test copy, preserving the original CSP.
    suffix = '</script>\n</body>'
    if html.count(suffix) != 1 or "connect-src 'none'" not in html:
        raise ValueError('Expected a disconnected QA fixture.')
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        test = folder / 'qa.html'
        test.write_text(html.replace(suffix, PROBE + suffix), encoding='utf-8')
        for size in ('1440,900', '1024,768', '390,844'):
            result = subprocess.run(['google-chrome', '--headless', '--disable-background-networking',
                                     '--no-first-run', '--user-data-dir=' + str(folder / size),
                                     '--window-size=' + size, '--dump-dom', test.as_uri()],
                                    capture_output=True, timeout=30, check=True)
            match = re.search(rb'<html [^>]*data-qa="([^"]+)"', result.stdout)
            status = match[1].decode() if match else 'no result'
            print(f'Sizing, method, certificate and advisory panels, both themes, {size} requested: {status}', flush=True)
            if status != 'passed':
                raise RuntimeError('Dashboard layout or interaction check failed.')


if __name__ == '__main__':
    check(Path(sys.argv[1]))
