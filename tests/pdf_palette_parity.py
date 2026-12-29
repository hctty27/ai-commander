"""Frozen PDF.js indexed palette image fixture through real MCP."""
import base64
import json
import os
import pathlib


def run(root, device, call, check, check_pdf_images):
    fixture=json.loads((pathlib.Path(__file__).parent/'pdf_palette_fixture.json').read_text())
    original=base64.b64decode(fixture['initial'])
    f=root/'palette.pdf'
    f.write_bytes(original)
    f.chmod(0o640)
    a={'deviceId':device,'path':f.name}
    for i,c in enumerate(fixture['cases']):
        result=call('read_file',{**a,**c['args']})
        check_pdf_images('original Indexed palette PDF image/page order case '+str(i),result,c['expected'])
        if os.environ.get('AIC_PDF_PALETTE_OUTPUT'):
            (pathlib.Path(os.environ['AIC_PDF_PALETTE_OUTPUT'])/('palette-'+str(i)+'.json')).write_text(json.dumps(result))
    check('palette PDF reads leave exact bytes and mode unchanged',f.read_bytes()==original and f.stat().st_mode & 0o777==0o640)
    reasons={'short':'PDF indexed palette length mismatch','index':'PDF indexed sample outside palette',
             'mask':'unsupported PDF image color-key/explicit mask','expansion':'PDF image/content expansion limit'}
    for name,encoded in fixture['bad'].items():
        bad=root/('palette-'+name+'.pdf')
        b=base64.b64decode(encoded)
        bad.write_bytes(b)
        bad.chmod(0o640)
        result=call('read_file',{'deviceId':device,'path':bad.name,'offset':0,'length':1})
        texts='\n'.join(x.get('text','') for x in result.get('content',[]))
        count=sum(x.get('type')=='image' for x in result.get('content',[]))
        # Only one of the three painted page-one images is malformed. Do not
        # drop the valid text or the two other images or return invented pixels.
        check('bounded Indexed palette omission '+name,not result.get('isError') and
              count==2 and 'Palette page one' in texts and 'PDF image extraction incomplete' in texts and reasons[name] in texts and
              bad.read_bytes()==b and bad.stat().st_mode & 0o777==0o640)
    check_pdf_images('valid Indexed palette PDF remains readable after malformed inputs',
                     call('read_file',{**a,'offset':1,'length':1}),fixture['cases'][1]['expected'])
