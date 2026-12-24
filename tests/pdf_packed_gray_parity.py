"""Actual upstream packed DeviceGray PDF comparison through real MCP."""
import base64
import json
import os
import pathlib


def run(root, device, call, check, check_pdf_images):
    fixture=json.loads((pathlib.Path(__file__).parent/'pdf_packed_gray_fixture.json').read_text())
    original=base64.b64decode(fixture['initial'])
    f=root/'packed-gray.pdf'
    f.write_bytes(original)
    f.chmod(0o640)
    a={'deviceId':device,'path':f.name}
    for i,c in enumerate(fixture['cases']):
        result=call('read_file',{**a,**c['args']})
        check_pdf_images('original packed grayscale PDF image/page order case '+str(i),result,c['expected'])
        if os.environ.get('AIC_PDF_PACKED_GRAY_OUTPUT'):
            (pathlib.Path(os.environ['AIC_PDF_PACKED_GRAY_OUTPUT'])/('gray-'+str(i)+'.json')).write_text(json.dumps(result))
    check('packed grayscale reads leave exact source bytes and mode unchanged',f.read_bytes()==original and f.stat().st_mode & 0o777==0o640)
    reasons={'short':'PDF packed grayscale image sample length mismatch',
             'decode':'unsupported PDF packed grayscale decode array',
             'mask':'unsupported PDF image color-key/explicit mask',
             'expansion':'PDF image/content expansion limit',
             'geometry':'PDF packed grayscale predictor geometry mismatch'}
    for name,reason in reasons.items():
        bad=root/('packed-gray-'+name+'.pdf')
        b=base64.b64decode(fixture['bad'][name])
        bad.write_bytes(b)
        bad.chmod(0o640)
        page=1 if name=='geometry' else 0
        result=call('read_file',{'deviceId':device,'path':bad.name,'offset':page,'length':1})
        texts='\n'.join(x.get('text','') for x in result.get('content',[]))
        count=sum(x.get('type')=='image' for x in result.get('content',[]))
        check('bounded packed grayscale omission '+name,not result.get('isError') and
              count==(3 if page else 2) and 'Packed gray page '+('two' if page else 'one') in texts and
              'PDF image extraction incomplete' in texts and reason in texts and
              bad.read_bytes()==b and bad.stat().st_mode & 0o777==0o640)
    # Frozen unpdf omits 1-bit Gray entirely; the native preserves its explicit
    # unsupported-image annotation and returns all remaining valid pictures.
    mono=root/'packed-gray-mono.pdf'
    b=base64.b64decode(fixture['bad']['mono'])
    mono.write_bytes(b)
    for page in (0,1):
        result=call('read_file',{'deviceId':device,'path':mono.name,'offset':page,'length':1})
        texts='\n'.join(x.get('text','') for x in result.get('content',[]))
        check('original 1-bit Gray omission remains explicit '+str(page),not result.get('isError') and
              sum(x.get('type')=='image' for x in result.get('content',[]))==2 and
              'unsupported PDF image bit depth' in texts and mono.read_bytes()==b)
    named=root/'named-gray-diagnostic.pdf'
    b=base64.b64decode(fixture['named']['initial'])
    named.write_bytes(b)
    result=call('read_file',{'deviceId':device,'path':named.name})
    texts='\n'.join(x.get('text','') for x in result.get('content',[]))
    check('unsupported named spaces remain explicit rather than inventing grayscale',
          not result.get('isError') and not any(x.get('type')=='image' for x in result.get('content',[])) and
          'Named palette page one' in texts and 'Named palette page two' in texts and
          'unsupported PDF image color space' in texts and named.read_bytes()==b)
    check_pdf_images('valid packed grayscale remains readable after malformed inputs',
                     call('read_file',{**a,'offset':1,'length':1}),fixture['cases'][1]['expected'])
