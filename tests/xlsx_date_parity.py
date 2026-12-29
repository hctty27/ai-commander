"""Frozen ExcelJS date and elapsed-time reference, through real MCP."""
import base64
import json
import pathlib


def run(root, device, call, check):
    fixture=json.loads((pathlib.Path(__file__).parent/'excel_date_fixture.json').read_text())
    for case in fixture:
        name='date-1904.xlsx' if case['date1904'] else 'date-1900.xlsx'
        f=root/name
        original=base64.b64decode(case['initial'])
        f.write_bytes(original)
        f.chmod(0o640)
        a={'deviceId':device,'path':name}
        result=call('read_file',{**a,'range':'Dates!A1:X1','length':1})
        check('XLSX date/time values match actual ExcelJS '+name,not result.get('isError') and
              json.loads(result['content'][0]['text'].split('\n\n')[-1])==case['read'])
        result=call('read_file',{**a,'range':'Dates!J1:P1','length':1})
        check('XLSX date/time pagination, cached formula and negative values '+name,not result.get('isError') and
              json.loads(result['content'][0]['text'].split('\n\n')[-1])==[case['read'][0][9:16]])
        result=call('read_file',{**a,'range':'Other!A1:A1'})
        check('XLSX date/time read leaves unrelated sheet and exact bytes/mode unchanged '+name,not result.get('isError') and
              json.loads(result['content'][0]['text'].split('\n\n')[-1])==[['unchanged']] and
              f.read_bytes()==original and f.stat().st_mode & 0o777==0o640)
        check('XLSX date/time excessive read retains existing bound and original bytes '+name,
              call('read_file',{**a,'range':'Dates!A1:XFD100'}).get('isError') and f.read_bytes()==original)
