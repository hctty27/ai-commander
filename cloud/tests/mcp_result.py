"""Follow a deferred MCP result by its original call ID, never re-run a tool."""
import time


def completed(response, poll):
    status, body, headers = response
    assert status == 200 and 'result' in body, (status, body)
    cid = body['result'].get('structuredContent', {}).get('call_id')
    if not cid:
        return response
    for _ in range(200):
        status, polled, headers = poll(cid)
        assert status == 200 and 'result' in polled, (status, polled)
        state = polled['result'].get('structuredContent', {})
        if state.get('result') is not None:
            assert state['status'] == 'completed', state
            return status, {**polled, 'result': state['result']}, headers
        time.sleep(.05)
    raise AssertionError('deferred MCP call did not complete: ' + cid)
