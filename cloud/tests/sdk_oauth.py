"""Unmodified official MCP SDK client against a synthetic named HTTPS authority."""
import asyncio
import re
import ssl
import time
from importlib.metadata import version
from urllib.parse import urlparse, parse_qs

import httpx
from mcp import ClientSession
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import OAuthClientMetadata
from mcp.types import CallToolResult
from pydantic import AnyUrl


class MemoryStorage:
    def __init__(self):
        self.tokens = self.client = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client

    async def set_client_info(self, client_info):
        self.client = client_info


async def exercise(issuer, resource, client_callback, ca_cert, device_id, sess, csrf, req, decide, mcp, check):
    check('official MCP Python SDK pinned version', version('mcp') == '1.29.0')
    storage = MemoryStorage()
    callbacks = []
    requests = []

    async def redirect_handler(url):
        parsed = urlparse(url)
        query = parse_qs(parsed.query)
        assert url.split('?')[0] == issuer + '/authorize'
        assert query['redirect_uri'] == [client_callback]
        assert query['resource'] == [resource] and query['code_challenge_method'] == ['S256']
        st, body, _ = req(url, headers={'Cookie': sess, 'Accept': 'text/html'})
        assert st == 200, (st, body)
        consent = re.search(r'name="consent_id" value="([A-Za-z0-9_-]+)"', body['raw']).group(1)
        st, body, headers = decide(consent, csrf, sess)
        assert st in (302, 303), (st, body)
        loc = headers['Location']
        result = parse_qs(urlparse(loc).query)
        assert loc.split('?')[0] == client_callback
        assert result['state'] == query['state'] and result['iss'] == [issuer]
        callbacks.append((result['code'][0], result['state'][0]))

    async def callback_handler():
        return callbacks[-1]

    async def record(request):
        assert str(request.url).startswith(issuer + '/'), str(request.url)
        requests.append((request.method, request.url.path))

    provider = OAuthClientProvider(
        resource,
        OAuthClientMetadata(redirect_uris=[AnyUrl(client_callback)],
                            token_endpoint_auth_method='none',
                            client_name='Synthetic official MCP SDK fixture', scope='mcp:access'),
        storage, redirect_handler, callback_handler, timeout=20,
    )
    async with httpx.AsyncClient(verify=ssl.create_default_context(cafile=str(ca_cert)),
                                 trust_env=False, follow_redirects=False, auth=provider,
                                 event_hooks={'request': [record]}, timeout=20) as http:
        async with streamable_http_client(resource, http_client=http) as (read, write, _):
            async with ClientSession(read, write) as client:
                result = await client.initialize()
                check('official SDK initializes negotiated MCP', bool(result.serverInfo.name))
                check('official SDK independently discovers and registers public client',
                      ('GET', '/.well-known/oauth-protected-resource/mcp') in requests
                      and ('GET', '/.well-known/oauth-authorization-server') in requests
                      and ('POST', '/register') in requests and ('POST', '/token') in requests
                      and len(callbacks) == 1 and bool(storage.client.client_id))
                tools = await client.list_tools()
                expected = {'start_process', 'list_devices', 'get_config', 'search_remote_support', 'read_remote_support_article', 'shutdown', 'get_tool_result', 'get_recent_tool_calls', 'set_config_value', 'report_remote_support_outcome', 'who_am_i', 'get_more_search_results', 'read_multiple_files', 'edit_block', 'read_file', 'write_pdf', 'list_sessions', 'get_usage_stats', 'move_file', 'list_directory', 'create_directory', 'ping', 'read_process_output', 'list_remote_tool_calls', 'list_searches', 'stop_search', 'get_file_info', 'start_search', 'list_processes', 'force_terminate', 'write_file', 'kill_process', 'review_device_call', 'interact_with_process'}
                check('official SDK discovers exactly original 34 tools', {t.name for t in tools.tools} == expected)
                response = await client.call_tool('read_file', {'deviceId': device_id, 'path': 'proof.txt'})
                cid = (response.structuredContent or {}).get('call_id')
                if cid:
                    for _ in range(200):
                        response = await client.call_tool('get_tool_result', {'call_id': cid})
                        state = response.structuredContent or {}
                        if state.get('result') is not None:
                            assert state['status'] == 'completed'
                            response = CallToolResult.model_validate(state['result'])
                            break
                        await asyncio.sleep(.05)
                    else:
                        raise AssertionError('deferred tool never completed')
                check('official SDK reads actual paired synthetic file', not response.isError and
                      any('named secure fixture' in getattr(c, 'text', '') for c in response.content))
                old = storage.tokens.access_token
                old_refresh = storage.tokens.refresh_token
                check('SDK OAuth token cannot manage devices', req(issuer+'/devices', headers={'Authorization': 'Bearer '+old})[0] == 401)
                # Simulate elapsed client-side expiry only; server issues a real
                # refresh grant and must invalidate the previous access token.
                provider.context.token_expiry_time = time.time() - 1
                token_requests = requests.count(('POST', '/token'))
                after = await client.list_tools()
                check('official SDK refreshes access without second consent',
                      len(after.tools) == 34 and requests.count(('POST', '/token')) == token_requests+1
                      and len(callbacks) == 1 and storage.tokens.access_token != old
                      and storage.tokens.refresh_token != old_refresh)
                check('real refresh invalidates old SDK access and retains new scope',
                      mcp(old)[0] == 401 and mcp(storage.tokens.access_token)[0] == 200
                      and req(issuer+'/devices', headers={'Authorization': 'Bearer '+storage.tokens.access_token})[0] == 401)
