"""TLS-only, bounded preview API and private, retryable claim journal."""
import asyncio
import json
import re
import secrets
import socket
import ssl
from pathlib import Path
from urllib.parse import urlsplit

from aiohttp import ClientSession, ClientTimeout, DummyCookieJar, TCPConnector
from aiohttp.abc import AbstractResolver
from homeassistant.helpers.storage import Store
from .const import BROKER, CONTRACT, SERVER_CONTRACT, DOMAIN
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography import x509
from .protocol import enrollment, proof


class RemoteError(Exception):
    """Fixed diagnostic code, never a server error body."""


def origin(value):
    try:
        url = urlsplit(value)
        if (url.scheme != 'https' or not url.hostname or url.username or url.password
                or url.query or url.fragment or url.path not in ('', '/')):
            raise ValueError()
        port = url.port
        return 'https://' + url.hostname.lower() + (f':{port}' if port and port != 443 else '')
    except (ValueError, TypeError):
        raise RemoteError('invalid_server') from None


def initial_broker(hass):
    directory = Path(hass.config.config_dir)
    if not (directory/'isolated-transport-lab').exists():
        return BROKER
    try:
        broker = origin(json.loads((directory/'ha-remote-preview.json').read_text())['broker'])
        if urlsplit(broker).hostname != 'broker.transport.test':
            raise ValueError()
        return broker
    except (OSError, ValueError, KeyError, TypeError):
        raise RemoteError('preview_not_provisioned') from None


def public_url(result):
    url = result.get('public_url')
    if not isinstance(url, str) or not re.fullmatch(r'https://pilot[1-3]\.voxcortex\.ru', url):
        raise RemoteError('invalid_response')
    return url


def provisioning(hass, broker):
    # Explicit lab provisioning stays isolated; ordinary installs use WebPKI.
    directory = Path(hass.config.config_dir)
    if not (directory/'isolated-transport-lab').exists():
        # Ordinary install: system WebPKI, normal DNS, same-origin WSS only.
        return {'mode':'server04','public_bootstrap':True,'relay_host':'127.0.0.1',
                'relay_port':1,'relay_mode':'wss'}
    try:
        if (directory / 'isolated-transport-lab').read_text() != 'disposable-local-only\n':
            raise ValueError()
        data = json.loads((directory / 'ha-remote-preview.json').read_text())
        if origin(data['broker']) != origin(broker):
            raise ValueError()
        if data['relay_host'] != '127.0.0.1':
            raise ValueError()
        for field in (('ca',) if data.get('mode') == 'server04' else ('ca', 'certificate', 'key')):
            target = Path(data[field]).resolve()
            if not target.is_relative_to(directory.parent.resolve()) or not target.is_file():
                raise ValueError()
        return data
    except (OSError, ValueError, KeyError):
        raise RemoteError('preview_not_provisioned') from None


class Resolver(AbstractResolver):
    def __init__(self, hostname):
        self.hostname = hostname

    async def resolve(self, host, port=0, family=socket.AF_INET):
        if host != self.hostname:
            raise OSError('preview_host_denied')
        return [{'hostname': host, 'host': '127.0.0.1', 'port': port,
                 'family': socket.AF_INET, 'proto': 0, 'flags': socket.AI_NUMERICHOST}]

    async def close(self):
        pass


class API:
    def __init__(self, hass, broker):
        self.hass, self.broker = hass, origin(broker)
        self.config = None
        self.journal = Store(hass, 1, DOMAIN + '.claim', private=True, atomic_writes=True)
        self.session = None

    async def open(self):
        self.config = await self.hass.async_add_executor_job(provisioning, self.hass, self.broker)
        context = await self.hass.async_add_executor_job(
            lambda: ssl.create_default_context(cafile=self.config.get('broker_ca',self.config.get('ca'))))
        resolver=Resolver(urlsplit(self.broker).hostname) if self.config.get('ca') else None
        async def same_origin(request,handler):
            expected=urlsplit(self.broker)
            scheme={'wss':'https','ws':'http'}.get(request.url.scheme,request.url.scheme)
            if (scheme!='https' or request.url.host!=expected.hostname
                or request.url.port!=(expected.port or 443)):
                raise RemoteError('cannot_connect')
            response=await handler(request)
            # aiohttp WebSocket handshakes otherwise inherit HTTP redirects.
            if 300<=response.status<400:
                response.close()
                raise RemoteError('cannot_connect')
            return response
        self.session = ClientSession(trust_env=False, cookie_jar=DummyCookieJar(),
            timeout=ClientTimeout(total=15), middlewares=(same_origin,),connector=TCPConnector(ssl=context,
                resolver=resolver))
        if self.config.get('public_bootstrap'):
            try:
                async with self.session.get(self.broker+'/api/v2/transport/profile',allow_redirects=False) as response:
                    if response.status!=200:raise ValueError()
                    raw=await response.content.read(32769)
                    if len(raw)>32768:raise ValueError()
                    profile=json.loads(raw)
                if (set(profile)!={'contract','transport_version','relay_mode','relay_path','issuer_ca'}
                    or profile['contract']!='ha-remote-https-wss/v1' or type(profile['transport_version']) is not int
                    or profile['transport_version']!=2 or profile['relay_mode']!='wss'
                    or profile['relay_path']!='/api/v2/transport/relay'
                    or not isinstance(profile['issuer_ca'],str) or len(profile['issuer_ca'])>8192):
                    raise ValueError()
                cert=x509.load_pem_x509_certificate(profile['issuer_ca'].encode())
                if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:raise ValueError()
                self.config['issuer_ca']=profile['issuer_ca']
                self.config['relay_mode']='wss'
            except asyncio.CancelledError:
                await self.close()
                raise
            except Exception:
                await self.close()
                raise RemoteError('unsupported_server') from None
        return self

    async def close(self):
        if self.session:
            await self.session.close()
            self.session = None

    async def post(self, path, data, secret=None, *, enrollment_response=False):
        try:
            headers = {'Authorization': 'Bearer ' + secret} if secret else {}
            async with self.session.post(self.broker + path, json=data, headers=headers,
                                         allow_redirects=False) as response:
                if response.status in (401, 403):
                    raise RemoteError('invalid_auth')
                if response.status == 423:
                    raise RemoteError('suspended')
                if response.status != 200:
                    raise RemoteError('cannot_connect')
                raw = await response.content.read(32769)
                if len(raw) > 32768:
                    raise RemoteError('invalid_response')
                result = json.loads(raw)
                contract = SERVER_CONTRACT if self.config.get('mode') == 'server04' else CONTRACT
                if not isinstance(result, dict) or (not enrollment_response and result.get('contract') != contract):
                    raise RemoteError('unsupported_server')
                return result
        except RemoteError:
            raise
        except Exception:
            raise RemoteError('cannot_connect') from None

    async def claim(self, code):
        if not isinstance(code, str) or not 6 <= len(code) <= 128:
            raise RemoteError('invalid_auth')
        pending = await self.journal.async_load()
        if not pending or pending['broker'] != self.broker or pending['code'] != code:
            pending = {'broker': self.broker, 'code': code, 'nonce': secrets.token_hex(32),
                       'identity_key': Ed25519PrivateKey.generate().private_bytes_raw().hex()}
            # Persist retry identity BEFORE the server can consume the code.
            await self.journal.async_save(pending)
        result = pending.get('result')
        if self.config.get('mode') == 'server04':
            if 'identity_key' not in pending:
                raise RemoteError('invalid_auth')
            key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(pending['identity_key']))
            public = key.public_key().public_bytes_raw().hex()
            if result is None or (self.broker == BROKER and 'public_url' not in result):
                try:
                    signature = key.sign(enrollment(self.broker, code, public)).hex()
                except ValueError:
                    raise RemoteError('invalid_auth') from None
                result = await self.post('/api/v1/enrollments/claim',
                    {'version': 1, 'code': code, 'public_key': public, 'signature': signature}, enrollment_response=True)
                if (result.get('version') != 1 or result.get('audience') != self.broker
                        or not all(isinstance(result.get(field), str) and len(result[field]) <= 253
                                   for field in ('installation_id', 'device_id', 'hostname'))
                        or type(result.get('epoch')) is not int):
                    raise RemoteError('invalid_response')
                if self.broker == BROKER or 'public_url' in result:
                    public_url(result)
                pending['result'] = result
                await self.journal.async_save(pending)
            data = {field: result[field] for field in ('installation_id', 'device_id', 'hostname', 'epoch')} | {
                'broker': self.broker, 'identity_key': pending['identity_key'], 'transport_version': 2}
            if self.broker == BROKER or 'public_url' in result:
                data['public_url'] = public_url(result)
            return data
        if result is None:
            result = await self.post('/claim', {'code': code, 'nonce': pending['nonce']})
            if (not isinstance(result.get('device_secret'), str) or len(result['device_secret']) < 32
                    or not isinstance(result.get('installation_id'), str)):
                raise RemoteError('invalid_response')
            pending['result'] = result
            await self.journal.async_save(pending)
        return {'broker': self.broker, 'device_secret': result['device_secret'],
                'installation_id': result['installation_id']}

    async def authorized(self, action, identity, payload):
        challenge = await self.post('/api/v2/transport/challenge', {'device_id': identity['device_id']})
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(identity['identity_key']))
        signature = key.sign(proof(self.broker, action, challenge['nonce'], identity['device_id'], identity['epoch'], payload)).hex()
        return await self.post('/api/v2/transport/' + action, {'device_id': identity['device_id'],
            'epoch': identity['epoch'], 'nonce': challenge['nonce'], 'signature': signature, 'payload': payload})

    async def credentials(self, identity):
        if identity.get('transport_version') == 2:
            return await self.authorized('session', identity, {})
        return await self.post('/session', {}, identity['device_secret'])

    async def tls_context(self, identity):
        if identity.get('transport_version') == 2:
            from .certificates import context
            return await context(self, identity)
        def create():
            result = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            result.minimum_version = ssl.TLSVersion.TLSv1_2
            result.load_cert_chain(self.config['certificate'], self.config['key'])
            return result
        return await self.hass.async_add_executor_job(create)
