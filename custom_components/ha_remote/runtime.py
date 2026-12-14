"""Cancelable, bounded-backoff connection lifetime owned by one config entry."""
import asyncio
from contextlib import suppress
import random
import ssl
from snitun.utils.aiohttp_client import SniTunClientAioHttp
from homeassistant.helpers.dispatcher import async_dispatcher_send
from .api import API, RemoteError
from .const import DOMAIN
from .relay import Relay


class Runtime:
    def __init__(self, hass, entry):
        self.hass, self.entry = hass, entry
        self.state, self.error = 'disabled', None
        self.connections = 0
        self.task = None
        self.client = None
        self.relay = None
        self.signal = DOMAIN + '_' + entry.entry_id

    def update(self, state, error=None):
        self.state, self.error = state, error
        async_dispatcher_send(self.hass, self.signal)

    async def start(self, hass=None):
        if self.task is None and self.entry.options.get('enabled', True):
            self.task = asyncio.create_task(self.run(), name='ha-remote-preview')

    async def stop(self):
        if self.task:
            self.task.cancel()
            with suppress(asyncio.CancelledError):
                await self.task
            self.task = None
        self.update('disabled')

    async def run(self):
        api = None
        try:
            api = await API(self.hass, self.entry.data['broker']).open()

            delay = .5
            while True:
                self.update('connecting')
                try:
                    tls = await api.tls_context(self.entry.data)
                    credentials = await api.credentials(self.entry.data)
                    if credentials.get('protocol_version') != 2 or credentials.get('cipher') != 'aes-gcm':
                        raise RemoteError('unsupported_server')
                    host,port=api.config['relay_host'],api.config['relay_port']
                    if api.config.get('relay_mode')=='wss':
                        self.relay=Relay(api,credentials['token'])
                        host,port=await self.relay.start()
                    self.client = SniTunClientAioHttp(self.hass.http.runner, tls,host,port)
                    await self.client.start()
                    async with asyncio.timeout(20):
                        await self.client.connect(credentials['token'].encode(),
                            bytes.fromhex(credentials['aes_key']), bytes.fromhex(credentials['aes_iv']),
                            protocol_version=2, cipher='aes-gcm')
                    self.connections += 1
                    self.update('connected')
                    delay = .5
                    async with asyncio.timeout(3600):
                        await self.client.wait()
                    self.update('retrying', 'connection_lost')
                except RemoteError as error:
                    if str(error) == 'invalid_auth':
                        self.update('reauth_required', 'invalid_auth')
                        self.entry.async_start_reauth(self.hass)
                        return
                    self.update('suspended' if str(error) == 'suspended' else 'retrying', str(error))
                except asyncio.CancelledError:
                    raise
                except Exception:
                    self.update('retrying', 'cannot_connect')
                finally:
                    if self.client:
                        await self.client.stop()
                        self.client = None
                    if self.relay:
                        await self.relay.stop()
                        self.relay = None
                await asyncio.sleep(delay + random.uniform(0, .2))
                delay = min(delay * 2, 30)
        except asyncio.CancelledError:
            raise
        except Exception:
            self.update('error', 'local_setup_failed')
        finally:
            if api:
                await api.close()

    def diagnostics(self):
        # Intentionally whitelist, rather than trying to redact arbitrary entry data.
        return {'state': self.state, 'error': self.error, 'connections': self.connections,
                'enabled': self.entry.options.get('enabled', True)}
