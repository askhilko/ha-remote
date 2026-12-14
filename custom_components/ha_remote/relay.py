"""Entry-owned one-shot loopback bridge to verified same-origin WSS."""
import asyncio
from contextlib import suppress
from aiohttp import WSMsgType

PATH='/api/v2/transport/relay'
CHUNK=32768
MAX_FRAME=65536


class Relay:
    def __init__(self,api,token):
        self.api,self.token=api,token
        self.server=self.task=self.ws=self.writer=None
        self.accepted=False
        self.stopped=False

    async def start(self):
        self.server=await asyncio.start_server(self.handle,'127.0.0.1',0)
        return '127.0.0.1',self.server.sockets[0].getsockname()[1]

    async def handle(self,reader,writer):
        if self.accepted or self.stopped:
            writer.close();return
        self.accepted=True
        self.task=asyncio.current_task();self.writer=writer
        self.server.close()
        pumps=[]
        try:
            async with asyncio.timeout(10):
                self.ws=await self.api.session.ws_connect(
                    self.api.broker.replace('https://','wss://',1)+PATH,
                    headers={'Authorization':'Bearer '+self.token},
                    heartbeat=20,compress=0,max_msg_size=MAX_FRAME)

            async def upload():
                while data:=await reader.read(CHUNK):
                    await self.ws.send_bytes(data)

            async def download():
                async for message in self.ws:
                    if message.type!=WSMsgType.BINARY:break
                    writer.write(message.data);await writer.drain()

            pumps=[asyncio.create_task(upload()),asyncio.create_task(download())]
            await asyncio.wait(pumps,return_when=asyncio.FIRST_COMPLETED)
        except asyncio.CancelledError:raise
        except Exception:pass
        finally:
            for pump in pumps:pump.cancel()
            await asyncio.gather(*pumps,return_exceptions=True)
            writer.close()
            with suppress(Exception):await asyncio.wait_for(writer.wait_closed(),2)
            await self._close_ws()

    async def _close_ws(self):
        if self.ws is not None and not self.ws.closed:
            with suppress(Exception):
                await asyncio.wait_for(self.ws.close(),2)

    async def stop(self):
        self.stopped=True
        if self.server:
            self.server.close()
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task,return_exceptions=True)
            self.task=None
        # stop() may cancel handle() while it is already awaiting stream
        # cleanup in its finally block, before it reaches the websocket.
        await self._close_ws()
        if self.writer:self.writer.close()
        if self.server:await self.server.wait_closed()
