"""Loopback-published byte relay for the disposable upstream UI."""
import asyncio

slots = asyncio.Semaphore(12)


async def forward(reader, writer):
    while chunk := await asyncio.wait_for(reader.read(32768), 60):
        writer.write(chunk)
        await asyncio.wait_for(writer.drain(), 10)


async def handle(reader, writer):
    upstream = None
    try:
        if slots.locked():
            return
        async with slots:
            remote, upstream = await asyncio.wait_for(asyncio.open_connection("172.29.198.2", 8080), 4)
            tasks = [asyncio.create_task(forward(reader, upstream)),
                     asyncio.create_task(forward(remote, writer))]
            _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        if upstream:
            upstream.close()
        writer.close()


async def serve():
    server = await asyncio.start_server(handle, "0.0.0.0", 8080)
    async with server:
        await server.serve_forever()


asyncio.run(serve())
