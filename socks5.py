#!/usr/bin/env python3
"""
Minimal asyncio-based SOCKS5 server (CONNECT only)
- Bind to localhost by default (127.0.0.1:1080)
- Implements RFC1928 CONNECT behavior for IPv4/IPv6/domain
- Single-file, stdlib only
"""

import asyncio
import argparse
import struct
import logging
from typing import Tuple

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


async def handle_socks5(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = writer.get_extra_info("peername")
    logging.info("Connection from %s", peer)

    try:
        # 1) Negotiation
        header = await reader.readexactly(2)
        ver, nmethods = header[0], header[1]
        if ver != 5:
            logging.warning("Unsupported SOCKS version: %s", ver)
            writer.close()
            await writer.wait_closed()
            return
        methods = await reader.readexactly(nmethods)
        # No auth (0x00) if offered
        if 0x00 not in methods:
            # no acceptable methods
            writer.write(b"\x05\xFF")
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return
        # select NO AUTH
        writer.write(b"\x05\x00")
        await writer.drain()

        # 2) Request
        # VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR VAR DST.PORT(2)
        req_header = await reader.readexactly(4)
        ver, cmd, rsv, atyp = req_header
        if ver != 5:
            logging.warning("Invalid request version: %s", ver)
            writer.close()
            await writer.wait_closed()
            return
        if cmd != 1:  # CONNECT only
            logging.warning("Unsupported CMD: %s", cmd)
            # respond: command not supported (0x07)
            await send_socks_reply(writer, rep=0x07)
            return

        # parse DST.ADDR
        if atyp == 1:  # IPv4
            addr_bytes = await reader.readexactly(4)
            dest_addr = ".".join(map(str, addr_bytes))
        elif atyp == 4:  # IPv6
            addr_bytes = await reader.readexactly(16)
            dest_addr = socket.inet_ntop(socket.AF_INET6, addr_bytes)
        elif atyp == 3:  # domain
            domain_len_b = await reader.readexactly(1)
            domain_len = domain_len_b[0]
            domain = await reader.readexactly(domain_len)
            dest_addr = domain.decode("utf-8", errors="ignore")
        else:
            logging.warning("Unsupported ATYP: %s", atyp)
            await send_socks_reply(writer, rep=0x08)  # Address type not supported
            return

        # port
        port_bytes = await reader.readexactly(2)
        dest_port = struct.unpack("!H", port_bytes)[0]

        logging.info("Request CONNECT to %s:%d from %s", dest_addr, dest_port, peer)

        # 3) Try to connect to destination
        try:
            remote_reader, remote_writer = await asyncio.open_connection(dest_addr, dest_port)
        except Exception as e:
            logging.warning("Connect to %s:%d failed: %s", dest_addr, dest_port, e)
            await send_socks_reply(writer, rep=0x05)  # connection refused / general failure
            return

        # 4) Success -> send success reply (BND.ADDR = 0.0.0.0, BND.PORT = 0)
        await send_socks_reply(writer, rep=0x00)

        # 5) Pipe data both ways
        async def pipe(reader_a: asyncio.StreamReader, writer_b: asyncio.StreamWriter):
            try:
                while True:
                    data = await reader_a.read(4096)
                    if not data:
                        break
                    writer_b.write(data)
                    await writer_b.drain()
            except asyncio.CancelledError:
                pass
            except Exception as e:
                logging.debug("Pipe error: %s", e)
            finally:
                try:
                    writer_b.close()
                except Exception:
                    pass

        task1 = asyncio.create_task(pipe(reader, remote_writer))
        task2 = asyncio.create_task(pipe(remote_reader, writer))

        # wait for either to complete
        done, pending = await asyncio.wait([task1, task2], return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()

        # close both streams
        try:
            remote_writer.close()
            await remote_writer.wait_closed()
        except Exception:
            pass
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

        logging.info("Connection to %s:%d closed", dest_addr, dest_port)

    except asyncio.IncompleteReadError:
        logging.info("Client disconnected abruptly: %s", peer)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
    except Exception as e:
        logging.exception("Unhandled error: %s", e)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def send_socks_reply(writer: asyncio.StreamWriter, rep: int = 0):
    # VER=5, REP, RSV=0, ATYP=1 (IPv4), BND.ADDR=0.0.0.0, BND.PORT=0
    resp = struct.pack("!BBBB4sH", 0x05, rep, 0x00, 0x01, b"\x00\x00\x00\x00", 0)
    writer.write(resp)
    await writer.drain()


async def start_server(host: str, port: int):
    server = await asyncio.start_server(handle_socks5, host, port)
    addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets)
    logging.info("SOCKS5 server listening on %s", addrs)
    async with server:
        await server.serve_forever()


def parse_args():
    parser = argparse.ArgumentParser(description="Minimal asyncio SOCKS5 server (CONNECT only)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=1080, help="Bind port (default 1080)")
    return parser.parse_args()


if __name__ == "__main__":
    import socket
    args = parse_args()
    try:
        asyncio.run(start_server(args.host, args.port))
    except KeyboardInterrupt:
        logging.info("Shutting down")

