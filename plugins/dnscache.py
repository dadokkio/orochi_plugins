"""The names resolved by a Windows host and their addresses, shown in the Orochi network view (LDO-CERT/orochi#1557)."""

import ipaddress
import logging
import re
import struct
from collections.abc import Iterator

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist

vollog = logging.getLogger(__name__)

A, CNAME, PTR, AAAA = 1, 5, 12, 28
TYPES = {A: "A", CNAME: "CNAME", PTR: "PTR", AAAA: "AAAA"}

# wType and wDataLength of a DNS_RECORD; the length of a CNAME or PTR depends on the Windows version. It is a lookahead
# because the end of the pName pointer before them can look like a match too, and would hide the real one
_TYPE_AND_LENGTH = re.compile(
    rb"(?=\x01\x00\x04\x00|\x1c\x00\x10\x00|[\x05\x0c]\x00(?:[\x01-\xff][\x00-\x02]|\x00[\x01\x02]))"
)
_NAME = re.compile(r"[A-Za-z0-9_*-]{1,63}(\.[A-Za-z0-9_-]{1,63})*\.?")

_CHUNK = 1 << 20
# The service needs a few MB: a larger region is address space reserved for something else
_MAX_REGION = 512 << 20


def parse_records(data: bytes, pointer_size: int, read_name) -> Iterator[tuple[int, str, str, str, int]]:
    """``(offset, name, type, value, ttl)`` of the DNS_RECORD structures in ``data``.

    The layout is the public one of ``windns.h``, the same in every Windows version: pNext, pName, wType, wDataLength,
    Flags, dwTtl, dwReserved, Data. ``read_name`` returns the domain name at an address, or None.
    """
    pointer = "<I" if pointer_size == 4 else "<Q"
    for match in _TYPE_AND_LENGTH.finditer(data):
        offset = match.start() - 2 * pointer_size
        value_at = match.start() + 16
        if offset < 0 or offset % pointer_size or value_at + 16 > len(data):
            continue
        kind, _length, flags, ttl = struct.unpack_from("<HHII", data, match.start())
        # Flags: an answer (section 1) with Unicode names (charset 1), the only kind the cache holds
        if flags & 0x1B != 0x09:
            continue
        name = read_name(struct.unpack_from(pointer, data, offset + pointer_size)[0])
        if not name:
            continue
        if kind == A:
            value = str(ipaddress.IPv4Address(data[value_at : value_at + 4]))
        elif kind == AAAA:
            value = str(ipaddress.IPv6Address(data[value_at : value_at + 16]))
        else:
            value = read_name(struct.unpack_from(pointer, data, value_at)[0])
        if value:
            yield offset, name, TYPES[kind], value, ttl


class DnsCache(interfaces.plugins.PluginInterface):
    """Lists the DNS answers (A, AAAA, CNAME, PTR) in the memory of the Windows DNS Client service.

    It needs no symbols besides the kernel ones. Expired answers not overwritten yet are listed too.
    """

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> list[interfaces.configuration.RequirementInterface]:
        """Kernel and process list."""
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Windows kernel", architectures=["Intel32", "Intel64"]
            ),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
        ]

    @staticmethod
    def _hosts_dns_client(process) -> bool:
        try:
            return any(
                module.BaseDllName.get_string().lower() == "dnsrslvr.dll"
                for module in process.load_order_modules()
                if module.BaseDllName.Length
            )
        except exceptions.InvalidAddressException:
            return False

    @staticmethod
    def _private_regions(process) -> Iterator[tuple[int, int]]:
        """``(start, size)`` of the process memory that does not map a file, heaps included."""
        for vad in process.get_vad_root().traverse():
            try:
                if not isinstance(vad.get_file_name(), renderers.NotApplicableValue):
                    continue
                start, size = vad.get_start(), vad.get_size()
            except exceptions.InvalidAddressException:
                continue
            if size <= _MAX_REGION:
                yield start, size

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        pointer_size = kernel.get_type("pointer").size
        for process in pslist.PsList.list_processes(self.context, self.config["kernel"]):
            if not self._hosts_dns_client(process):
                continue
            try:
                layer = self.context.layers[process.add_process_layer()]
            except exceptions.InvalidAddressException:
                vollog.debug("DNS Client process %s: memory not available", process.UniqueProcessId)
                continue

            def read_name(address: int, layer=layer) -> str | None:
                if address < 0x10000 or not layer.is_valid(address, 2):
                    return None
                text = layer.read(address, 512, pad=True).decode("utf-16-le", "replace").split("\0")[0]
                return text if len(text) <= 255 and _NAME.fullmatch(text) else None

            seen = set()
            for start, size in self._private_regions(process):
                for position in range(start, start + size, _CHUNK):
                    # A little of the next chunk, for the records across the two
                    length = min(_CHUNK + 64, start + size - position)
                    data = layer.read(position, length, pad=True)
                    for offset, *record in parse_records(data, pointer_size, read_name):
                        if tuple(record) in seen:
                            continue
                        seen.add(tuple(record))
                        yield (
                            0,
                            (
                                process.UniqueProcessId,
                                utility.array_to_string(process.ImageFileName),
                                format_hints.Hex(position + offset),
                                *record,
                            ),
                        )

    def run(self) -> renderers.TreeGrid:
        """Rows: process, address of the record, name, type, resolved value and time to live in seconds."""
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Offset", format_hints.Hex),
                ("Domain", str),
                ("Type", str),
                ("Address", str),
                ("TTL", int),
            ],
            self._generator(),
        )
