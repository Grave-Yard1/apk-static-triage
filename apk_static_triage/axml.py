"""Small pure-Python parser for Android binary XML (AXML) chunks.

Handles string pools (UTF-8 and UTF-16LE), start/end elements, and common
attribute types so we can read compiled AndroidManifest.xml and res/xml files
straight out of an APK without apktool or Java.
"""

from __future__ import annotations

import struct
import xml.etree.ElementTree as ET

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103

UTF8_FLAG = 0x00000100
NO_ENTRY = 0xFFFFFFFF

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12


class AxmlParseError(ValueError):
    """Raised when binary XML data is truncated or malformed."""


def _read_utf8_len(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise AxmlParseError("truncated utf-8 length")
    first = data[offset]
    offset += 1
    if first & 0x80:
        if offset >= len(data):
            raise AxmlParseError("truncated utf-8 length (2-byte)")
        return ((first & 0x7F) << 8) | data[offset], offset + 1
    return first, offset


def _read_utf16_len(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 2 > len(data):
        raise AxmlParseError("truncated utf-16 length")
    first = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    if first & 0x8000:
        if offset + 2 > len(data):
            raise AxmlParseError("truncated utf-16 length (4-byte)")
        second = struct.unpack_from("<H", data, offset)[0]
        return ((first & 0x7FFF) << 16) | second, offset + 2
    return first, offset


def _parse_string_pool(data: bytes, chunk_start: int, chunk_size: int) -> list[str]:
    if chunk_size < 28 or chunk_start + chunk_size > len(data):
        raise AxmlParseError("invalid string pool chunk")

    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, chunk_start + 8
    )
    if string_count > 200_000:
        raise AxmlParseError("string pool too large")

    offsets_pos = chunk_start + 28
    offsets_end = offsets_pos + string_count * 4
    strings_base = chunk_start + strings_start
    chunk_end = chunk_start + chunk_size
    if offsets_end > chunk_end or strings_base > chunk_end:
        raise AxmlParseError("string pool offsets out of bounds")

    is_utf8 = bool(flags & UTF8_FLAG)
    out: list[str] = []

    for i in range(string_count):
        rel = struct.unpack_from("<I", data, offsets_pos + i * 4)[0]
        pos = strings_base + rel
        if pos >= chunk_end:
            out.append("")
            continue
        if is_utf8:
            _char_len, pos = _read_utf8_len(data, pos)
            byte_len, pos = _read_utf8_len(data, pos)
            if pos + byte_len > chunk_end:
                raise AxmlParseError("utf-8 string out of bounds")
            out.append(data[pos : pos + byte_len].decode("utf-8", errors="replace"))
        else:
            char_len, pos = _read_utf16_len(data, pos)
            byte_len = char_len * 2
            if pos + byte_len > chunk_end:
                raise AxmlParseError("utf-16 string out of bounds")
            out.append(data[pos : pos + byte_len].decode("utf-16le", errors="replace"))

    return out


def _get_str(pool: list[str], idx: int) -> str:
    if idx == NO_ENTRY or idx < 0 or idx >= len(pool):
        return ""
    return pool[idx]


def _format_attr_value(pool: list[str], raw_idx: int, value_type: int, value_data: int) -> str:
    if value_type == TYPE_STRING:
        return _get_str(pool, value_data)
    if value_type == TYPE_INT_BOOLEAN:
        return "true" if value_data != 0 else "false"
    if value_type == TYPE_INT_DEC:
        return str(struct.unpack("<i", struct.pack("<I", value_data))[0])
    if value_type == TYPE_INT_HEX:
        return f"0x{value_data:x}"
    if raw_idx != NO_ENTRY:
        return _get_str(pool, raw_idx)
    return f"0x{value_data:08x}"


def is_binary_xml(data: bytes) -> bool:
    if len(data) < 8:
        return False
    chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, 0)
    return chunk_type == RES_XML_TYPE and header_size == 8 and 8 <= chunk_size <= len(data)


def parse_axml(data: bytes) -> ET.Element:
    """Parse Android binary XML bytes into an ElementTree root element."""
    if not is_binary_xml(data):
        raise AxmlParseError("not a valid binary XML document")

    _root_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    pos = header_size
    strings: list[str] = []
    root: ET.Element | None = None
    stack: list[ET.Element] = []

    while pos + 8 <= total_size:
        chunk_type, chunk_hdr_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > total_size:
            raise AxmlParseError(f"bad chunk bounds at offset {pos}")

        if chunk_type == RES_STRING_POOL_TYPE:
            strings = _parse_string_pool(data, pos, chunk_size)
        elif chunk_type == RES_XML_START_ELEMENT_TYPE:
            if chunk_size < 36:
                raise AxmlParseError("truncated start element chunk")
            # layout: ResXMLTree_node (16) + ResXMLTree_attrExt (20)
            ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", data, pos + 16
            )
            tag = _get_str(strings, name_idx)
            if not tag:
                raise AxmlParseError("element has empty tag name")
            ns = _get_str(strings, ns_idx)
            full_tag = f"{{{ns}}}{tag}" if ns else tag

            elem = ET.Element(full_tag)
            attr_pos = pos + 16 + attr_start
            if attr_size < 20:
                attr_size = 20

            for _ in range(attr_count):
                if attr_pos + 20 > pos + chunk_size:
                    break
                a_ns, a_name, a_raw, _v_size, _res0, v_type, v_data = struct.unpack_from(
                    "<IIIHBBI", data, attr_pos
                )
                attr_pos += attr_size
                key_name = _get_str(strings, a_name)
                if not key_name:
                    continue
                key_ns = _get_str(strings, a_ns)
                attr_key = f"{{{key_ns}}}{key_name}" if key_ns else key_name
                elem.attrib[attr_key] = _format_attr_value(strings, a_raw, v_type, v_data)

            if root is None:
                root = elem
            elif stack:
                stack[-1].append(elem)
            stack.append(elem)
        elif chunk_type == RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()
        # skip namespace & resource map chunks safely

        pos += chunk_size

    if root is None:
        raise AxmlParseError("binary XML had no root element")
    return root
