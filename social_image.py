"""Pure single-PNG attachment preparation for the social queue.

This component performs no provider IO. Callers must preserve independently
approved bytes through review and publication.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
import zlib
from dataclasses import dataclass

MAX_BYTES = 5_000_000  # conservative decimal interpretation of the X image limit
MAX_DIMENSION = 4096
MAX_PIXELS = 8_000_000
MAX_CHUNKS = 4096
PNG = b"\x89PNG\r\n\x1a\n"
SHA = re.compile(r"[0-9a-f]{64}\Z")
MEDIA_ID = re.compile(r"[0-9]{1,19}\Z")


@dataclass(frozen=True)
class ImageManifest:
    sha256: str
    size: int
    width: int
    height: int
    mime: str = "image/png"


def inspect_png(blob: bytes) -> ImageManifest:
    """Strict bounded structural check for ordinary static 8-bit RGB/RGBA PNG.

    This is not a general image decoder or a security audit. It checks every
    CRC, chunk order, dimensions, and bounded zlib output before use. Ancillary
    provenance chunks are preserved, not re-encoded. APNG is excluded.
    """
    if type(blob) is not bytes or not 45 <= len(blob) <= MAX_BYTES or not blob.startswith(PNG):
        raise ValueError("unsupported image")
    offset = len(PNG)
    width = height = channels = 0
    data = []
    ended_data = False
    ended = False
    count = 0
    while offset < len(blob):
        count += 1
        if count > MAX_CHUNKS or len(blob) - offset < 12:
            raise ValueError("invalid PNG chunk")
        size, kind = struct.unpack_from(">I4s", blob, offset)
        end = offset + 12 + size
        if end > len(blob) or not re.fullmatch(rb"[A-Za-z]{4}", kind) or kind[2:3].islower():
            raise ValueError("invalid PNG chunk")
        payload = blob[offset + 8:end - 4]
        if zlib.crc32(kind + payload) != struct.unpack_from(">I", blob, end - 4)[0]:
            raise ValueError("invalid PNG checksum")
        if count == 1:
            if kind != b"IHDR" or size != 13:
                raise ValueError("missing image header")
            width, height, depth, colour, compression, filtering, interlace = struct.unpack(">IIBBBBB", payload)
            if (not 1 <= width <= MAX_DIMENSION or not 1 <= height <= MAX_DIMENSION
                    or width * height > MAX_PIXELS or depth != 8 or colour not in (2, 6)
                    or (compression, filtering, interlace) != (0, 0, 0)):
                raise ValueError("unsupported image format")
            channels = 3 if colour == 2 else 4
        elif kind == b"IDAT":
            if ended_data:
                raise ValueError("invalid image data order")
            data.append(payload)
        elif kind == b"IEND":
            if size or not data or end != len(blob):
                raise ValueError("invalid image ending")
            ended = True
            break
        elif kind in (b"IHDR", b"acTL", b"fcTL", b"fdAT") or kind[0:1].isupper():
            # This intentionally declines even optional PLTE in RGB images.
            raise ValueError("unsupported PNG chunk")
        elif data:
            ended_data = True
        offset = end
    if not ended:
        raise ValueError("incomplete image")
    stride = 1 + width * channels
    expected = stride * height
    decoder = zlib.decompressobj()
    try:
        raw = decoder.decompress(b"".join(data), expected + 1)
    except zlib.error:
        raise ValueError("invalid PNG compressed data") from None
    if (len(raw) != expected or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail
            or any(raw[index] > 4 for index in range(0, expected, stride))):
        raise ValueError("invalid PNG scanlines")
    return ImageManifest(hashlib.sha256(blob).hexdigest(), len(blob), width, height)


def prepare_x_upload(blob: bytes, approved: ImageManifest) -> dict:
    """Prepare official JSON upload body only after an exact byte comparison.

    Must be called after a separately authenticated approval and budget claim.
    This pure function cannot authorize or send a request.
    """
    if type(approved) is not ImageManifest or not isinstance(approved.sha256, str) or not SHA.fullmatch(approved.sha256):
        raise ValueError("invalid approved image")
    actual = inspect_png(blob)
    if not hmac.compare_digest(actual.sha256, approved.sha256) or actual != approved:
        raise ValueError("image differs from approved content")
    return {"media": base64.b64encode(blob).decode("ascii"), "media_category": "tweet_image"}


def parse_x_upload(response: dict) -> tuple[str, int]:
    """Accept only an unambiguous and immediately ready media receipt.

    No status polling or retries are implemented in this initial component.
    The future caller must derive a conservative expiry from request start.
    """
    if type(response) is not dict or response.get("errors"):
        raise ValueError("ambiguous media response")
    data = response.get("data")
    if type(data) is not dict:
        raise ValueError("missing media receipt")
    media_id, ttl = data.get("id"), data.get("expires_after_secs")
    if (not isinstance(media_id, str) or not MEDIA_ID.fullmatch(media_id)
            or type(ttl) is not int or ttl <= 0 or ttl > 7 * 86400):
        raise ValueError("invalid media receipt")
    processing = data.get("processing_info")
    if processing is not None and (type(processing) is not dict or processing.get("state") != "succeeded"):
        raise ValueError("media not ready")
    return media_id, ttl


def prepare_x_post(text: str, media_id: str) -> dict:
    """Build a post body with one returned media ID, without sending it."""
    from social_x import XAdapter
    # Keep the existing conservative text validation; no token or request use.
    XAdapter("example", "1", lambda: None).validate(text)
    if not isinstance(media_id, str) or not MEDIA_ID.fullmatch(media_id):
        raise ValueError("invalid media id")
    return {"text": text, "media": {"media_ids": [media_id]}}


def validate_alt(text):
    if (not isinstance(text, str) or not text.strip() or len(text) > 1000
            or len(text.encode('utf-8')) > 2048
            or any(ord(c) < 32 and c not in '\n\t' for c in text)):
        raise ValueError('invalid alternative text')


def prepare_x_metadata(media_id, alt):
    validate_alt(alt)
    if not isinstance(media_id, str) or not MEDIA_ID.fullmatch(media_id):
        raise ValueError('invalid media id')
    return {'id': media_id, 'metadata': {'alt_text': {'text': alt}}}
