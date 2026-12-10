"""Bounded static MIME attachment and embedded-raster QR analysis; no file writes."""
import hashlib
from io import BytesIO
from pathlib import PurePosixPath
import warnings

MAX_PARTS = 100
MAX_ATTACHMENTS = 20
MAX_IMAGES = 8
MAX_PIXELS = 4_000_000
MAX_SIDE = 1024
IMAGE_TYPES = {'PNG', 'JPEG', 'GIF', 'WEBP', 'BMP'}
IMAGE_EXTENSIONS = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp'}
DANGEROUS = {'.exe', '.scr', '.com', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jse', '.msi', '.hta', '.lnk', '.dll', '.jar'}
DOCUMENT_EXTENSIONS = {'.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.jpg', '.png', '.jpeg'}
EXPECTED = {'.pdf': 'PDF', '.png': 'PNG', '.jpg': 'JPEG', '.jpeg': 'JPEG', '.gif': 'GIF', '.webp': 'WEBP', '.bmp': 'BMP', '.zip': 'ZIP', '.docx': 'ZIP', '.xlsx': 'ZIP', '.pptx': 'ZIP'}


def signature(data):
    if data.startswith(b'%PDF-'): return 'PDF'
    if data.startswith(b'\x89PNG\r\n\x1a\n'): return 'PNG'
    if data.startswith(b'\xff\xd8\xff'): return 'JPEG'
    if data.startswith((b'GIF87a', b'GIF89a')): return 'GIF'
    if data.startswith(b'RIFF') and data[8:12] == b'WEBP': return 'WEBP'
    if data.startswith(b'BM'): return 'BMP'
    if data.startswith((b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08')): return 'ZIP'
    if data.startswith(b'MZ'): return 'MZ executable-like'
    return 'Unknown'


def decode_qr(data):
    # Import optional native libraries only for raster images.
    import cv2
    import numpy as np
    from PIL import Image
    with warnings.catch_warnings():
        warnings.simplefilter('error', Image.DecompressionBombWarning)
        with Image.open(BytesIO(data)) as image:
            if image.format not in IMAGE_TYPES or image.width * image.height > MAX_PIXELS or getattr(image, 'n_frames', 1) != 1:
                return 'unavailable', ''
            # Check dimensions before pixel decoding; do not open external resources.
            image.thumbnail((MAX_SIDE, MAX_SIDE))
            pixels = np.asarray(image.convert('L'))
    value, points, _ = cv2.QRCodeDetector().detectAndDecode(pixels)
    if value:
        return 'decoded', value
    if points is not None:
        return 'unavailable', ''
    return 'not_detected', ''


def analyze_attachments(message):
    from analyzers.url import hostname
    findings, urls, scored = [], [], set()
    digests = []
    parts, items, images = 0, 0, 0
    attachment_partial = qr_partial = False
    stack = [message]

    def add(category, reason, weight=0, rule=None):
        if weight and rule in scored:
            weight = 0
        elif weight:
            scored.add(rule)
        findings.append(dict(category=category, reason=reason, weight=weight))

    while stack:
        part = stack.pop()
        parts += 1
        if parts > MAX_PARTS:
            attachment_partial = qr_partial = True
            break
        # Do not recurse into forwarded messages or attachments containing MIME messages.
        if part.get_content_maintype() == 'multipart':
            if part.get_content_disposition() == 'attachment' or part.get_filename():
                attachment_partial = qr_partial = True
                continue
            children = list(part.iter_parts())
            if len(children) + len(stack) > MAX_PARTS:
                attachment_partial = qr_partial = True
            stack.extend(reversed(children[:max(0, MAX_PARTS-len(stack))]))
            continue
        filename = part.get_filename() or ''
        raster_candidate = part.get_content_maintype() == 'image' or PurePosixPath(filename.lower()).suffix in IMAGE_EXTENSIONS
        if not (filename or part.get_content_disposition() == 'attachment' or raster_candidate or part.get_content_maintype() == 'message'):
            continue
        if items >= MAX_ATTACHMENTS:
            attachment_partial = qr_partial = True
            break
        items += 1
        # Display a bounded basename, not paths or raw attachment contents.
        name = PurePosixPath(filename.replace('\\', '/')).name
        name = ''.join(c if c.isprintable() else '?' for c in name)[:120] or f'MIME part {items}'
        extension = PurePosixPath(filename.lower().replace('\\', '/')).suffix
        suffixes = PurePosixPath(filename.lower().replace('\\', '/')).suffixes
        if extension in DANGEROUS:
            add('Attachment', f'{name}: potentially dangerous file extension {extension}', 25, 'dangerous_extension')
            if any(x in DOCUMENT_EXTENSIONS for x in suffixes[:-1]):
                add('Attachment', f'{name}: document-like double extension', 20, 'double_extension')
        if part.get_content_maintype() == 'message':
            attachment_partial = qr_partial = True
            add('Attachment', f'{name}: nested email not recursively inspected')
            continue
        try:
            data = part.get_payload(decode=True)
        except (ValueError, TypeError, LookupError):
            data = None
        if not isinstance(data, bytes) or not data:
            attachment_partial = True
            qr_partial = qr_partial or raster_candidate
            add('Attachment', f'{name}: decoded bytes unavailable')
            continue
        kind = signature(data)
        digest = hashlib.sha256(data).hexdigest()
        digests.append(digest)
        add('Attachment', f'{name}: {len(data)} bytes; signature {kind}; SHA-256 {digest}')
        if kind == 'MZ executable-like':
            add('Attachment', f'{name}: MZ executable-like file signature', 25, 'mz')
        expected = EXPECTED.get(extension)
        if expected and kind != expected:
            add('Attachment', f'{name}: expected {expected} signature, observed {kind}', 15, 'signature_mismatch')
        if not (raster_candidate or kind in IMAGE_TYPES):
            # PDFs, archives and other documents are not rendered or unpacked for QR inspection.
            qr_partial = True
            continue
        if images >= MAX_IMAGES:
            qr_partial = True
            continue
        images += 1
        try:
            state, value = decode_qr(data)
        except Exception:
            # Invalid images and missing native decoders are unavailable, not clean results.
            state, value = 'unavailable', ''
        if state == 'decoded':
            value = value.strip()
            host = hostname(value) if len(value) <= 4096 else ''
            if host:
                urls.append(value)
                add('QR code', f'{name}: decoded HTTP(S) destination hostname {host[:253]}')
            else:
                add('QR code', f'{name}: decoded non-web or unsupported payload (not displayed)')
        elif state == 'not_detected':
            add('QR code', f'{name}: no readable QR code detected in the inspected raster')
        else:
            qr_partial = True
            add('QR code', f'{name}: QR inspection incomplete or unavailable')
    if attachment_partial:
        add('Attachment', 'Attachment inspection incomplete: MIME or attachment limits, unsupported nested message, or decoding failure.')
    if qr_partial:
        add('QR code', 'QR coverage incomplete: unsupported documents, images, decoding or inspection limits.')
    return dict(findings=findings, urls=urls, attachments=items, digests=digests,
                attachment_state='Unavailable' if attachment_partial else 'Inspected' if items else 'Not applicable',
                qr_state='Unavailable' if qr_partial else 'Inspected' if images else 'Not applicable')
