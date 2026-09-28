"""
Streaming multipart/form-data parser for a single file upload.

The body is read in fixed-size chunks and the file data is written straight
to a sink (normally a temporary file on disk), so memory use stays constant
no matter how large the upload is. Only the standard library is used.
"""

import email.message
import email.parser
from pathlib import Path

CHUNK_SIZE = 64 * 1024
MAX_HEADER_BYTES = 16 * 1024
FILE_FIELD = "file"


class UploadError(Exception):
    """An upload that should be rejected with the given HTTP status."""

    status = 400

    def __init__(self, message, status=None):
        super().__init__(message)
        if status is not None:
            self.status = status


class UploadTooLarge(UploadError):
    status = 413


def sanitize_filename(name):
    """
    Strip path components and null bytes from an uploaded filename.
    Only the final filename component is kept -- no directory traversal possible.
    """
    name = name.replace("\x00", "").replace("\\", "/")
    name = "".join(ch for ch in name if ch >= " " and ch != "\x7f")
    name = Path(name).name.strip()
    if name in ("", ".", ".."):
        return "upload"
    return name


def get_boundary(content_type):
    msg = email.message.Message()
    msg["Content-Type"] = content_type
    if msg.get_content_type() != "multipart/form-data":
        raise UploadError("Expected multipart/form-data")
    boundary = msg.get_param("boundary")
    if not isinstance(boundary, str) or not 1 <= len(boundary) <= 70:
        raise UploadError("Missing or invalid multipart boundary")
    try:
        return boundary.encode("ascii")
    except UnicodeEncodeError:
        raise UploadError("Missing or invalid multipart boundary")


class _BodyReader:
    """Buffered reader that never reads past Content-Length."""

    def __init__(self, raw, length):
        self.raw = raw
        self.remaining = length
        # a leading CRLF lets the first boundary be matched like all the others
        self.buf = b"\r\n"

    def _fill(self):
        if self.remaining <= 0:
            return False
        data = self.raw.read(min(CHUNK_SIZE, self.remaining))
        if not data:
            self.remaining = 0
            return False
        self.remaining -= len(data)
        self.buf += data
        return True

    def read_exact(self, n):
        while len(self.buf) < n and self._fill():
            pass
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_headers(self):
        """Read part headers up to and including the blank line."""
        while True:
            while len(self.buf) < 2 and self._fill():
                pass
            if self.buf.startswith(b"\r\n"):  # part with no headers at all
                self.buf = self.buf[2:]
                return b""
            end = self.buf.find(b"\r\n\r\n")
            if end >= 0:
                head, self.buf = self.buf[:end], self.buf[end + 4:]
                return head
            if len(self.buf) > MAX_HEADER_BYTES:
                raise UploadError("Multipart headers too large")
            if not self._fill():
                raise UploadError("Truncated multipart body")

    def copy_until(self, marker, sink, max_bytes):
        """
        Copy data to `sink` (or discard it if sink is None) until `marker`.
        The marker itself is consumed. Returns the number of bytes copied.
        """
        total = 0
        keep = len(marker) - 1
        while True:
            idx = self.buf.find(marker)
            if idx >= 0:
                total = self._emit(self.buf[:idx], sink, total, max_bytes)
                self.buf = self.buf[idx + len(marker):]
                return total
            if len(self.buf) > keep:
                # the marker could start in the last `keep` bytes, hold those back
                cut = len(self.buf) - keep
                total = self._emit(self.buf[:cut], sink, total, max_bytes)
                self.buf = self.buf[cut:]
            if not self._fill():
                raise UploadError("Truncated multipart body")

    @staticmethod
    def _emit(data, sink, total, max_bytes):
        total += len(data)
        if max_bytes and total > max_bytes:
            raise UploadTooLarge("File is larger than the upload limit")
        if sink is not None and data:
            sink.write(data)
        return total


def _parse_part_headers(raw):
    text = raw.decode("utf-8", "replace")
    return email.parser.Parser().parsestr(text + "\r\n\r\n", headersonly=True)


def parse_multipart(content_type, stream, length, sink, max_bytes=0):
    """
    Read a multipart/form-data body of `length` bytes from `stream` and write
    the contents of the first file field named "file" to `sink`.

    Returns (sanitized_filename, size). Raises UploadError on bad input and
    UploadTooLarge once more than `max_bytes` (0 = unlimited) have been seen.
    """
    boundary = get_boundary(content_type)
    reader = _BodyReader(stream, length)
    marker = b"\r\n--" + boundary

    # skip the preamble
    reader.copy_until(marker, None, 0)

    while True:
        after = reader.read_exact(2)
        if after == b"--":
            break  # closing boundary, no file found
        if after != b"\r\n":
            raise UploadError("Malformed multipart body")

        headers = _parse_part_headers(reader.read_headers())
        name = headers.get_param("name", header="content-disposition")
        filename = headers.get_filename()

        if name == FILE_FIELD and filename is not None:
            size = reader.copy_until(marker, sink, max_bytes)
            return sanitize_filename(filename), size

        reader.copy_until(marker, None, 0)

    raise UploadError("No file part found in multipart body")
