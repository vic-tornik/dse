"""Bounded Discord bot API and attachment transport."""
from dataclasses import dataclass, field
import json
import re
from urllib.parse import urlsplit

import httpx

from . import dcf

MAX_BUNDLE = 8 * 1024 * 1024
API = "https://discord.com/api/v10"
ATTACHMENT = "dse-capsule.bin"


def snowflake(value):
    if (not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", value)
            or int(value) >= 2**64):
        raise ValueError("Invalid Discord ID")
    return value


@dataclass(frozen=True)
class DiscordTarget:
    channel_id: str
    bot_id: str
    token: str = field(repr=False)

    def __post_init__(self):
        snowflake(self.channel_id)
        snowflake(self.bot_id)
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,512}", self.token):
            raise ValueError("Invalid Discord bot token")


class DiscordError(ValueError):
    pass


class UploadRejected(DiscordError):
    """A definitive rejection of a message creation request."""


class DiscordTransport:
    def __init__(self, target, *, transport=None):
        self.target = target
        self.client = httpx.Client(transport=transport, trust_env=False, follow_redirects=False,
                                   timeout=httpx.Timeout(20, connect=5))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.client.close()

    def _request(self, method, url, limit, *, api=False, **kwargs):
        headers = {"Accept-Encoding": "identity"}
        if api:
            headers["Authorization"] = "Bot " + self.target.token
            headers["User-Agent"] = "DiscordBot (http://localhost, 0.9.0)"
        try:
            with self.client.stream(method, url, headers=headers, **kwargs) as response:
                status = response.status_code
                if status != 200:
                    if method == "POST" and status in (400, 401, 403, 404, 413, 429):
                        delay = response.headers.get("Retry-After", "")
                        message = f"Discord rejected upload (HTTP {status})."
                        if status == 429:
                            message += (f" Retry after {delay} seconds." if re.fullmatch(r"\d{1,8}(\.\d{1,8})?", delay)
                                        else " Retry after Discord's rate-limit window.")
                        raise UploadRejected(message)
                    raise DiscordError(f"Discord request failed (HTTP {status}).")
                if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                    raise DiscordError("Unexpected response encoding")
                body = bytearray()
                for block in response.iter_raw():
                    if len(body) + len(block) > limit:
                        raise DiscordError("Discord response exceeds configured size")
                    body.extend(block)
                return bytes(body)
        except httpx.HTTPError:
            raise DiscordError("Discord connection interrupted") from None

    def _message(self, method, tail="", **kwargs):
        route = f"{API}/channels/{self.target.channel_id}/messages{tail}"
        body = self._request(method, route, 65536, api=True, **kwargs)
        try:
            data = json.loads(body)
            if (data["channel_id"] != self.target.channel_id or data["author"]["id"] != self.target.bot_id
                    or data["author"].get("bot") is not True):
                raise DiscordError("Discord message does not match configured bot and channel")
            snowflake(data["id"])
            return data
        except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
            raise DiscordError("Invalid Discord message response") from None

    def send(self, body):
        if not 0 < len(body) <= MAX_BUNDLE:
            raise DiscordError("Capsule exceeds Discord replica size limit")
        payload = {"allowed_mentions": {"parse": []}, "flags": 4096,
                   "attachments": [{"id": 0, "filename": ATTACHMENT}]}
        return self._message("POST", data={"payload_json": json.dumps(payload)},
                             files={"files[0]": (ATTACHMENT, body, "application/octet-stream")})["id"]

    def fetch(self, message_id, digest, size, expected_attachment=None):
        snowflake(message_id)
        if not 0 < size <= MAX_BUNDLE:
            raise DiscordError("Invalid Discord bundle size")
        data = self._message("GET", "/" + message_id)
        try:
            attachment, = data["attachments"]
            attachment_id = snowflake(attachment["id"])
            if (data["id"] != message_id or attachment["filename"] != ATTACHMENT
                    or attachment["size"] != size or (expected_attachment and attachment_id != expected_attachment)):
                raise ValueError("Attachment mismatch")
            url = attachment["url"]
            parts = urlsplit(url)
            path = f"/attachments/{self.target.channel_id}/{attachment_id}/{ATTACHMENT}"
            if (parts.scheme != "https" or parts.netloc != "cdn.discordapp.com" or parts.path != path
                    or parts.fragment or not parts.query or len(url) > 4096):
                raise ValueError("Invalid CDN URL")
        except (KeyError, TypeError, ValueError, AttributeError):
            raise DiscordError("Invalid Discord attachment metadata") from None
        body = self._request("GET", url, size)
        if len(body) != size or dcf.digest(body).hex() != digest:
            raise dcf.InvalidData("Discord attachment differs from recorded bytes")
        return attachment_id, body
