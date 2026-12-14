"""Plain-text access-log / logfmt parsing and provider-alias helpers for ``gateway.logs``."""

from __future__ import annotations

import re
from typing import Any

from shadowscan.signatures.matcher import SignatureIndex
from shadowscan.utils.safe_json import strict_json_loads
from shadowscan.utils.text import host_of, parse_timestamp

# These stdlib patterns run outside the signature engine's regex timeouts, so
# they must be linear: possessive tokens (Python 3.11+) never backtrack into a
# long unterminated request or a bare token blob to retry a failed match.
# A quoted field keeps backslash escapes (Apache writes \" and \\) inside it.
_QUOTED_TEXT = r'(?:[^"\\]++|\\.)*+'
_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) '
    r'(?P<path>(?:[^\s"\\]++|\\\S)++)' + _QUOTED_TEXT + r'" (?P<status>\d{3}) (?P<bytes>\S+)'
    r'(?: "(?P<referer>' + _QUOTED_TEXT + r')" "(?P<ua>' + _QUOTED_TEXT + r')")?'
    r'(?: "(?P<extra>' + _QUOTED_TEXT + r')")?'
)
# One logfmt token: key=value, key="quoted value" or quoted text without a key.
# A key starts a whitespace-separated token, so text inside a value or quoted
# text (``?model=x``, ``&host=y``) never becomes a field. A quote that opens a
# token and is never closed makes the record malformed, not a bare token.
_LOGFMT_TOKEN = re.compile(
    r'(?<!\S)(?:(?P<key>\w[\w.-]*+)=(?:"(?P<quoted>' + _QUOTED_TEXT + r')"|(?P<bare>\S++))'
    r'|"' + _QUOTED_TEXT + r'"|(?P<stray>"))'
)
_LOGFMT_ESCAPE = re.compile(r'\\(["\\])')
# Static assets and health probes are not inference traffic. Only the routed
# request path is tested: a client chooses the query string (``?_=.js``) and
# ``;name=value`` path parameters, which servlet containers drop before
# routing, and must not be able to hide an inference call with them.
_STATIC_OR_PROBE_PATH = re.compile(
    r"(?:^|/)(?:favicon\.ico|robots\.txt|healthz?|readyz?|livez?|metrics)/?$"
    r"|\.(?:css|js|map|png|jpe?g|gif|ico|svg|woff2?)$",
    re.I,
)
_PATH_PARAMETERS = re.compile(r";[^/]*+")
# An inference operation that a suffix-matching router also serves with a static
# suffix (/v1/chat/completions.css) is not a static asset. Only the operation
# itself is exempt: files under an agent-like prefix (/agents/app.js,
# /v1/images/logo.png) are still a web page's or an image API's static assets.
_SUFFIXED_INFERENCE_OPERATION = re.compile(
    r"(?:/v1/(?:chat/completions|completions|responses|messages|embeddings)"
    r"|[:/](?:generateContent|streamGenerateContent)|/invoke(?:-with-response-stream)?|/converse(?:-stream)?"
    r"|/api/(?:chat|generate))"
    r"\.(?:css|js|map|png|jpe?g|gif|ico|svg|woff2?)$",
    re.I,
)
# Ollama-style (/api/chat, /api/generate, /api/tags) and bare TGI
# (/generate, /generate_stream) routes. They are ordinary paths on other
# services, so they identify model traffic only with a model field, on a known
# or operator-declared model host, or (Ollama-style only) when no host was
# parsed, as for a local server logged as localhost:11434.
_SELF_HOSTED_ROUTE = re.compile(r"/(?:(api/(?:chat|generate|tags))|generate(?:_stream)?)\b")
# An internal model-server hostname declared in ``internal_model_hosts``.
_INTERNAL_HOST = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
)
# Self-hosted-route requests excluded because their parsed host is not a known
# or declared model host: distinct hosts tallied, and hosts a warning names.
_MAX_UNDECLARED_ROUTE_HOSTS = 1000
_NAMED_UNDECLARED_ROUTE_HOSTS = 5
# Access-log trailer keys that name the requested host, and the host a value starts with.
_TRAILER_HOST_KEYS = frozenset({"host", "authority", "upstream_host", "server_name"})
_HOST_VALUE = re.compile(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# A parsed access-log record field holding a host token that a client could have
# written. Analysis never attributes traffic to it, only reports when it would
# have made a request LLM traffic.
_UNTRUSTED_HOST_FIELD = "_untrusted_host"
# A parsed access-log record field holding the server-written host token when
# it is not a dotted hostname: a single-label name or an IPv4 address, with or
# without a port (host=tgi:8080, host=10.20.0.5:8080). It is the request's host
# only when it names a declared internal model host.
_BARE_HOST_FIELD = "_bare_host"
# The undeclared-route tally label for requests with no logged host.
_NO_LOGGED_HOST = "<none>"

# Field names that the gateway schemas read event times from.
_TIMESTAMP_FIELDS = (
    "timestamp",
    "time",
    "@timestamp",
    "ts",
    "date",
    "datetime",
    "event_time",
    "time_local",
    "time_iso8601",
    "created_at",
    "createdAt",
    "request_created_at",
    "start_time",
    "startTime",
    "started_at",
    "starting_at",
    "endTime",
    "TimeGenerated",
    "receiveTimestamp",
    "effective_at",
    "aggregation_timestamp",
)


def _has_unparsed_timestamp(rec: dict[str, Any]) -> bool:
    """Whether a timestamp field holds a value that no supported format parses."""
    return any(
        rec.get(key) not in (None, "") and parse_timestamp(rec[key]) is None for key in _TIMESTAMP_FIELDS
    )


def _is_static_or_probe(path: str | None) -> bool:
    """Whether the routed request path names a static asset or probe.

    The query string, fragment and ``;name=value`` path parameters are removed
    first, and a known inference operation with a static suffix is not static.
    """
    if not path:
        return False
    request_path = _PATH_PARAMETERS.sub("", path.partition("?")[0].partition("#")[0])
    return (
        _STATIC_OR_PROBE_PATH.search(request_path) is not None
        and _SUFFIXED_INFERENCE_OPERATION.search(request_path) is None
    )


def _logfmt_pairs(line: str) -> dict[str, str]:
    """Parse logfmt pairs; an unterminated quote or a repeated key makes the line malformed.

    A repeated key would let the last occurrence (for example one smuggled
    into a client-controlled value) override the gateway's own field.
    """
    pairs: dict[str, str] = {}
    for token in _LOGFMT_TOKEN.finditer(line):
        key, bare = token["key"], token["bare"]
        if key is None:
            if token["stray"] is not None:
                raise ValueError("logfmt record has an unterminated quoted value")
            continue  # quoted text without a key is text, never a field
        if key in pairs:
            raise ValueError("logfmt record repeats a key")
        if bare is not None and bare.startswith('"'):
            raise ValueError("logfmt record has an unterminated quoted value")
        pairs[key] = bare.strip('"') if bare is not None else _LOGFMT_ESCAPE.sub(r"\1", token["quoted"])
    return pairs


def _host_field(pairs: dict[str, str]) -> str | None:
    """The first host named by a ``host=``, ``authority=``, ``upstream_host=`` or ``server_name=`` pair."""
    for key, value in pairs.items():
        if key.lower() in _TRAILER_HOST_KEYS and (host := _HOST_VALUE.match(value)):
            return host.group(0)
    return None


def _bare_host_name(value: str) -> str | None:
    """Lower-case name of a host token without its port when it is a plain host name or IPv4 address."""
    host = (host_of(value) or "").rstrip(".")
    return host if len(host) <= 253 and _INTERNAL_HOST.fullmatch(host) else None


def _bare_host_field(pairs: dict[str, str]) -> str | None:
    """First host pair whose value is a single-label name or address that _host_field does not read."""
    for key, value in pairs.items():
        if key.lower() in _TRAILER_HOST_KEYS and len(value) <= 300 and _bare_host_name(value):
            return value
    return None


def parse_text_line(line: str) -> dict[str, Any] | None:
    line = line.strip()
    if not line:
        return None
    if line.startswith(("{", "[")):
        parsed = strict_json_loads(line)
        if not isinstance(parsed, dict):
            raise ValueError("gateway text log JSON must be an object")
        return parsed
    m = _COMBINED.match(line)
    if m:
        d = m.groupdict()
        # The request line, referer, user agent and any further quoted field are
        # client-controlled, and a gateway that does not escape quotes lets a
        # client close its field early and write tokens after it. Only text after
        # the final quote is written by the server, so the host is read from a
        # key=value token there and nowhere else. The whole trailer is tokenized
        # as logfmt: an unterminated quote (a truncated line) or a repeated key
        # makes the line malformed, and text inside a value is never a key.
        trailer = _logfmt_pairs(line[m.end() :])
        server_pairs = _logfmt_pairs(line.rpartition('"')[2])
        host = _host_field(server_pairs)
        rec: dict[str, Any] = {
            "remote_addr": d["ip"],
            "remote_user": None if d["user"] == "-" else d["user"],
            "time_local": d["time"],
            "request_method": d["method"],
            "request_uri": d["path"],
            "status": d["status"],
            "http_user_agent": d.get("ua"),
            "host": host,
        }
        # A host token in or before a quoted trailer field (``host="x"``, or one
        # followed by a quoted forwarded-for field) may be the server's or a
        # client's. It is kept apart so analysis can report what it would change.
        untrusted = _host_field(trailer) if host is None else None
        if untrusted is not None:
            rec[_UNTRUSTED_HOST_FIELD] = untrusted
        # A server-written single-label or address host is not parsed as the
        # host (a local Ollama logged as localhost:11434 keeps its route
        # meaning), but kept so a declared internal model host can match it.
        bare = _bare_host_field(server_pairs) if host is None else None
        if bare is not None:
            rec[_BARE_HOST_FIELD] = bare
        return rec
    # key=value logfmt
    if "=" in line and " " in line:
        kv = _logfmt_pairs(line)
        if kv:
            return kv
    return None


PROVIDER_ALIASES = {
    "openai": "provider.openai",
    "azure": "provider.azure-openai",
    "azure_openai": "provider.azure-openai",
    "azure-openai": "provider.azure-openai",
    "azure_ai": "provider.azure-openai",
    "anthropic": "provider.anthropic",
    "bedrock": "provider.aws-bedrock",
    "aws-bedrock": "provider.aws-bedrock",
    "aws_bedrock": "provider.aws-bedrock",
    "amazon-bedrock": "provider.aws-bedrock",
    "bedrock_converse": "provider.aws-bedrock",
    "vertex_ai": "provider.google-vertex-ai",
    "vertex-ai": "provider.google-vertex-ai",
    "vertexai": "provider.google-vertex-ai",
    "google-vertex-ai": "provider.google-vertex-ai",
    "vertex_ai_beta": "provider.google-vertex-ai",
    "gemini": "provider.google-gemini",
    "google": "provider.google-gemini",
    "google-ai-studio": "provider.google-gemini",
    "google_ai_studio": "provider.google-gemini",
    "mistral": "provider.mistral",
    "cohere": "provider.cohere",
    "cohere_chat": "provider.cohere",
    "groq": "provider.groq",
    "together_ai": "provider.together",
    "together": "provider.together",
    "fireworks_ai": "provider.fireworks",
    "fireworks": "provider.fireworks",
    "openrouter": "provider.openrouter",
    "ollama": "provider.ollama",
    "ollama_chat": "provider.ollama",
    "vllm": "provider.vllm",
    "huggingface": "provider.huggingface",
    "hugging-face": "provider.huggingface",
    "xai": "provider.xai",
    "deepseek": "provider.deepseek",
    "perplexity": "provider.perplexity",
    "replicate": "provider.replicate",
    "cerebras": "provider.cerebras",
    "sambanova": "provider.sambanova",
    "nvidia_nim": "provider.nvidia-nim",
    "nvidia": "provider.nvidia-nim",
    "oci": "provider.oci-generative-ai",
    "oci_genai": "provider.oci-generative-ai",
    "watsonx": "provider.ibm-watsonx",
    "databricks": "provider.databricks",
    "cloudflare": "provider.cloudflare-workers-ai",
    "workers-ai": "provider.cloudflare-workers-ai",
    "snowflake": "provider.snowflake-cortex",
}


def _provider_signature(index: SignatureIndex, name: str | None) -> str | None:
    if not name:
        return None
    key = str(name).strip().lower()
    if key in PROVIDER_ALIASES:
        return PROVIDER_ALIASES[key]
    slug = key.replace("_", "-")
    for sig in index.by_category("provider"):
        if sig.id.split(".", 1)[1] == slug:
            return sig.id
    return None
