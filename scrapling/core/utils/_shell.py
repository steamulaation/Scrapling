from scrapling.core._types import (
    List,
    Dict,
    Tuple,
)

# Cookie attributes per RFC 6265 that should not be treated as cookie name=value pairs
_COOKIE_ATTRIBUTES = frozenset({
    'path', 'domain', 'expires', 'max-age', 'httponly', 'secure', 'samesite',
    'partitioned', 'priority',
})


def _CookieParser(cookie_string):
    # RFC 6265-compliant parser: split on ';', partition on first '='.
    # Python's SimpleCookie silently drops cookies whose values contain
    # backslashes or unquoted double-quotes (e.g. Tailscale's authstate2
    # token), and also drops all subsequent cookies in the same string.
    for part in cookie_string.split(';'):
        part = part.strip()
        if not part:
            continue
        if '=' in part:
            key, _, value = part.partition('=')
            key = key.strip()
            if key.lower() in _COOKIE_ATTRIBUTES:
                continue
            value = value.strip()
            # Strip surrounding quotes (Set-Cookie header format)
            if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
                value = value[1:-1]
            yield key, value
        # Parts without '=' are boolean attributes (HttpOnly, Secure) — skip


def _ParseHeaders(header_lines: List[str], parse_cookies: bool = True) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Parses headers into separate header and cookie dictionaries."""
    header_dict = dict()
    cookie_dict = dict()

    for header_line in header_lines:
        if ":" not in header_line:
            if header_line.endswith(";"):
                header_key = header_line[:-1].strip()
                header_value = ""
                header_dict[header_key] = header_value
            else:
                raise ValueError(f"Could not parse header without colon: '{header_line}'.")
        else:
            header_key, header_value = header_line.split(":", 1)
            header_key = header_key.strip()
            header_value = header_value.strip()

            if parse_cookies:
                if header_key.lower() == "cookie":
                    try:
                        cookie_dict = {key: value for key, value in _CookieParser(header_value)}
                    except Exception as e:  # pragma: no cover
                        raise ValueError(f"Could not parse cookie string from header '{header_value}': {e}")
                else:
                    header_dict[header_key] = header_value
            else:
                header_dict[header_key] = header_value

    return header_dict, cookie_dict
