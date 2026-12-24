import json
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import pytest

from shrike.redaction import MASK, redact

# Assembled at runtime so that no secret-shaped literal is committed.
SAMPLES = {
    "aws": "AKIA" + "ABCDEFGHIJKLMNOP",
    "github": "gh" + "p_" + "a1B2" * 9,
    "gitlab": "glp" + "at-" + "x9Y8" * 5,
    "slack": "xo" + "xb-" + "1234567890-abcdef",
    "stripe": "sk" + "_live_" + "a1b2c3d4e5f6g7h8",
    "openai": "s" + "k-" + "proj-" + "Zz9" * 10,
    "google": "AI" + "za" + "B" * 35,
    "groq": "gs" + "k_" + "q7" * 20,
    "jwt": "ey" + "JhbGciOiJI" + "." + "eyJzdWIiOiIx" + "." + "c2lnbmF0dXJl",
}


@pytest.mark.parametrize("name", SAMPLES)
def test_known_token_formats(name):
    text = redact(f"before {SAMPLES[name]} after")
    assert text == f"before {MASK} after"


@pytest.mark.parametrize("line", [
    'password = "{}"', "DB_PASSWORD={}", "export AWS_SECRET_ACCESS_KEY={}", "  client_secret: {}",
    "https://x.test/cb?access_token={}&next=1", "X-Api-Key: {}", '{{"api_key": "{}"}}', '{{\\"api_key\\": \\"{}\\"}}',
    "Authorization: Token {}", "authorization: bearer {}", "postgres://user:{}@db/app", "redis://:{}@cache",
    "Set-Cookie: sid={}; Path=/; HttpOnly", "Cookie: theme=dark; sid={}", "config['secret'] = '{}'",
])
def test_secrets_in_context(line):
    value = "hunter2" + "Hunter2x9"
    assert value not in redact(line.format(value))


def test_quoted_passphrase_with_spaces_and_letters_only_env_value():
    assert "horse" not in redact('passphrase: "correct horse battery"')
    assert "correct" not in redact("ADMIN_PASSWORD=correcthorse")
    for value in ("$ecret99x", "$2b$12$abcdefgh", "none-of-yours-7", "{odd}value8", "[brackets]9"):
        assert value not in redact(f"DB_PASSWORD={value}")


@pytest.mark.parametrize("line", [
    "secret: true", "access_token = get_token()", "password: SecretStr", "password=password)", "API_KEY=${API_KEY}",
    "API_KEY=$OTHER_KEY", "API_KEY=<your-key-1>", "set API_KEY=%OTHER_KEY%",
    "api_key: {{ vault.key }}", "uses basic authentication here", "Set-Cookie: a=b; Path=/account; Max-Age=31536000",
    "password: string", "api_key = os.environ['OPENAI']",
])
def test_ordinary_text_is_kept(line):
    assert redact(line) == line


def test_environment_secret_is_removed_in_every_encoding(monkeypatch):
    value = 'zq"/+' + "opaque value 77"
    monkeypatch.setenv("MY_SERVICE_TOKEN", value)
    text = redact(f"{value} {json.dumps(value)} zq%22%2F%2Bopaque%20value%2077")
    assert "opaque" not in text


def test_private_keys_whole_and_truncated():
    begin, end = "-----BEGIN RSA " + "PRIVATE KEY-----", "-----END RSA " + "PRIVATE KEY-----"
    assert redact(f"a\n{begin}\nMIIabc\n{end}\nb") == f"a\n{MASK}\nb"
    assert "MIIabc" not in redact(f"{begin}\nMIIabc")


def test_json_stays_parseable():
    key = "-----BEGIN " + "PRIVATE KEY-----\nMIIabc"
    detail = {"args": ["--env", "DB_PASSWORD=" + "abc12345xyz"], "secret_count": 1234567, "text": key, "n": [1, 2]}
    parsed = json.loads(redact(json.dumps(detail)))
    assert parsed["secret_count"] == 1234567 and parsed["n"] == [1, 2]
    assert "abc12345xyz" not in str(parsed) and "MIIabc" not in str(parsed)


def test_idempotent():
    text = "\n".join(["DB_PASSWORD=" + "abc12345", "Authorization: Bearer " + "abcdefghijk1", "x://u:" + "pw123456@h",
                      "Cookie: sid=" + "a1b2c3d4", 'secret = "' + 'abcdefgh"', *SAMPLES.values()])
    once = redact(text)
    assert redact(once) == once


BEGIN, END = "-----BEGIN " + "PRIVATE KEY-----", "-----END " + "PRIVATE KEY-----"
# About 1 MB of whatever makes each pattern start often and fail late.
HOSTILE = {
    "one word": "a" * 1_000_000, "dots": "a." * 500_000, "keywords": "secret" * 170_000,
    "keyword and spaces": ("secret" + " " * 8) * 70_000, "keyword and quotes": ("secret" + chr(39) * 5 + " :") * 80_000,
    "long keys": ("secret" + "a" * 61) * 15_000, "quoted, short": 'secret="abcde\n' * 70_000,
    "quoted, open": 'secret="' + "a" * 1_000_000, "backslashes": 'secret="' + "\\" * 1_000_000,
    "unquoted": "secret=" + "a" * 1_000_000 + "(", "unquoted closing": "secret=" + "a" * 500_000 + ")" * 500_000 + "!",
    "unquoted template": "secret=<" + "a" * 1_000_000 + "<", "unquoted variable": "SECRET=$" + "A" * 1_000_000 + "!",
    "jwt": "eyJaaaaaaaa-" * 80_000, "jwt middle": ("eyJaaaaaaaa." + "-eyJaaaaaaaa" * 600) * 130,
    "tokens": ("gh" + "p_" + "a" * 29 + "_ ") * 30_000, "token": "np" + "m_" + "a" * 1_000_000 + "_",
    "sendgrid": ("SG." + "a" * 32 + ".") * 28_000, "aws": "AKIA" * 250_000,
    "keys, begin": f"{BEGIN}\n" * 36_000, "keys, end": f"{END}\n" * 38_000,
    "keys, then ends": f"{BEGIN}\n" * 18_000 + f"{END}\n" * 18_000, "key, open": BEGIN + "A" * 1_000_000,
    "key, escaped": BEGIN + "\\n" * 500_000, "key, backslashes": BEGIN + "\\" * 1_000_000,
    "keys in json": f'["{BEGIN}", "{END}"]' * 16_000, "key marker": ("-----BEGIN " + "A" * 41) * 19_000,
    "url": "x://" * 250_000, "url user": ("x://" + "a" * 200) * 5_000, "url password": "x://a:" * 170_000,
    "cookie": "cookie: " * 120_000, "cookie, no value": "cookie: " + "a" * 1_000_000,
    "cookie pairs": "cookie: " + "a=b;" * 250_000, "cookie, blocks": ("cookie: " + "a" * 7_990 + "\n") * 125,
    "bearer": "bearer " * 140_000, "bearer value": ("bearer " + "a" * 200) * 5_000, "spaces": " " * 1_000_000,
    "authorization": "authorization" * 77_000, "authorization words": "authorization: abcdefghij    " * 35_000,
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_input_does_not_stall(name):
    started = time.monotonic()
    redact(HOSTILE[name])
    assert time.monotonic() - started < 8


def test_log_with_an_unfinished_key_and_tiny_lines_does_not_stall(tmp_path):
    from shrike import redaction

    (tmp_path / "a.out").write_text(BEGIN + "\n" + "x\n" * 500_000, encoding="utf-8")
    started = time.monotonic()
    assert redaction.mask_logs(tmp_path) == []
    assert time.monotonic() - started < 8


def test_key_in_separate_json_strings_is_masked_and_the_json_survives():
    body = "k3Yz" * 16
    text = json.dumps({"lines": [BEGIN, body, "shorttail==", "\u00e9" + body, END], "size": 12345678901234567890})
    parsed = json.loads(redact(text))
    assert body not in str(parsed) and "shorttail" not in str(parsed)
    assert parsed["size"] == 12345678901234567890 and len(parsed["lines"]) == 5
    assert redact(redact(text)) == redact(text)


@pytest.mark.parametrize("layout", ["{0}\n{1}\n{1}\n{2}", '"{0}\\n" +\n  "{1}\\n" +\n  "{2}"', "# {0}\n# {1}\n# {2}",
                                    '{{"key": "{0}\\n{1}\\n{2}\\n"}}', "{0}\nProc-Type: 4,ENCRYPTED\n\n{1}\n{2}"])
def test_key_layouts(layout):
    body = "k3Yz" * 16
    text = redact(layout.format(BEGIN, body, END))
    assert body not in text and MASK in text


def test_cookies_inside_json():
    text = json.dumps({"Set-Cookie": "sid=" + "a1b2c3d4e5; Path=/", "cookie": ["t=" + "a1b2c3d4e5"], "cookie2": 1})
    parsed = json.loads(redact(text))
    assert "a1b2c3d4e5" not in str(parsed) and "Path=/" in parsed["Set-Cookie"]


def test_registered_secret(monkeypatch):
    from shrike import redaction

    monkeypatch.setattr(redaction, "_registered", frozenset())
    value = 'p"\u00e4 ss/' + "w0rd"
    assert "w0rd" in redact(value)
    for item in (f" {value}\n", "four", "", "REDACTED", "480215"):
        redaction.register_secret(item)
    for text in (value, json.dumps(value), json.dumps({"a": value}, ensure_ascii=False), quote(value, safe="")):
        assert "w0rd" not in redact(text)
    assert redact("four [REDACTED] pin 480215 1480215.5") == "four [REDACTED] pin [REDACTED] 1480215.5"


def test_registering_from_many_threads(monkeypatch):
    from shrike import redaction

    monkeypatch.setattr(redaction, "_registered", frozenset())
    values = [f"opaque-value-{number}" for number in range(200)]
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(redaction.register_secret, values))
    assert "opaque" not in redact(" ".join(values))


def test_logs_are_masked_in_place(tmp_path):
    from shrike import redaction

    token = "ghp_" + "a1B2" * 9
    body = "k3Y" * 20
    key = "\n".join(["-----BEGIN RSA PRIVATE KEY-----", *[body] * 40, "-----END RSA PRIVATE KEY-----"])
    filler = "ordinary line\n" * (redaction.LOG_CHUNK // 14 - 1)  # puts the key across a block boundary
    (tmp_path / "a.out").write_text(f"{filler}{key}\ntoken {token}\nlast line\n", encoding="utf-8")
    (tmp_path / "b.err").write_bytes(b"\xff\xfe broken bytes " + token.encode())
    for _ in range(2):  # repeating it changes nothing
        assert redaction.mask_logs(tmp_path) == []
        text = "".join(path.read_text(encoding="utf-8") for path in tmp_path.iterdir())
        assert token not in text and body not in text
        assert "last line" in text and "broken bytes" in text
    assert redaction.mask_logs(tmp_path / "missing") == []


def test_huge_logs_are_cut(tmp_path, monkeypatch):
    from shrike import redaction

    monkeypatch.setattr(redaction, "LOG_LIMIT", 1000)
    monkeypatch.setattr(redaction, "LOG_CHUNK", 500)
    (tmp_path / "a.out").write_text("line of text\n" * 1000, encoding="utf-8")
    redaction.mask_logs(tmp_path)
    text = (tmp_path / "a.out").read_text(encoding="utf-8")
    assert len(text) < 3000 and "removed because of its size" in text
