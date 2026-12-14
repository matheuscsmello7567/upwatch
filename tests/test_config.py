import ipaddress
import re

import pytest

from upwatch.config import MAX_TARGETS, ConfigError, load_config, slugify
from upwatch.models import Settings, Target

MINIMAL = """
[[targets]]
name = "Python"
url = "https://www.python.org/"
"""


def test_a_minimal_config_gets_safe_defaults() -> None:
    config = load_config(MINIMAL)
    assert config.targets == (Target(id="python", name="Python", url="https://www.python.org/"),)
    assert config.settings == Settings()
    assert config.channel == "none"


def test_every_option_is_read() -> None:
    config = load_config(
        """
        [settings]
        title = "Acme status"
        timeout_seconds = 5
        retries = 0
        retry_delay_seconds = 1.5
        fail_threshold = 3
        recover_threshold = 1
        flap_window = 12
        flap_threshold = 5
        max_redirects = 0
        max_body_kib = 64
        history_size = 100
        allow_networks = ["10.0.0.0/8", "fd00::/8"]

        [alerts]
        channel = "telegram"

        [[targets]]
        name = "Prévias da loja"
        url = "http://previews.example:8080/health"
        method = "HEAD"
        expect_status = [200, 204]
        show_url = true

        [[targets]]
        name = "API"
        url = "https://api.example/"
        expect_text = "ok"
        """
    )
    assert config.settings == Settings(
        title="Acme status",
        timeout=5.0,
        retries=0,
        retry_delay=1.5,
        fail_threshold=3,
        recover_threshold=1,
        flap_window=12,
        flap_threshold=5,
        max_redirects=0,
        max_body_bytes=64 * 1024,
        history_size=100,
        allow_networks=(
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("fd00::/8"),
        ),
    )
    assert config.channel == "telegram"
    assert config.targets == (
        Target(
            id="previas-da-loja",
            name="Prévias da loja",
            url="http://previews.example:8080/health",
            method="HEAD",
            expect_status=(200, 204),
            show_url=True,
        ),
        Target(id="api", name="API", url="https://api.example/", expect_text="ok"),
    )


@pytest.mark.parametrize(
    ("name", "slug"),
    [
        ("Shop24", "shop24"),
        ("Billing — staging", "billing-staging"),
        ("  Prévias do blog!  ", "previas-do-blog"),
        ("ÇÃO", "cao"),
    ],
)
def test_ids_are_ascii_slugs_of_the_name(name: str, slug: str) -> None:
    assert slugify(name) == slug


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("not = [valid", "not valid TOML"),
        ("", "targets: at least one target is required"),
        ("targets = []", "targets: at least one target is required"),
        ("targets = 3", "targets: must be a list of tables"),
        ("targets = [1]", "targets[0]: must be a table"),
        ("surprise = 1\n" + MINIMAL, "unknown key 'surprise'"),
        ("[settings]\ntimeout = 3\n" + MINIMAL, "settings: unknown key 'timeout'"),
        ("settings = 1\n" + MINIMAL, "settings: must be a table"),
        ("[settings]\ntimeout_seconds = 0\n" + MINIMAL, "settings.timeout_seconds: must be"),
        ("[settings]\ntimeout_seconds = 61\n" + MINIMAL, "settings.timeout_seconds: must be"),
        ("[settings]\ntimeout_seconds = true\n" + MINIMAL, "settings.timeout_seconds: must be"),
        ("[settings]\ntimeout_seconds = '5'\n" + MINIMAL, "settings.timeout_seconds: must be"),
        ("[settings]\nretries = 1.5\n" + MINIMAL, "settings.retries: must be an integer"),
        ("[settings]\nretries = true\n" + MINIMAL, "settings.retries: must be an integer"),
        ("[settings]\nretries = 4\n" + MINIMAL, "settings.retries: must be between 0 and 3"),
        ("[settings]\ntitle = ''\n" + MINIMAL, "settings.title: must be 1 to 60 characters"),
        ("[settings]\ntitle = 5\n" + MINIMAL, "settings.title: must be text"),
        ('[settings]\ntitle = "a\\u0007b"\n' + MINIMAL, "settings.title: control characters"),
        (
            "[settings]\nflap_window = 5\nflap_threshold = 6\n" + MINIMAL,
            "settings.flap_threshold: must be between 4 and settings.flap_window (5)",
        ),
        ("[settings]\nallow_networks = '10.0.0.0/8'\n" + MINIMAL, "must be a list of text"),
        ("[settings]\nallow_networks = [8]\n" + MINIMAL, "must be a list of text"),
        (
            "[settings]\nallow_networks = ['10.0.0.1/8']\n" + MINIMAL,
            "allow_networks[0] is not a network",
        ),
        ("[alerts]\nchannel = 'email'\n" + MINIMAL, "alerts.channel: must be one of"),
        ("[alerts]\ntoken = 'x'\n" + MINIMAL, "alerts: unknown key 'token'"),
        ("[[targets]]\nurl = 'https://a.example/'", "targets[0].name: is required"),
        ("[[targets]]\nname = 'A'", "targets[0].url: is required"),
        ("[[targets]]\nname = '!!!'\nurl = 'https://a.example/'", "must contain a letter"),
        ("[[targets]]\nname = 'A'\nurl = 'ftp://a.example/'", "targets[0].url: must be an http"),
        ("[[targets]]\nname = 'A'\nurl = 5", "targets[0].url: must be an http(s) URL"),
        ("[[targets]]\nname = 'A'\nurl = 'https:///nohost'", "targets[0].url: must be an http"),
        ("[[targets]]\nname = 'A'\nurl = 'https://a.example:0x/'", "targets[0].url: must be"),
        ("[[targets]]\nname = 'A'\nurl = 'https://a.example/ x'", "targets[0].url: must be"),
        ('[[targets]]\nname = "A"\nurl = "https://\\u00ff\\u00ff.example/"', "must be ASCII"),
        ("[[targets]]\nname = 'A'\nurl = 'https://a!b.example/'", "targets[0].url: must be"),
        (
            "[[targets]]\nname = 'A'\nurl = 'https://a.example/" + "a" * 2048 + "'",
            "targets[0].url: must be at most 2048 characters",
        ),
        ("[[targets]]\nname = 'A'\nurl = 'https://a.example/'\nmethod = 'POST'", "GET or HEAD"),
        (
            "[[targets]]\nname = 'A'\nurl = 'https://a.example/'\nmethod = 'HEAD'\n"
            "expect_text = 'ok'",
            "targets[0].expect_text: a HEAD response has no body",
        ),
        (
            "[[targets]]\nname = 'A'\nurl = 'https://a.example/'\nexpect_status = []",
            "targets[0].expect_status: must list 1 to 20 status codes",
        ),
        (
            "[[targets]]\nname = 'A'\nurl = 'https://a.example/'\nexpect_status = [99]",
            "targets[0].expect_status: codes must be between 100 and 599",
        ),
        (
            "[[targets]]\nname = 'A'\nurl = 'https://a.example/'\nexpect_status = ['200']",
            "targets[0].expect_status: codes must be between 100 and 599",
        ),
        (
            "[[targets]]\nname = 'A'\nurl = 'https://a.example/'\nexpect_status = 200",
            "targets[0].expect_status: must list 1 to 20 status codes",
        ),
        (
            "[[targets]]\nname = 'A'\nurl = 'https://a.example/'\nshow_url = 'yes'",
            "targets[0].show_url: must be true or false",
        ),
        (
            "[[targets]]\nname = 'A'\nurl = 'https://a.example/'\nexpect_text = ''",
            "targets[0].expect_text: must be 1 to 200 characters",
        ),
        (
            "[[targets]]\nname = 'A b'\nurl = 'https://a.example/'\n"
            "[[targets]]\nname = 'a-B'\nurl = 'https://b.example/'",
            "targets[1].name: 'a-B' has the same id (a-b) as another target",
        ),
    ],
)
def test_mistakes_are_reported_with_the_place_to_fix(text: str, message: str) -> None:
    with pytest.raises(ConfigError, match=re.escape(message)):
        load_config(text)


@pytest.mark.parametrize(
    "url",
    ["https://ops:p[a]ss@billing-private.example/", "https://[not-closed.example/"],
)
def test_odd_brackets_are_a_config_error_that_does_not_echo_the_host(url: str) -> None:
    with pytest.raises(ConfigError) as caught:
        load_config(f"[[targets]]\nname = 'A'\nurl = '{url}'")
    assert "billing-private" not in str(caught.value)
    assert "not-closed" not in str(caught.value)


def test_credentials_over_plain_http_are_refused() -> None:
    with pytest.raises(ConfigError, match="credentials need https"):
        load_config("[[targets]]\nname = 'A'\nurl = 'http://u:p@a.example/'")


def test_a_flap_threshold_below_4_is_refused() -> None:
    """With 2, a single blip (down then up) would already count as flapping."""
    with pytest.raises(ConfigError, match="flap_threshold"):
        load_config("[settings]\nflap_threshold = 3\n" + MINIMAL)


def test_the_number_of_targets_is_capped() -> None:
    text = "".join(
        f"[[targets]]\nname = 'T{i}'\nurl = 'https://t{i}.example/'\n"
        for i in range(MAX_TARGETS + 1)
    )
    with pytest.raises(ConfigError, match=f"at most {MAX_TARGETS} targets"):
        load_config(text)


def test_errors_never_echo_the_url_because_it_may_hold_a_secret() -> None:
    secret_url = "ftp://admin:s3cr3t-pass@intranet.example/?token=abc"
    with pytest.raises(ConfigError) as caught:
        load_config(f"[[targets]]\nname = 'A'\nurl = '{secret_url}'")
    text = str(caught.value)
    assert "s3cr3t" not in text
    assert "intranet" not in text
    assert "abc" not in text


def test_a_url_with_credentials_is_accepted_for_basic_auth() -> None:
    config = load_config("[[targets]]\nname = 'A'\nurl = 'https://u:p@a.example/'")
    assert config.targets[0].url == "https://u:p@a.example/"


def test_the_fragment_is_dropped_since_it_is_never_sent() -> None:
    config = load_config("[[targets]]\nname = 'A'\nurl = 'https://a.example/x#top'")
    assert config.targets[0].url == "https://a.example/x"
