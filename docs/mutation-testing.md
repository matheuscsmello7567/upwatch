# Mutation testing (manual)

A test that has never failed proves nothing. `uv run python scripts/mutation.py` applies each mutation below to one file, runs the whole suite with coverage off (so only a failing assertion counts as a kill), then restores the file and checks it by SHA-256 before the next one.

Each mutation is a bug someone could plausibly write: a security check deleted, a limit loosened, a default made unsafe.

## Run of 2026-12-14

38 of 38 mutations killed

| # | Mutation | File | Killed by (first failing test) |
| --- | --- | --- | --- |
| M1 | multicast counted as public | `src/upwatch/net/addresses.py` | test_addresses.py::test_local_private_and_metadata_addresses_are_blocked[224.0.0.1-multicast] |
| M2 | metadata opened by any allowed range | `src/upwatch/net/addresses.py` | test_addresses.py::test_opening_link_local_does_not_open_the_metadata_service |
| M3 | IPv4-mapped IPv6 not unwrapped | `src/upwatch/net/addresses.py` | test_addresses.py::test_an_ipv4_mapped_address_follows_the_ipv4_allow_list |
| M4 | 6to4 / Teredo / NAT64 not unwrapped | `src/upwatch/net/addresses.py` | test_addresses.py::test_local_private_and_metadata_addresses_are_blocked[64:ff9b::7f00:1-NAT64 |
| M5 | only the first DNS answer checked (rebinding door) | `src/upwatch/net/client.py` | test_client.py::test_refuses_when_any_resolved_address_is_private |
| M6 | address policy skipped | `src/upwatch/net/client.py` | test_client.py::test_refuses_a_name_that_resolves_to_loopback_by_default |
| M7 | connects to the name, not the checked address (no DNS pinning) | `src/upwatch/net/client.py` | test_client.py::test_gets_a_page_through_the_pinned_address_with_the_real_host_header |
| M8 | https -> http redirect allowed | `src/upwatch/net/client.py` | test_client.py::test_https_to_http_redirect_is_refused |
| M9 | credentials allowed inside a redirect | `src/upwatch/net/client.py` | test_client.py::test_a_redirect_to_something_odd_is_refused[http://user:pw@status.test/] |
| M10 | basic auth sent to every origin | `src/upwatch/net/client.py` | test_client.py::test_basic_auth_from_the_url_goes_to_the_same_origin_only |
| M11 | one redirect more than the limit | `src/upwatch/net/client.py` | test_client.py::test_too_many_redirects_is_an_error |
| M12 | declared Content-Length not checked | `src/upwatch/net/client.py` | test_client.py::test_a_declared_huge_body_is_refused_without_reading_it |
| M13 | undeclared body read past the limit | `src/upwatch/net/client.py` | test_client.py::test_an_undeclared_huge_body_stops_at_the_limit |
| M14 | TLS verification may be turned off | `src/upwatch/net/client.py` | test_client.py::test_tls_verification_cannot_be_turned_off[_no_hostname_check] |
| M15 | no watchdog: one socket timeout per read (slow drip wins) | `src/upwatch/net/client.py` | test_client.py::test_a_slow_drip_cannot_stretch_the_deadline |
| M16 | answer trusted after the deadline passed | `src/upwatch/net/client.py` | test_client.py::test_an_answer_that_arrives_after_the_watchdog_fired_is_not_trusted |
| M17 | DNS lookup without a deadline | `src/upwatch/net/resolver.py` | test_resolver.py::test_a_slow_lookup_times_out_on_time |
| M18 | no hysteresis: one failure is an outage | `src/upwatch/policy.py` | test_demo.py::test_the_demo_shows_an_outage_a_timeout_and_a_flapping_service |
| M19 | no deduplication: DOWN sent every run | `src/upwatch/policy.py` | test_demo.py::test_the_demo_shows_an_outage_a_timeout_and_a_flapping_service |
| M20 | flapping does not mute up/down alerts | `src/upwatch/policy.py` | test_demo.py::test_the_demo_shows_an_outage_a_timeout_and_a_flapping_service |
| M21 | flapping never ends | `src/upwatch/policy.py` | test_demo.py::test_the_demo_shows_an_outage_a_timeout_and_a_flapping_service |
| M22 | no 'back up' alert after an outage | `src/upwatch/policy.py` | test_demo.py::test_the_demo_shows_an_outage_a_timeout_and_a_flapping_service |
| M23 | alert dropped when sending fails | `src/upwatch/service.py` | test_service.py::test_a_failed_send_keeps_the_alert_for_the_next_run_in_order |
| M24 | history grows without bound | `src/upwatch/service.py` | test_service.py::test_history_keeps_only_the_configured_number_of_checks |
| M25 | unknown config keys accepted | `src/upwatch/config.py` | test_config.py::test_mistakes_are_reported_with_the_place_to_fix[surprise |
| M26 | config error repeats the URL (may hold a password) | `src/upwatch/config.py` | test_config.py::test_errors_never_echo_the_url_because_it_may_hold_a_secret |
| M27 | password kept in the shown URL | `src/upwatch/redact.py` | test_redact.py::test_shows_the_url_without_credentials_query_values_or_fragment[https://user:hunter2@example.com/-https://example.com/] |
| M28 | query values shown | `src/upwatch/redact.py` | test_redact.py::test_shows_the_url_without_credentials_query_values_or_fragment[https://example.com/h?token=abc123&v=2-https://example.com/h?token=***&v=***] |
| M29 | raw URL on the page when show_url is on | `src/upwatch/view.py` | test_view.py::test_the_url_is_shown_only_when_asked_and_always_redacted |
| M30 | target name not escaped (XSS) | `src/upwatch/render.py` | test_render.py::test_text_from_the_config_is_escaped |
| M31 | page without Content-Security-Policy | `src/upwatch/render.py` | test_render.py::test_output_matches_the_golden_file_byte_for_byte[renderer0-index.html] |
| M32 | workflow-command prefix dropped from log lines | `src/upwatch/cli.py` | test_cli.py::test_a_run_checks_alerts_saves_and_writes_the_site |
| M33 | Telegram error message carries the token URL | `src/upwatch/notifiers.py` | test_notifiers.py::test_telegram_refusing_the_message_is_an_error_that_hides_the_token |
| M34 | alert channel follows redirects | `src/upwatch/notifiers.py` | test_notifiers.py::test_telegram_posts_json_to_the_bot_api_without_following_redirects |
| M35 | plain-http ntfy topic accepted | `src/upwatch/notifiers.py` | test_notifiers.py::test_missing_or_odd_secrets_are_named_but_never_echoed[ntfy-env6-NTFY_TOPIC_URL |
| M36 | expected text ignored | `src/upwatch/checker.py` | test_checker.py::test_the_expected_text_must_be_in_the_body |
| M37 | failures not retried | `src/upwatch/checker.py` | test_checker.py::test_a_failure_is_retried_after_the_delay |
| M38 | state file loaded leniently (unknown status accepted) | `src/upwatch/store.py` | test_store.py::test_a_damaged_file_is_refused_as_a_whole[<lambda>7] |
