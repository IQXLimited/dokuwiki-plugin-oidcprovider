# OpenID Connect conformance results, December 2026

The provider was run through the [OpenID Foundation conformance suite](https://www.certification.openid.net/)
(**Basic OP** profile) on 7 December 2026. **No module failed.**

This is a self-run test, not an OpenID Foundation certification. As the suite says, its results
are not by themselves proof that a deployment is conformant or meets the requirements for
certification.

| | |
|---|---|
| Test plan | `oidcc-basic-certification-test-plan`, suite version 5.3.5 |
| Variant | `server_metadata=discovery`, `client_registration=static_client`; `client_secret_basic` (one module `client_secret_post`) |
| Plan ID | `NvUSWnrHWHhaQ` (started 2026-12-07 18:40 UTC) |
| System under test | a throwaway DokuWiki "Mort" install with this plugin, branch `security-fixes` at `030d744` (merged into `main` as `4f66229`) |
| Result | **22 passed, 5 warnings, 4 review, 4 skipped, 0 failed** (35 modules) |

## Not passed outright, and why

| Result | Modules | Reason |
|---|---|---|
| Warning | `oidcc-scope-profile` | OIDCC 5.4: UserInfo doesn't return every standard `profile` claim. DokuWiki only has a name, username and (optionally) a picture; there is no `given_name`, `family_name`, `locale`, `updated_at` and so on. |
| Warning | `oidcc-scope-email`, `oidcc-alternate-happy-flow` | OIDCC 5.4: the ID token includes `email` when the `email` scope is asked for. The spec expects scope claims from UserInfo when an access token is issued, so the suite didn't expect it in the ID token. Kept on purpose: several apps (BookStack among them) read the email from the ID token. |
| Warning | `oidcc-ensure-request-with-acr-values-succeeds` | OIDCC 3.1.2.1 / 15.1: when `acr_values` is sent the provider SHOULD return an `acr` claim. Authentication context classes aren't supported. |
| Warning | `oidcc-claims-essential` | OIDCC 5.5: the `claims` request parameter isn't supported, so asking for `name` that way (with only the `openid` scope) doesn't return it. |
| Review | `oidcc-prompt-login`, `oidcc-max-age-1` | OIDCC 3.1.2.1: the provider must ask the person to log in again; this needs a screenshot checked by a person. It shows the "Sign in again?" page, then the wiki login. The automated parts (a later `auth_time` in the second ID token) passed. |
| Review | `oidcc-ensure-registered-redirect-uri`, `oidcc-ensure-request-object-with-redirect-uri` | RFC 6749 3.1.2: an unregistered redirect URI must get an error page on the provider, not a redirect; this needs a screenshot checked by a person. The provider shows its "Sign-in request not valid" page. |
| Skipped | `oidcc-scope-address`, `oidcc-scope-phone`, `oidcc-scope-all` | `address` and `phone` aren't in `scopes_supported` (DokuWiki has no such data). |
| Skipped | `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` | Request objects aren't supported and are refused with `request_not_supported`, which the specification allows. |

## Every module

| # | Module | Result | Log ID |
|---|---|---|---|
| 1 | oidcc-server | PASSED | yPuOmhysn1t0Hmy |
| 2 | oidcc-response-type-missing | PASSED | UPgLkgLqFt92nZW |
| 3 | oidcc-userinfo-get | PASSED | iYuyuAa8c6w0M9k |
| 4 | oidcc-userinfo-post-header | PASSED | nQM99IrTuJwMBxC |
| 5 | oidcc-userinfo-post-body | PASSED | crWnhhAwDman73a |
| 6 | oidcc-ensure-request-without-nonce-succeeds-for-code-flow | PASSED | OU85NEQWbKo8KPF |
| 7 | oidcc-scope-profile | WARNING | 6j7VNJjdCFBkF3F |
| 8 | oidcc-scope-email | WARNING | oPG08RenKmgDzUb |
| 9 | oidcc-scope-address | SKIPPED | vJR1AI3B99s8qB6 |
| 10 | oidcc-scope-phone | SKIPPED | v224T0Kqcqy8N6G |
| 11 | oidcc-scope-all | SKIPPED | QrYA2ApoXnBDgJd |
| 12 | oidcc-alternate-happy-flow | WARNING | pdZFAyU9lA1EYkE |
| 13 | oidcc-display-page | PASSED | auapG1KJKGZ7UZr |
| 14 | oidcc-display-popup | PASSED | XHD63CepMrB1q1N |
| 15 | oidcc-prompt-login | REVIEW | qeQ5r1740ilEEBA |
| 16 | oidcc-prompt-none-not-logged-in | PASSED | rGmKM3vkKZAEgv3 |
| 17 | oidcc-prompt-none-logged-in | PASSED | myClDowk1eqPzzL |
| 18 | oidcc-max-age-1 | REVIEW | gHS4nUu49bZ2IDE |
| 19 | oidcc-max-age-10000 | PASSED | fupdN5i8EgR1WXI |
| 20 | oidcc-ensure-request-with-unknown-parameter-succeeds | PASSED | IbMmnPaJNe5cLsU |
| 21 | oidcc-id-token-hint | PASSED | tExlJY4XS0wQWf4 |
| 22 | oidcc-login-hint | PASSED | fiyYFhlym5UU1v5 |
| 23 | oidcc-ui-locales | PASSED | 0BdFad6ECmjxPGI |
| 24 | oidcc-claims-locales | PASSED | ClD3etYRq61AdSj |
| 25 | oidcc-ensure-request-with-acr-values-succeeds | WARNING | xBLL6bxsfCEMGSA |
| 26 | oidcc-codereuse | PASSED | CHPdKwMXdKlcBiF |
| 27 | oidcc-codereuse-30seconds | PASSED | AoQ372K1pQVkk2W |
| 28 | oidcc-ensure-registered-redirect-uri | REVIEW | 37eNd63SjgwVleN |
| 29 | oidcc-ensure-post-request-succeeds | PASSED | p30NSXMSpODqbcM |
| 30 | oidcc-server-client-secret-post | PASSED | pund6RYXhsRvyHF |
| 31 | oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported | SKIPPED | iTOk2b4Rbm1NSa9 |
| 32 | oidcc-claims-essential | WARNING | rCDuuyTNql23JLT |
| 33 | oidcc-ensure-request-object-with-redirect-uri | REVIEW | K4yl8zWWNp9kKKc |
| 34 | oidcc-refresh-token | PASSED | n2MG6RfAoRFkdf8 |
| 35 | oidcc-ensure-request-with-valid-pkce-succeeds | PASSED | lQ1eDEF62Qh9pYC |

The full logs are kept in the test suite account. They aren't published here because they
contain the test install's client secrets and tokens (the test install no longer exists).

## Security review

Before this run the plugin had an AI-assisted security review in three passes: a code review,
live attack testing against the same throwaway install, and a re-test after the fixes. Every
finding was fixed and confirmed fixed on the live test copy. See the commit history around
`97e1659` to `4f66229` for the changes.
