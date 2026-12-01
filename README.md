# AuthzProbe

[![test](https://github.com/Wh1teHatUn1c0rn/AuthzProbe/actions/workflows/test.yml/badge.svg)](https://github.com/Wh1teHatUn1c0rn/AuthzProbe/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/Wh1teHatUn1c0rn/AuthzProbe)](https://github.com/Wh1teHatUn1c0rn/AuthzProbe/releases/latest)
[![python](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)](pyproject.toml)
[![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)
[![license](https://img.shields.io/github/license/Wh1teHatUn1c0rn/AuthzProbe)](LICENSE)

Finds broken authorization in REST APIs from their OpenAPI spec, using two ordinary user accounts.
One Python file, standard library only.

Only test APIs you own or are authorized to test.

![AuthzProbe finding BOLA, missing authentication, BFLA and mass assignment in the practice API](docs/demo.svg)

## Install

```bash
pipx install git+https://github.com/Wh1teHatUn1c0rn/AuthzProbe.git
authzprobe --version
```

For YAML specs, install with the extra: `pipx install "authzprobe[yaml] @ git+https://github.com/Wh1teHatUn1c0rn/AuthzProbe.git"`.
The wheel is also on the [latest release](https://github.com/Wh1teHatUn1c0rn/AuthzProbe/releases/latest), and `python3 authzprobe.py` works from a clone.

## What it checks

| Check | OWASP API Top 10 | How |
|---|---|---|
| **BOLA / IDOR** | API1 | requests user A's objects with user B's credentials |
| **Missing authentication** | API2 | calls operations the spec protects with no credentials |
| **Mass assignment** | API3 | sends read-only or privileged fields (`role`, `isAdmin`, `verified`, `balance`...) and reads the object back |
| **Broken function level authorization** | API5 | calls admin-looking operations (`/admin/`, `admin` tag, `x-admin`) as an ordinary user |

It learns whose objects are whose by itself:
1. It calls every list endpoint (a GET with no path parameters) as both users.
2. It collects the `id` and `...Id` values each user gets back. For example, `/orders` teaches it user A's order IDs, and an order's `userId` teaches it user A's own user ID.
3. It matches those IDs to path parameters such as `{orderId}`, `{order_id}` or `/orders/{id}`.

IDs that both users can see are dropped, so shared or public objects never count as BOLA. To supply IDs it cannot discover, use `--ids-a userId=17`.

Read-only by default. Mass assignment needs `--allow-writes`. It then only edits user A's own objects, and restores each original value afterwards.

## Usage

```bash
authzprobe --spec openapi.json --base-url https://api.example.com \
  --user-a "Authorization: Bearer <alice's token>" \
  --user-b "Authorization: Bearer <bob's token>"

# include mass assignment tests, show every decision, save JSON
authzprobe --spec openapi.yaml --base-url https://api.example.com \
  --user-a "Cookie: session=..." --user-b "Cookie: session=..." \
  --allow-writes -v -o findings.json
```

- **Spec formats:** JSON works out of the box; YAML specs need PyYAML (the `yaml` extra, or `pip install pyyaml`).
- **Exit code:** 1 when anything is found.

The demo image above is a real run against the bundled practice API, with `--allow-writes`.
Its two correctly protected endpoints, `/api/invoices/{invoiceId}` and `/api/admin/users`, are not flagged.

## Practice target

```bash
python3 demo/vulnerable_api.py      # http://127.0.0.1:8900, spec at /openapi.json
```

Users: `alice-token`, `bob-token` and `admin-token`. The flaws are listed at the top of `demo/vulnerable_api.py`. It binds to 127.0.0.1 only. Never expose it.

## Limits

- **GET-based checks only:** BOLA and missing-auth checks use GET operations, and writes other than the mass assignment test are never sent. DELETE is never called.
- **Response-based only:** it judges what the API returns. Business-logic flaws that need several steps are out of scope.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The suite unit-tests the ID matching and spec parsing. It then probes the demo API and asserts the exact set of findings, so a false positive fails the build just like a miss. GitHub Actions runs it on Python 3.10 to 3.14, then installs the built wheel in a clean virtual environment and probes the practice API with the `authzprobe` command.

## Verifying a download

Release files are built by GitHub Actions, which signs a record of how each one was built.
To check that a file you downloaded came from this repository's CI, use the GitHub CLI:

```bash
gh attestation verify authzprobe-1.0.0-py3-none-any.whl --repo Wh1teHatUn1c0rn/AuthzProbe
```

## License

MIT, see [LICENSE](LICENSE).
