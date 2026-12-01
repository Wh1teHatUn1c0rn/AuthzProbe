# AuthzProbe

Finds broken authorization in REST APIs from their OpenAPI spec, using two ordinary user accounts.
One Python file, standard library only.

Only test APIs you own or are authorized to test.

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
python3 authzprobe.py --spec openapi.json --base-url https://api.example.com \
  --user-a "Authorization: Bearer <alice's token>" \
  --user-b "Authorization: Bearer <bob's token>"

# include mass assignment tests, show every decision, save JSON
python3 authzprobe.py --spec openapi.yaml --base-url https://api.example.com \
  --user-a "Cookie: session=..." --user-b "Cookie: session=..." \
  --allow-writes -v -o findings.json
```

- **Spec formats:** JSON works out of the box; YAML specs need `pip install pyyaml`.
- **Exit code:** 1 when anything is found.

Example against the bundled demo:

```text
[*] Target http://127.0.0.1:8900
[*] 12 operations in the spec
[*] Learned IDs for user A: {'order': ['101', '102'], 'user': ['1'], 'invoice': ['301'], 'report': ['501'], ...}
[*] Learned IDs for user B: {'order': ['201'], 'user': ['2'], 'invoice': ['401'], 'report': ['601'], ...}
  [  HIGH] BOLA / IDOR: GET /api/users/{userId} - user B can read an object that belongs to user A
  [  HIGH] mass assignment: PATCH /api/users/{userId} - user A set 'role' to 'admin', a field the API should not accept
  [  HIGH] BOLA / IDOR: GET /api/orders/{orderId} - user B can read an object that belongs to user A
  [  HIGH] missing authentication: GET /api/reports/{reportId} - answers without any credentials although the spec requires authentication
  [  HIGH] BOLA / IDOR: GET /api/reports/{reportId} - user B can read an object that belongs to user A
  [  HIGH] broken function level authorization: GET /api/admin/stats - an admin-looking operation answers to an ordinary user
[*] 40 requests, 6 finding(s)
```

The demo's two correctly protected endpoints, `/api/invoices/{invoiceId}` and `/api/admin/users`, are not flagged.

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

The suite unit-tests the ID matching and spec parsing. It then probes the demo API and asserts the exact set of findings, so a false positive fails the build just like a miss. GitHub Actions runs it on Python 3.10 to 3.14.

## License

MIT, see [LICENSE](LICENSE).
