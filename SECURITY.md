# Security policy

## Reporting a vulnerability

Please report security issues through
[private vulnerability reporting](https://github.com/Wh1teHatUn1c0rn/AuthzProbe/security/advisories/new)
rather than a public issue, and allow time for a fix before discussing it in the open.

Include the version (`authzprobe --version`), what you ran, and what happened.

## What counts

- A crafted OpenAPI spec or API response that makes AuthzProbe run code, write a file other than its `-o` output, or hang.
- Any write request sent without `--allow-writes`, or any DELETE request at all.
- A mass assignment test that changes an object that is not user A's own, or leaves a changed value unrestored.
- The credentials given with `--user-a` or `--user-b` appearing in the terminal or the output file.
- TLS certificate verification switched off without `--insecure`.

## What does not

- `demo/vulnerable_api.py` is a deliberately vulnerable practice API. It binds to 127.0.0.1 and exists to be attacked.
- Reading another user's objects is how AuthzProbe proves BOLA; that is the test, not a flaw.

Only use this on systems you own or are authorized to test.

## Supported versions

The latest release is supported. Fixes go to `main` and into the next release; older versions are not patched.
