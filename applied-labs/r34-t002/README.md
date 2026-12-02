# R34-T002: Explicit access-policy evaluation (boundary cases)

This is a small local Python example for [2.3 IAM capabilities.md](../../2.3%20IAM%20capabilities.md) covering role/action/resource policy evaluation with default deny and deny overriding allow.

Simulation note: `example.py` is a deterministic local simulation built only with Python's standard library. It evaluates exact string tuples against an in-memory policy matrix. It does not call any cloud IAM engine, Active Directory / LDAP server, or trained model.

## How it connects to the lesson and where its simplifications stop

In [2.3 IAM capabilities.md](../../2.3%20IAM%20capabilities.md), directory services perform **user authorization** ("determine the level of access each user has based on their role, group membership, and other attributes") and **Role-Based Access Control (RBAC)** assigns permissions to predefined roles.

This lab isolates the **policy evaluation boundary** after identity is already resolved:
- **Valid allow**: `reader` can `read` `public` because an explicit `allow` rule exists and no `deny` rule matches.
- **Default-deny boundary**: `reader` cannot `write` `public` because ungranted `(role, action, resource)` tuples fail closed (`DEFAULT_DENY`).
- **Conflict precedence boundary**: `editor` requesting `read` on `restricted` matches both an `allow` rule and an explicit `deny` rule; explicit `deny` overrides matching `allow` (`EXPLICIT_DENY_OVERRIDES_ALLOW`).
- **Invalid / malformed boundaries**: an unknown role (`guest`) and a malformed empty role (`""`) both fail closed with `DENY`.

Where the simplifications stop:
- No authentication, MFA, SSO, biometrics, PAM elevation, or IGA lifecycle checks from `2.3` are simulated.
- No directory lookup maps users or groups to roles; requests pass a raw `role` string directly.
- Matching uses exact case-sensitive string equality with no wildcards, role hierarchy, resource inheritance, or adaptive context (time, device, location).

## Policy matrix and fixture

Built-in `DEFAULT_POLICY_MATRIX`:

| `rule_id` | `role` | `action` | `resource` | `effect` |
| --- | --- | --- | --- | --- |
| `allow-reader-read-public` | `reader` | `read` | `public` | `allow` |
| `allow-editor-read-public` | `editor` | `read` | `public` | `allow` |
| `allow-editor-write-public` | `editor` | `write` | `public` | `allow` |
| `allow-editor-read-restricted` | `editor` | `read` | `restricted` | `allow` |
| `deny-editor-read-restricted` | `editor` | `read` | `restricted` | `deny` |

Built-in 5-case fixture (`DEFAULT_REQUESTS`):

| `case_id` | `category` | Input `(role, action, resource)` | Expected `decision` | `reason_code` | Exact boundary decision |
| --- | --- | --- | --- | --- | --- |
| `valid-reader-read-public` | `valid` | `("reader", "read", "public")` | `ALLOW` | `EXPLICIT_ALLOW` | Matches `allow-reader-read-public` and 0 deny rules. |
| `boundary-reader-write-public` | `boundary` | `("reader", "write", "public")` | `DENY` | `DEFAULT_DENY` | Known role `reader` has no allow for `write`; fails closed. |
| `boundary-explicit-deny-overrides-allow` | `boundary` | `("editor", "read", "restricted")` | `DENY` | `EXPLICIT_DENY_OVERRIDES_ALLOW` | Matches both allow and deny; explicit deny wins. |
| `invalid-unknown-role` | `invalid` | `("guest", "read", "public")` | `DENY` | `UNKNOWN_ROLE_DENIED` | Role `guest` is not in known roles `["editor", "reader"]`. |
| `invalid-empty-role` | `invalid` | `("", "read", "public")` | `DENY` | `INVALID_REQUEST` | Empty `role` fails input validation and fails closed. |

## Running it

Prerequisites: Python 3 (`python3`, standard library only) and a local checkout. No extra packages, API keys, GPU, or hardware are required.

Run the built-in fixture and verify expected verdicts from the repo root:

```bash
python3 ./applied-labs/r34-t002/example.py --check-expected
```

Exit non-zero if any request evaluates to `DENY` (exits `1` on the mixed 5-case fixture):

```bash
python3 ./applied-labs/r34-t002/example.py --require-allow
```

Run the test suite:

```bash
python3 -m unittest discover -s ./applied-labs/r34-t002 -p "test_*.py"
```

## Expected output

Running `python3 ./applied-labs/r34-t002/example.py --check-expected` exits `0` and prints JSON with `summary`:

```json
{
  "total": 5,
  "allowed": 1,
  "denied": 4,
  "expected_checked": 5,
  "expected_mismatches": 0
}
```

The five decisions in order are `ALLOW` (`valid-reader-read-public`), `DENY` (`boundary-reader-write-public`), `DENY` (`boundary-explicit-deny-overrides-allow`), `DENY` (`invalid-unknown-role`), and `DENY` (`invalid-empty-role`).
