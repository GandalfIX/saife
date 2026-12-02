# The session's web capability

The session has an HTTP gateway. It relays a request to a real service on your
behalf, with the credential attached outside the sandbox. The credential is never
in this session, so you cannot read it, print it or copy it.

## Address a service

A **route** is a name the operator declared. It is the first path segment:

```
http://web.sandbox.invalid/<route>/<path on the real service>
```

Example, for a route named `jira`:

```bash
curl -sS "http://web.sandbox.invalid/jira/rest/api/3/issue/ABC-1"
```

The real host (`https://acme.atlassian.net`) is not reachable from here, by
design. Use the `web.sandbox.invalid` address instead. Any tool that accepts a
base URL works: set it to `http://web.sandbox.invalid/jira`.

## Rules

- Plain HTTP only. HTTPS to the real service is this gateway's job, not yours.
- The credential belongs to the route. Do not send your own `Authorization`
  header: it is replaced.
- Some paths are blocked on purpose. A `403 path_not_allowed` means the operator
  did not allow that path; it is not a bug and there is no workaround here.
- A `404 route_unknown` means the session was started without that route. Check
  `GET http://web.sandbox.invalid/routes` for the routes this session has.
- A `503 route_secret_missing` means the route exists but its credential is not
  stored. Only the operator can fix that.

## What you get, and what you do not

You get exactly the authority of the credential behind the route. If that token
can read a project, you can read it. If it cannot, you cannot. The sandbox does
not widen it, and it cannot narrow it either.
