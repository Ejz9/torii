# Biscuit Tokens & Datalog RBAC

Torii uses [Biscuit tokens](https://www.biscuitsec.org/) to enforce tunnel and user identities.

---

## 1. Why Biscuit & Backend for Frontend

Biscuit tokens are stateless allowing verification without a central store or provider. This allows strict capability enforcement with low latency lightweight evaluation.

Torii implements a [backend for frontend](https://auth0.com/blog/the-backend-for-frontend-pattern-bff/) architecture to safely enforce and protect user identities. User [JWTs](https://www.rfc-editor.org/info/rfc7519/) are never disclosed to the browser by Torii. Instead a Biscuit token containing minimal user information is injected as an **HttpOnly; Secure; SameSite=Lax** cookie.

> [!NOTE]
> When an unauthenticated visitor loads a page, background [subresource requests](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Dest) (scripts, stylesheets, images) return **401 Unauthorized** instead of breaking browser rendering with an HTML login redirect. Add public paths under `allowed_asset_paths` in a route's configuration so all assets load without requiring a cookie.

## 2. OIDC Login Lifecycle

1. Unauthenticated requests to protected routes are always redirected to the auth provider defined in the environment secrets.
2. Once a user completes OIDC authentication Torii requests a JWT from the auth provider. This is then parsed and the minimum user information injected as a Biscuit token.
3. The user is then redirected back to the protected route they were previously attempting to access. Torii or Shinshi validates the Biscuit token against an internal keypair allowing traffic if the token is not expired.
4. Upon token expiration the user is again redirected to complete the authentication process again.

> [!IMPORTANT]
> Token lifetimes should be short to minimize unsynced capability. Torii does not update the Biscuit token saved in the browser until it expires.

## 3. Datalog Policy Enforcement

All routes with `public_bypass=true` set in the configuration or when no OIDC provider is defined bypass authentication and RBAC.

> [!WARNING]
> The auth component is only functional if an OIDC provider is supplied.

Protected routes are evaluated against the `allowed_groups` specified in their configuration. If a user is not permitted they are returned a 403 Forbidden. If they are allowed to access a route their name is automatically injected in the `X-Forwarded-User` header for the upstream.

> [!TIP]
> By default, a protected route with no allowed groups defined allows anyone. RBAC is only enforced if specified.
