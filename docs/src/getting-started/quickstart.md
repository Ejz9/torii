# Quickstart

## Adding a Route

The following is an example for creating your first route and accessing it. The external domain is `torii.ztree.dev` and the local application is an mdBook server running on `127.0.0.1:3000`. Further information can be found in the [routes](../configuration/routes.md) docs.

1. Ensure `/etc/torii/.env` has your NIC, and ACME DNS credentials or custom certificates.
2. Add a route to `/etc/torii/config.toml`:

    ```toml
    [routes."torii.ztree.dev"]
    upstream="http://127.0.0.1:3000"
    public_bypass=true
    ```

3. Hot-reload and test:

    ```bash
    sudo torii reload
    curl -I https://torii.ztree.dev
    ```

## Deploying Shinshi

The following is an example for creating a token and deploying a sidecar. The external domain is `app.ztree.dev` and the local application is a game server panel running on `127.0.0.1:8080`. Further information can be found in the [sidecar](../configuration/sidecars.md) docs.

1. Create a token with Torii:

    ```bash
    sudo torii tunnel -n homelab
    ```

2. Deploy Shinshi on the backend with the token:

    - **Install with Token:**

        ```bash
        curl -fsSL https://raw.githubusercontent.com/Ejz9/torii/main/install/install.sh | sudo bash -s -- shinshi --token <TOKEN>
        ```

    - **Start with Token:**

        ```bash
        shinshi start --token <TOKEN>
        ```

3. Add a route to Torii for the sidecar:

    ```toml
    [sidecars."homelab".routes."app.ztree.dev"]
    upstream="http://127.0.0.1:8080"
    tls_cert_path="./cert.pem" # optional if using ACME
    tls_key_path="./key.pem" # optional if using ACME
    public_bypass=true
    ```

4. Hot-reload and test:

    ```bash
    sudo torii reload
    curl -I https://app.ztree.dev
    ```

## Checking Bans

The following is an example to print the current manual and dynamic IPv4 and IPv6 bans. Further information can be found in the [security](../security/README.md) docs.

```bash
sudo torii bans -l
```
