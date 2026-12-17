# SCIM 2.0 provisioning

Use SCIM to push user lifecycle updates to Nexterm from an identity provider. Configure [OIDC](/oidc) separately for sign-in. SCIM does not authenticate end users.

## Enable it

SCIM is off unless a dedicated token is configured. Set these on the **Nexterm server**, not the engine:

| Setting | Example |
| --- | --- |
| `SCIM_TOKEN` | Generate a dedicated token with `openssl rand -hex 32`. Put it in an environment file readable only by the service administrator, or use the existing `/run/secrets/scim_token` mechanism. |
| `SCIM_BASE_URL` | `https://nexterm.example.com/api/scim/v2` |
| `SCIM_OIDC_ISSUER` | `https://idp.example.com/application/o/nexterm/` (use the exact `issuer` in OIDC discovery, including any trailing slash) |

Restart Nexterm. In Authentik, add a **SCIM Provider** as a backchannel provider for the Nexterm OIDC application. Give it the SCIM base URL and use the static bearer token. Use the normal SCIM mappings, restrict provisioning to your Nexterm users, and ensure the SCIM `userName` matches the Nexterm OIDC username claim exactly. Test with one non-admin user first. Use a single provisioning source for this endpoint.

- New users provisioned through SCIM can link on first sign-in through the configured OIDC issuer. Subsequent sign-ins use the OIDC subject, so renaming a user does not unbind their account. SCIM owns the names of provisioned accounts.
- SCIM does not adopt existing Nexterm accounts by username or email. A collision returns HTTP 409; use a different username or leave the pre-existing account out of provisioning. Keep a separate local administrator for recovery. SCIM does not disable OIDC just-in-time creation for unmanaged users; use an Authentik application policy or Nexterm OIDC Required Group to limit who may sign in.
- Setting `active: false` disables the account, revokes its sessions and API keys, and closes active connections owned by that account. SCIM DELETE removes the user from the SCIM directory and disables sign-in without deleting Nexterm data. Reprovisioning with the same stable `externalId` restores the account; old sessions and keys do not return.
- SCIM Groups and their members are stored for directory synchronization, but **do not grant Nexterm permissions or create organizations**. Use [OIDC group mapping](/oidc#group-sync) for access and role assignments.
- Supported: discovery, Users and Groups CRUD, pagination, equality filters on resource name, ID, or external ID, and the PATCH operations used for deactivation and group membership. Not supported: Bulk, arbitrary filters, nested groups, password provisioning, sorting, or ETags.
