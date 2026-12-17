# SCIM 2.0 provisioning

Use SCIM to push user lifecycle updates to Nexterm from an identity provider. Configure [OIDC](/oidc) separately for sign-in. SCIM does not authenticate end users.

## Enable it

Managing SCIM settings, including token rotation, requires a direct session for a manually assigned Nexterm administrator. Delegated authentication settings access does not include SCIM provisioning.

1. Finish Nexterm's initial administrator setup. In **Settings → Authentication**, configure an external OIDC provider and turn on **Require SCIM provisioning** in its advanced settings before allowing users to sign in. Enable the provider, then open **SCIM provisioning**.
2. Select the OIDC provider and enter the SCIM endpoint, for example `https://nexterm.example.com/api/scim/v2`. Generate a dedicated token or enter one from your secret manager. Copy the token before saving; Nexterm stores only its hash and cannot display it again.
3. Enable provisioning and save. Changes apply immediately. Turning provisioning off closes the SCIM endpoint without disabling existing users, changing their sign-in policy, or deleting data. The selected issuer is fixed once saved to preserve the account links. Replacing the bearer token invalidates the old one.
4. In Authentik, attach a **SCIM Provider** as a backchannel provider for the Nexterm OIDC application. Give it the endpoint URL and the static bearer token. Keep Authentik's default SCIM `externalId` and OIDC **Based on the User's hashed ID** subject mode; both use the same stable ID. Restrict application access and SCIM group filters separately, leave discovery off, and test with one new non-admin user first. Use a single provisioning source for this endpoint.

Until you save in the UI, existing installations can still use `SCIM_TOKEN`, `SCIM_BASE_URL` and `SCIM_OIDC_ISSUER` from the server environment. Use the exact issuer from OIDC discovery, including any trailing slash. Saving imports the configuration into the database (including a hash of the current token unless you replace it), which then takes precedence even when disabled. You can then remove the legacy environment values.

- Provisioned users sign in when the configured issuer's OIDC subject exactly matches their SCIM `externalId`. Usernames and email addresses are not used to link managed accounts; renaming a user does not unbind their account. Users provisioned without `externalId` cannot sign in until one is set.
- **Require SCIM provisioning** blocks creation of new accounts at OIDC sign-in, even before SCIM is configured. Existing OIDC links and explicitly approved links to existing accounts still work. An issuer selected for SCIM always blocks self-registration.
- On the next provisioning attempt, an existing account is adopted only if it already has an OIDC link to the exact configured issuer and its OIDC subject exactly matches the SCIM `externalId`. Adoption keeps the same Nexterm account, permissions, and saved connections. Matching by username or email alone is never enough, and a conflicting username is rejected. **Settings → Users** marks managed accounts with a SCIM badge. Keep a separate, unlinked local recovery administrator outside provisioning; the directory can suspend adopted accounts.
- Setting `active: false` disables the account, revokes its sessions and API keys, and closes active connections owned by that account. SCIM DELETE removes the user from the SCIM directory and disables sign-in without deleting Nexterm data. Reprovisioning with the same stable `externalId` restores the account; old sessions and keys do not return.
- SCIM Groups do not grant rights unless explicitly mapped. User profile fields such as `roles` never grant permissions. Use [OIDC group mapping](/oidc#group-sync) for organization membership.
- SCIMMY handles schema validation and discovery metadata, filter parsing, and PATCH. Users and Groups support CRUD, pagination, and equality filters on resource name, ID, or external ID (including bounded and/or combinations). PATCH supports standard attributes, the Enterprise User extension, filtered multivalued paths, and group membership. Bulk, other list filter operators, nested groups, password provisioning, sorting, attribute projections, and ETags are not supported.

## Map directory groups to permissions

1. In Authentik, add the source group (for example `nexterm-admins`) to **Nexterm SCIM → Group filters**, and make sure its intended members are also in the Nexterm application's user scope. Run the provider's sync.
2. With a session for a manually assigned Nexterm administrator, go to **Settings → Authentication → SCIM provisioning → Group mappings**. Save the provisioning settings first if they still come from the environment.
3. Select the synced group and an existing Nexterm permission group, then add and save the mapping. A group can map to multiple permission groups. Nothing is mapped automatically by name.

Membership grants take effect after the mapping or SCIM membership update is saved, without a new sign-in. Open clients refresh their permission display in the background without extending the session’s idle timeout. Removing a member or deleting a mapping withdraws only that grant. Manual memberships and grants from other mappings remain. Renaming a group keeps its mapping; deleting and recreating it does not. Pausing SCIM stops incoming updates and leaves the last synced grants in place until the mapping is removed or synchronization resumes. Permission changes apply to subsequent authorization checks; they do not terminate already-open remote connections.

> [!WARNING]
> Mapping **Administrator** gives its members full administrative authority. Use a tightly controlled directory group and keep a separate, unlinked local recovery administrator. Only map privileged groups you trust to administer Nexterm.
