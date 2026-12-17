const { Router } = require("express");
const { route } = require("../utils/route");
const { objectList, acceptFingerprintValidation } = require("../validations/common");
const { authenticate } = require("../middlewares/auth");
const { requirePermission } = require("../middlewares/permission");
const { Permission } = require("../permissions/registry");
const oidc = require("../controllers/oidc");
const ldap = require("../controllers/ldap");
const { oidcProviderValidation, oidcProviderUpdateValidation } = require("../validations/oidc");
const { ldapProviderValidation, ldapProviderUpdateValidation } = require("../validations/ldap");

const Joi = require("joi");
const { getSessionSettings, updateSessionSettings } = require("../utils/loginSession");

const app = Router();

const sessionSettingsValidation = Joi.object({
    idleTimeoutDays: Joi.number().integer().min(0).max(3650),
    maxLifetimeDays: Joi.number().integer().min(0).max(3650),
}).min(1);

app.get("/sessions/settings", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "Get session limits",
    description: "Returns after how many idle days and after how many days in total a login session ends. 0 means never.",
    tag: "Auth providers",
}), async (req, res) => {
    res.json(await getSessionSettings());
});

app.patch("/sessions/settings", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "Update session limits",
    description: "Updates after how many idle days and after how many days in total a login session ends. 0 means never.",
    tag: "Auth providers",
    body: sessionSettingsValidation,
}), async (req, res) => {
    res.json(await updateSessionSettings(req.body));
});

const scimSettings = require("../controllers/scimSettings");
const scimGroupMappings = require("../controllers/scimGroupMappings");
const { isAccountAdmin } = require("../utils/permission");
const { tokenPattern } = require("../utils/scimConfig");
const { isDemoMode } = require("../utils/demoMode");

const scimAdmin = [
    authenticate,
    requirePermission(Permission.SETTINGS_AUTH_PROVIDERS),
    (_req, res, next) => {
        res.set("Cache-Control", "no-store");
        if (isDemoMode()) return res.status(403).json({ code: 403, message: "SCIM settings are unavailable in demo mode." });
        next();
    },
];

app.get("/scim/settings", ...scimAdmin, route({
    summary: "Get inbound SCIM settings",
    description: "Returns the provisioning configuration without the bearer token.",
    tag: "Auth providers",
}), async (_req, res) => res.json(scimSettings.summarize(await scimSettings.resolveSettings())));

// Only impersonation sessions have an explicit expiresAt; normal sessions use the shared limits.
const canManageScimGroupMappings = req => !req.apiKey && !!req.session &&
    req.session.expiresAt == null && isAccountAdmin(req.user.id);
const requireScimGroupMappingsAdmin = async (req, res, next) => {
    if (!await canManageScimGroupMappings(req))
        return res.status(403).json({ code: 403, message: "A locally assigned administrator must sign in to manage SCIM group mappings." });
    next();
};

app.get("/scim/group-mappings", ...scimAdmin, requireScimGroupMappingsAdmin, route({
    summary: "Get inbound SCIM group mappings",
    tag: "Auth providers",
}), async (_req, res) => res.json(await scimGroupMappings.list()));

app.put("/scim/group-mappings", ...scimAdmin, requireScimGroupMappingsAdmin, route({
    summary: "Replace inbound SCIM group mappings",
    tag: "Auth providers",
    body: Joi.object({
        revision: Joi.string().pattern(/^[a-f0-9]{64}$/).required(),
        mappings: Joi.array().items(Joi.object({
            scimGroupId: Joi.string().guid({ version: "uuidv4", separator: "-" }).lowercase().required(),
            permissionGroupId: Joi.number().integer().positive().max(2147483647).required(),
        })).unique().max(100).required(),
    }),
}), async (req, res) => {
    const result = await scimGroupMappings.replace(req.body.mappings, req.body.revision, req.user.id);
    if (result.code) return res.status(result.code).json(result);
    res.json(result);
});

app.patch("/scim/settings", ...scimAdmin, route({
    summary: "Update inbound SCIM settings",
    description: "Saves the provisioning configuration. An omitted token preserves the current credential.",
    tag: "Auth providers",
    body: Joi.object({
        enabled: Joi.boolean(),
        baseUrl: Joi.string().max(2048),
        issuer: Joi.string().max(255),
        token: Joi.string().pattern(tokenPattern).messages({
            "string.pattern.base": "The bearer token must contain 32–512 non-whitespace ASCII characters.",
        }),
    }).min(1),
}), async (req, res) => {
    if (req.apiKey) return res.status(403).json({ message: "Sign in to change SCIM settings." });
    const result = await scimSettings.update(req.body);
    if (result.code) return res.status(result.code).json({ message: result.message });
    res.json(result);
});

app.get("/providers", route({
    summary: "List public auth providers",
    description: "Retrieves all authentication providers for the login dialog. Returns enabled OIDC and LDAP providers along with internal auth status.",
    tag: "Auth providers",
    returns: objectList,
}), async (req, res) => {
    try {
        const providers = await oidc.listProviders(false, true);
        res.json(providers);
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.get("/providers/admin", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "List all auth providers (admin)",
    description: "Retrieves all OIDC and LDAP providers with their full configurations for administrative management.",
    tag: "Auth providers",
}), async (req, res) => {
    try {
        const [oidcProviders, ldapProviders] = await Promise.all([
            oidc.listProviders(false),
            ldap.listProviders(false),
        ]);
        const scimSupported = !isDemoMode();
        const scimGroupMappingsSupported = scimSupported && await canManageScimGroupMappings(req);
        res.json({ oidc: oidcProviders, ldap: ldapProviders, scimSupported, scimProvisioningPolicySupported: scimSupported, scimGroupMappingsSupported });
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.get("/providers/admin/organizations", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "List organizations for group mapping",
    description: "Retrieves a lightweight list of every organization, used to configure OIDC group-to-organization mappings.",
    tag: "Auth providers",
    returns: objectList,
}), async (req, res) => {
    try {
        res.json(await oidc.listOrganizationsForMapping());
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.get("/providers/admin/oidc/:id", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "Get OIDC provider",
    description: "Retrieves a specific OIDC provider by ID with its configuration. Client secret is masked.",
    tag: "Auth providers",
}), async (req, res) => {
    try {
        const provider = await oidc.getProvider(req.params.id);
        if (!provider) return res.status(404).json({ message: "Provider not found" });
        provider.clientSecret = provider.clientSecret ? "********" : null;
        res.json({ ...provider, requireScimProvisioning: Boolean(provider.requireScimProvisioning) });
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.put("/providers/admin/oidc", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "Create OIDC provider",
    status: 201,
    description: "Creates a new OIDC authentication provider with the specified configuration.",
    tag: "Auth providers",
    body: oidcProviderValidation,
}), async (req, res) => {
    try {
        const provider = await oidc.createProvider(req.body);
        res.status(201).json({ message: "Provider created successfully", id: provider.id });
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.patch("/providers/admin/oidc/:id", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "Update OIDC provider",
    description: "Updates an existing OIDC provider's configuration. At least one provider must remain enabled.",
    tag: "Auth providers",
    body: oidcProviderUpdateValidation,
}), async (req, res) => {
    try {
        const result = await oidc.updateProvider(req.params.id, req.body);
        if (result.code) return res.status(result.code).json({ message: result.message });
        res.json(result);
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.delete("/providers/admin/oidc/:id", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "Delete OIDC provider",
    description: "Deletes an OIDC provider. Cannot delete internal provider or the last enabled provider.",
    tag: "Auth providers",
}), async (req, res) => {
    try {
        const result = await oidc.deleteProvider(req.params.id);
        if (result.code) return res.status(result.code).json({ message: result.message });
        res.json(result);
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.get("/providers/admin/ldap/:id", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "Get LDAP provider",
    description: "Retrieves a specific LDAP provider by ID with its configuration. Bind password is masked.",
    tag: "Auth providers",
}), async (req, res) => {
    try {
        const provider = await ldap.getProvider(req.params.id);
        if (!provider) return res.status(404).json({ message: "Provider not found" });
        provider.bindPassword = provider.bindPassword ? "********" : null;
        res.json(provider);
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.put("/providers/admin/ldap", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "Create LDAP provider",
    status: 201,
    description: "Creates a new LDAP authentication provider with the specified configuration.",
    tag: "Auth providers",
    body: ldapProviderValidation,
}), async (req, res) => {
    try {
        const provider = await ldap.createProvider(req.body);
        res.status(201).json({ message: "Provider created successfully", id: provider.id });
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.patch("/providers/admin/ldap/:id", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "Update LDAP provider",
    description: "Updates an existing LDAP provider's configuration. At least one provider must remain enabled.",
    tag: "Auth providers",
    body: ldapProviderUpdateValidation,
}), async (req, res) => {
    try {
        const result = await ldap.updateProvider(req.params.id, req.body);
        if (result.code) return res.status(result.code).json({ message: result.message });
        res.json(result);
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.delete("/providers/admin/ldap/:id", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "Delete LDAP provider",
    description: "Deletes an LDAP provider. Cannot delete if it's the last enabled provider.",
    tag: "Auth providers",
}), async (req, res) => {
    try {
        const result = await ldap.deleteProvider(req.params.id);
        if (result.code) return res.status(result.code).json({ message: result.message });
        res.json(result);
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.post("/providers/admin/ldap/:id/test", authenticate, requirePermission(Permission.SETTINGS_AUTH_PROVIDERS), route({
    summary: "Test LDAP connection",
    description: "Tests the connection to an LDAP server using the provider's configuration.",
    tag: "Auth providers",
    body: acceptFingerprintValidation,
}), async (req, res) => {
    try {
        const result = await ldap.testConnection(req.params.id, req.user.id, req.body.acceptFingerprint || null);
        if (result.code) return res.status(result.code).json({ message: result.message, untrustedPeer: result.untrustedPeer });
        res.json(result);
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.post("/oidc/login/:providerId", route({
    summary: "Initiate OIDC login",
    description: "Initiates the OIDC authentication flow for the specified provider. Returns an authorization URL to redirect the user.",
    tag: "Auth providers",
}), async (req, res) => {
    try {
        const result = await oidc.initiateOIDCLogin(req.params.providerId);
        if (result.code) return res.status(result.code).json({ message: result.message });
        res.json(result);
    } catch (error) {
        res.status(500).json({ message: "Internal server error" });
    }
});

app.get("/oidc/callback", route({
    summary: "OIDC callback",
    description: "Handles the OIDC callback after user authentication. Redirects to the app with a session token or error.",
    tag: "Auth providers",
    query: Joi.object({
        code: Joi.string().required().description("Authorization code from OIDC provider"),
        state: Joi.string().required().description("State parameter for CSRF protection"),
    }),
}), async (req, res) => {
    try {
        const { code, state } = req.query;
        if (!code || !state) return res.status(400).json({ message: "Missing required parameters" });

        const userInfo = { ip: req.ip, userAgent: req.headers["user-agent"] };
        const result = await oidc.handleOIDCCallback(req.query, userInfo);

        if (result.code) return res.redirect(`/?error=${encodeURIComponent(result.message)}`);
        res.redirect(`/?token=${result.token}`);
    } catch (error) {
        res.redirect(`/?error=${encodeURIComponent("Authentication failed")}`);
    }
});

app.get("/oidc/logout/callback", route({
    summary: "OIDC logout callback",
    description: "Returns the browser to Nexterm after the identity provider completes logout.",
    tag: "Auth providers",
}), (req, res) => {
    res.redirect("/");
});

module.exports = app;
