const { UniqueConstraintError } = require("sequelize");
const ScimSettings = require("../models/ScimSettings");
const OIDCProvider = require("../models/OIDCProvider");
const { loadConfig, digest, normalizeBaseUrl, validateIssuer } = require("../utils/scimConfig");

const ID = 1;

const resolveSettings = async () => {
    const saved = await ScimSettings.findByPk(ID);
    if (!saved) return loadConfig();
    return {
        enabled: !!saved.enabled, baseUrl: saved.baseUrl, issuer: saved.issuer,
        tokenDigest: Buffer.from(saved.tokenHash, "hex"), accountProvider: `oidc:${saved.issuer}`, saved: true,
    };
};

const summarize = config => ({
    enabled: config?.enabled ?? false, baseUrl: config?.baseUrl ?? "", issuer: config?.issuer ?? "",
    hasToken: !!config?.tokenDigest, source: config?.saved ? "database" : config ? "environment" : "none",
});

const update = async changes => {
    const current = await resolveSettings();
    let baseUrl, issuer;
    try {
        baseUrl = changes.baseUrl === undefined && current ? current.baseUrl : normalizeBaseUrl(changes.baseUrl);
        issuer = validateIssuer(changes.issuer ?? current?.issuer);
    } catch (error) {
        return { code: 400, message: error.message };
    }

    // Never reassign provisioned identities to a different trust relationship.
    if (current?.issuer && current.issuer !== issuer)
        return { code: 409, message: "The OIDC issuer cannot be changed once SCIM is configured." };

    const tokenDigest = changes.token ? digest(changes.token) : current?.tokenDigest;
    if (!tokenDigest) return { code: 400, message: "Set a dedicated SCIM bearer token first." };
    const enabled = changes.enabled ?? current?.enabled ?? false;
    if (!current && !enabled) return { code: 400, message: "Enable provisioning to complete initial SCIM setup." };
    if (enabled) {
        const providers = await OIDCProvider.findAll({
            attributes: ["id", "issuer"], hooks: false, where: { enabled: true, isInternal: false, issuer },
        });
        if (!providers.some(provider => provider.issuer === issuer))
            return { code: 400, message: "Select an enabled OIDC provider before enabling SCIM." };
    }

    if (current?.saved) {
        const values = {};
        if (changes.enabled !== undefined) values.enabled = enabled;
        if (changes.baseUrl !== undefined) values.baseUrl = baseUrl;
        if (changes.token) values.tokenHash = tokenDigest.toString("hex");
        if (Object.keys(values).length) await ScimSettings.update(values, { where: { id: ID } });
    } else {
        try {
            await ScimSettings.create({ id: ID, enabled, baseUrl, issuer, tokenHash: tokenDigest.toString("hex") });
        } catch (error) {
            if (!(error instanceof UniqueConstraintError)) throw error;
            return { code: 409, message: "SCIM settings changed. Reload them and try again." };
        }
    }
    return summarize(await resolveSettings());
};

module.exports = { resolveSettings, summarize, update };
