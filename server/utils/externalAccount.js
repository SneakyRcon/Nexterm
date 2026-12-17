const crypto = require("crypto");
const { verifyTotpCode } = require("./totp");
const { genSalt, hash } = require("bcrypt");
const Account = require("../models/Account");
const { resolveSettings } = require("../controllers/scimSettings");
const ScimResource = require("../models/ScimResource");

const LINK_CONFLICT = {
    code: 204,
    message: "An account with this username already exists. Ask an administrator to allow linking it to your sign-in provider.",
};

const findExternalAccount = async ({ provider, externalId, username }, { requireScimProvisioning = false } = {}) => {
    const denied = { account: null, action: "conflict" };
    const fromScimIssuer = provider.startsWith("oidc:") && (await resolveSettings())?.accountProvider === provider;
    const linked = await Account.findOne({ where: { externalProvider: provider, externalId } });
    if (linked && provider.startsWith("oidc:") &&
        (linked.externalProvider !== provider || linked.externalId !== externalId)) return denied;
    if (linked && !linked.scimManaged) return { account: linked, action: "login" };

    if (fromScimIssuer && externalId) {
        // Authentik's default SCIM externalId and its default OIDC subject are both User.uid.
        const resource = await ScimResource.findOne({ where: { type: "User", externalId } });
        if (resource && resource.externalId === externalId) {
            if (resource.deleted) return denied;
            const account = await Account.findByPk(resource.accountId);
            if (!account?.scimManaged || account.scimDisabled) return denied;
            if (!account.externalProvider) return { account, action: "link" };
            return account.externalProvider === provider && account.externalId === externalId
                ? { account, action: "login" } : denied;
        }
    }

    if (linked) return denied;

    const existing = await Account.findOne({ where: { username } });
    if (!existing) {
        const action = fromScimIssuer || requireScimProvisioning ? "provisioning-required" : "create";
        return { account: null, action };
    }
    if (!existing.scimManaged && !existing.externalProvider && existing.allowExternalLink)
        return { account: existing, action: "link" };
    return denied;
};

const verifyTotp = (account, code) => {
    if (!account?.totpEnabled) return null;
    if (!code) return { code: 202, message: "TOTP is required for this account" };
    return verifyTotpCode(account, code) ? null : { code: 203, message: "Your provided code is invalid or has expired." };
};

const applyExternalAccount = async (plan, { provider, externalId, username, firstName, lastName }) => {
    const names = { firstName, lastName };

    if (plan.action === "create") {
        const password = await hash(crypto.randomBytes(16).toString("hex"), await genSalt(10));
        return Account.create({ username, password, ...names, externalProvider: provider, externalId });
    }

    const link = plan.action === "link" ? { externalProvider: provider, externalId, allowExternalLink: false } : {};
    const where = { id: plan.account.id, scimDisabled: false };
    if (plan.action === "link") {
        Object.assign(where, { externalProvider: null, externalId: null });
        if (plan.account.scimManaged) where.scimManaged = true;
    }
    const values = { ...(plan.account.scimManaged ? {} : names), ...link };
    if (Object.keys(values).length) {
        const [updated] = await Account.update(values, { where });
        if (!updated) throw new Error("External account is no longer available for linking");
    }
    return Account.findByPk(plan.account.id);
};

module.exports = { LINK_CONFLICT, findExternalAccount, verifyTotp, applyExternalAccount };
