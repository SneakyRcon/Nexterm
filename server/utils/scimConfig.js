const crypto = require("node:crypto");

const tokenPattern = /^[\x21-\x7e]{32,512}(?![\s\S])/;
const digest = value => crypto.createHash("sha256").update(value).digest();

const secureUrl = (value, label) => {
    let url;
    try { url = new URL(value); } catch { throw new Error(`${label} must be an absolute HTTPS URL`); }
    const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    if ((url.protocol !== "https:" && !(loopback && url.protocol === "http:"))
        || url.username || url.password || url.search || url.hash)
        throw new Error(`${label} must be an absolute HTTPS URL without credentials, query, or fragment`);
    return url;
};

const validateIssuer = issuer => {
    secureUrl(issuer, "OIDC issuer");
    if (issuer !== issuer.trim()) throw new Error("The OIDC issuer must match exactly");
    return issuer;
};

const normalizeBaseUrl = value => {
    if (typeof value !== "string" || value !== value.trim()) throw new Error("The SCIM endpoint must be an absolute HTTPS URL");
    const url = secureUrl(value, "SCIM endpoint");
    if (!/\/api\/scim\/v2\/?$/.test(url.pathname))
        throw new Error("The SCIM endpoint must end in /api/scim/v2");
    return url.href.replace(/\/$/, "");
};

const loadConfig = (env = process.env) => {
    if (!env.SCIM_TOKEN) return null;
    if (!tokenPattern.test(env.SCIM_TOKEN))
        throw new Error("SCIM_TOKEN must be 32–512 non-whitespace ASCII characters");
    const baseUrl = secureUrl(env.SCIM_BASE_URL, "SCIM_BASE_URL").href.replace(/\/$/, "");
    const issuer = env.SCIM_OIDC_ISSUER;
    secureUrl(issuer, "SCIM_OIDC_ISSUER");
    if (issuer !== issuer.trim()) throw new Error("SCIM_OIDC_ISSUER must match the configured OIDC issuer exactly");
    return { enabled: true, tokenDigest: digest(env.SCIM_TOKEN), baseUrl, issuer, accountProvider: `oidc:${issuer}` };
};

const authorize = (header, expected) => {
    const match = /^Bearer ([!-~]{1,512})(?![\s\S])/i.exec(header || "");
    return !!match && expected?.length === 32 && crypto.timingSafeEqual(digest(match[1]), expected);
};

module.exports = { loadConfig, authorize, digest, tokenPattern, normalizeBaseUrl, validateIssuer };
