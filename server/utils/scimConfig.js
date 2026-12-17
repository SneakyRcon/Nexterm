const crypto = require("node:crypto");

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

const loadConfig = (env = process.env) => {
    if (!env.SCIM_TOKEN) return null;
    if (!/^[\x21-\x7e]{32,512}$/.test(env.SCIM_TOKEN))
        throw new Error("SCIM_TOKEN must be 32–512 non-whitespace ASCII characters");
    const baseUrl = secureUrl(env.SCIM_BASE_URL, "SCIM_BASE_URL").href.replace(/\/$/, "");
    const issuer = secureUrl(env.SCIM_OIDC_ISSUER, "SCIM_OIDC_ISSUER").href;
    return { tokenDigest: digest(env.SCIM_TOKEN), baseUrl, accountProvider: `oidc:${issuer}` };
};

const authorize = (header, expected) => {
    const match = /^Bearer ([!-~]{1,512})$/i.exec(header || "");
    return !!match && crypto.timingSafeEqual(digest(match[1]), expected);
};

module.exports = { loadConfig, authorize };
