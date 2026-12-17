const express = require("express");
const { authorize } = require("../utils/scimConfig");
const { isDemoMode } = require("../utils/demoMode");
const { resolveSettings } = require("../controllers/scimSettings");
const controller = require("../controllers/scim");
const {
    CORE, ENTERPRISE, MESSAGES, MEDIA, MAX_PATCH_OPERATIONS, definitions, describeSchemas, ScimError, notFound, resource, list, location,
} = require("../utils/scimProtocol");

const response = (res, code, body) => res.status(code).type(MEDIA).json(body);

const serviceProviderConfig = config => ({
    schemas: [CORE + "ServiceProviderConfig"],
    patch: { supported: true },
    // Authentik also reads this limit when it batches group PATCH operations.
    bulk: { supported: false, maxOperations: MAX_PATCH_OPERATIONS, maxPayloadSize: 0 },
    filter: { supported: true, maxResults: 100 },
    changePassword: { supported: false },
    sort: { supported: false },
    etag: { supported: false },
    authenticationSchemes: [{
        type: "oauthbearertoken", name: "Bearer token",
        description: "Use the dedicated SCIM bearer token.",
        specUri: "https://www.rfc-editor.org/rfc/rfc6750",
        primary: true,
    }],
    meta: { resourceType: "ServiceProviderConfig", location: `${config.baseUrl}/ServiceProviderConfig` },
});

const router = express.Router();
router.use(async (req, res, next) => {
    res.set("Cache-Control", "no-store");
    if (isDemoMode()) return next(notFound());
    const config = await resolveSettings();
    if (!config?.enabled) return next(notFound());
    if (!authorize(req.get("authorization"), config.tokenDigest)) {
        res.set("WWW-Authenticate", 'Bearer realm="Nexterm SCIM"');
        return next(new ScimError(401, "A valid SCIM bearer token is required"));
    }
    res.locals.scim = config;
    next();
});
router.use(express.json({ type: ["application/json", MEDIA], limit: "256kb" }));
const getTypes = baseUrl => Object.entries(definitions).map(([name, { path }]) => ({
    schemas: [CORE + "ResourceType"], id: name, name, endpoint: "/" + path,
    schema: CORE + name,
    ...(name === "User" ? { schemaExtensions: [{ schema: ENTERPRISE, required: false }] } : {}),
    meta: { resourceType: "ResourceType", location: `${baseUrl}/ResourceTypes/${name}` },
}));

router.get("/ServiceProviderConfig", (_req, res) => response(res, 200, serviceProviderConfig(res.locals.scim)));
for (const [collection, describe] of [["Schemas", describeSchemas], ["ResourceTypes", getTypes]]) {
    router.get(`/${collection}`, (_req, res) => response(res, 200, list(describe(res.locals.scim.baseUrl))));
    router.get(`/${collection}/:id`, (req, res) => {
        const record = describe(res.locals.scim.baseUrl).find(record => record.id === req.params.id);
        if (!record) throw notFound();
        return response(res, 200, record);
    });
}
for (const [type, { path }] of Object.entries(definitions)) {
    router.get(`/${path}`, async (req, res) => {
        const { rows, total, startIndex } = await controller.getList(type, req.query);
        return response(res, 200, list(rows.map(row => resource(row, res.locals.scim.baseUrl)), total, startIndex));
    });
    router.get(`/${path}/:id`, async (req, res) => response(res, 200,
        resource(await controller.get(type, req.params.id), res.locals.scim.baseUrl)));
    router.post(`/${path}`, async (req, res) => {
        const row = await controller.create(type, req.body, res.locals.scim.accountProvider);
        const { baseUrl } = res.locals.scim;
        res.location(location(row, baseUrl));
        return response(res, 201, resource(row, baseUrl));
    });
    for (const method of ["put", "patch"]) router[method](`/${path}/:id`, async (req, res) =>
        response(res, 200, resource(await controller.update(type, req.params.id, req.body, method === "patch"),
            res.locals.scim.baseUrl)));
    router.delete(`/${path}/:id`, async (req, res) => {
        await controller.remove(type, req.params.id);
        res.status(204).end();
    });
}

router.use((_req, _res, next) => next(notFound()));
router.use((error, _req, res, next) => {
    if (res.headersSent) return next(error);
    const known = error instanceof ScimError;
    const parse = error.type === "entity.parse.failed" || error.type === "entity.too.large";
    if (!known && !parse) controller.reportError(error);
    const status = known || parse ? error.status : 500;
    const detail = known ? error.message : parse ? "Invalid SCIM JSON payload" : "Request failed";
    return response(res, status, {
        schemas: [MESSAGES + "Error"], status: String(status), detail,
        ...(error.scimType || parse ? { scimType: parse ? "invalidSyntax" : error.scimType } : {}),
    });
});
module.exports = router;
