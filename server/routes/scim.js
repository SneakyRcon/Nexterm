const express = require("express");
const { authorize } = require("../utils/scimConfig");
const { isDemoMode } = require("../utils/demoMode");
const controller = require("../controllers/scim");
const {
    CORE, ENTERPRISE, MESSAGES, MEDIA, definitions, fields, ScimError, notFound, resource, list, location,
} = require("../utils/scimProtocol");

const response = (res, code, body) => res.status(code).type(MEDIA).json(body);

const serviceProviderConfig = config => ({
    schemas: [CORE + "ServiceProviderConfig"],
    patch: { supported: true },
    bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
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

const schemaMetadata = (config, id, name, attributes) => ({
    schemas: [CORE + "Schema"], id, name, attributes,
    meta: { resourceType: "Schema", location: `${config.baseUrl}/Schemas/${id}` },
});

const describeField = (name, field) => {
    const description = field.describe();
    const item = description.items?.[0] ?? description;
    const subAttributes = item.keys && Object.entries(item.keys).map(([key, spec]) =>
        describeField(key, { describe: () => spec }));
    return {
        name, type: item.type === "object" ? "complex" : item.type,
        multiValued: description.type === "array",
        required: description.flags?.presence === "required",
        caseExact: name === "externalId",
        mutability: ["id", "$ref", "display"].includes(name) ? "readOnly" : "readWrite",
        returned: "default",
        uniqueness: name === "userName" ? "server" : "none",
        ...(subAttributes ? { subAttributes } : {}),
    };
};

module.exports = config => {
    const router = express.Router();
    router.use((req, res, next) => {
        res.set("Cache-Control", "no-store");
        if (!config || isDemoMode()) return next(notFound());
        if (!authorize(req.get("authorization"), config.tokenDigest)) {
            res.set("WWW-Authenticate", 'Bearer realm="Nexterm SCIM"');
            return next(new ScimError(401, "A valid SCIM bearer token is required"));
        }
        next();
    });
    router.use(express.json({ type: ["application/json", MEDIA], limit: "256kb" }));
    if (config) {
        const schemas = Object.keys(definitions).map(type => schemaMetadata(config, CORE + type, type,
            Object.entries(fields[type]).filter(([key]) => key !== ENTERPRISE).map(([key, field]) => describeField(key, field))));
        schemas.push(schemaMetadata(config, ENTERPRISE, "EnterpriseUser",
            Object.entries(fields.User[ENTERPRISE].describe().keys).map(([key, field]) => describeField(key, { describe: () => field }))));
        const types = Object.entries(definitions).map(([name, { path }]) => ({
            schemas: [CORE + "ResourceType"], id: name, name, endpoint: "/" + path,
            schema: CORE + name,
            ...(name === "User" ? { schemaExtensions: [{ schema: ENTERPRISE, required: false }] } : {}),
            meta: { resourceType: "ResourceType", location: `${config.baseUrl}/ResourceTypes/${name}` },
        }));

        router.get("/ServiceProviderConfig", (_req, res) => response(res, 200, serviceProviderConfig(config)));
        for (const [collection, records] of [["Schemas", schemas], ["ResourceTypes", types]]) {
            router.get(`/${collection}`, (_req, res) => response(res, 200, list(records)));
            router.get(`/${collection}/:id`, (req, res) => {
                const record = records.find(record => record.id === req.params.id);
                if (!record) throw notFound();
                return response(res, 200, record);
            });
        }
        for (const [type, { path }] of Object.entries(definitions)) {
            router.get(`/${path}`, async (req, res) => {
                const { rows, total, startIndex } = await controller.getList(type, req.query);
                return response(res, 200, list(rows.map(row => resource(row, config.baseUrl)), total, startIndex));
            });
            router.get(`/${path}/:id`, async (req, res) => response(res, 200,
                resource(await controller.find(type, req.params.id), config.baseUrl)));
            router.post(`/${path}`, async (req, res) => {
                const row = await controller.create(type, req.body);
                res.location(location(row, config.baseUrl));
                return response(res, 201, resource(row, config.baseUrl));
            });
            for (const method of ["put", "patch"]) router[method](`/${path}/:id`, async (req, res) =>
                response(res, 200, resource(await controller.update(type, req.params.id, req.body, method === "patch"),
                    config.baseUrl)));
            router.delete(`/${path}/:id`, async (req, res) => {
                await controller.remove(type, req.params.id);
                res.status(204).end();
            });
        }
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
    return router;
};
