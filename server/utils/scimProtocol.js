const Joi = require("joi");

const CORE = "urn:ietf:params:scim:schemas:core:2.0:";
const MESSAGES = "urn:ietf:params:scim:api:messages:2.0:";
const ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
const MEDIA = "application/scim+json";
const definitions = {
    User: { path: "Users", name: "userName" },
    Group: { path: "Groups", name: "displayName" },
};

class ScimError extends Error {
    constructor(status, detail, scimType) {
        super(detail);
        this.status = status;
        this.scimType = scimType;
    }
}

const invalid = (detail, type = "invalidValue") => new ScimError(400, detail, type);
const conflict = () => new ScimError(409, "The resource conflicts with an existing identity", "uniqueness");
const notFound = () => new ScimError(404, "Resource not found");
const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
const username = Joi.string().trim().min(1).max(255).pattern(/^[^\x00-\x1f\x7f]+$/u);
const uid = Joi.string().uuid({ version: "uuidv4" });
const str = Joi.string().allow("").max(255);
const url = Joi.string().max(2048);
const props = fields => Object.fromEntries(fields.map(field => [field, str]));
const multi = (value = str, fields = {}) => Joi.array().max(100).items(Joi.object({
    value, display: str, type: str, primary: Joi.boolean(), ...fields,
}));
const fields = {
    User: {
        userName: username.required(),
        externalId: username,
        active: Joi.boolean().default(true),
        name: Joi.object(props(["formatted", "familyName", "givenName", "middleName", "honorificPrefix", "honorificSuffix"])),
        ...props(["displayName", "nickName", "title", "userType", "preferredLanguage", "locale", "timezone"]),
        profileUrl: url,
        emails: multi(),
        phoneNumbers: multi(),
        photos: multi(url),
        addresses: multi(str, props(["formatted", "streetAddress", "locality", "region", "postalCode", "country"])),
        [ENTERPRISE]: Joi.object({
            ...props(["employeeNumber", "costCenter", "organization", "division", "department"]),
            manager: Joi.object({ value: str, "$ref": url, displayName: str }),
        }),
    },
    Group: {
        displayName: username.required(),
        externalId: username,
        members: Joi.array().max(10000).items(Joi.object({
            value: uid.required(), type: Joi.string().valid("User"), "$ref": url, display: str,
        })).default([]),
    },
};

const canonical = (key, keys) => keys.find(k => k.toLowerCase() === key.toLowerCase());
const validateSchemas = (type, value) => {
    if (!Array.isArray(value) || !value.includes(CORE + type)
        || value.some(s => s !== CORE + type && !(type === "User" && s === ENTERPRISE)))
        throw invalid("Unexpected resource schema");
};
const validate = (type, input, id) => {
    if (!object(input)) throw invalid("Expected a resource object", "invalidSyntax");
    const result = {};
    for (const [key, value] of Object.entries(input)) {
        const name = canonical(key, Object.keys(fields[type]));
        if (name) result[name] = value;
        else if (key.toLowerCase() === "id") {
            if (!id || value !== id) throw invalid("id is read-only", "mutability");
        } else if (key.toLowerCase() === "schemas") {
            validateSchemas(type, value);
        } else if (!["meta", "groups"].includes(key.toLowerCase())) {
            throw invalid("Unsupported resource attribute");
        }
    }
    const { error, value } = Joi.object(fields[type]).validate(result, { convert: false });
    if (error) throw invalid(error.details[0].message);
    if (type === "Group") value.members = [...new Set(value.members.map(m => m.value.toLowerCase()))]
        .map(value => ({ value, type: "User" }));
    return value;
};

const jsonString = '"(?:[^"\\\\]|\\\\.)*"';
const filterPattern = new RegExp(`^([\\w:.\\-]+)\\s+eq\\s+(${jsonString})$`, "i");
const parseFilter = (type, filter) => {
    if (filter === undefined) return {};
    if (typeof filter !== "string" || filter.length > 1024) throw invalid("Invalid filter", "invalidFilter");
    const match = filter.trim().match(filterPattern);
    if (!match) throw invalid("Only equality filters on id, externalId and the resource name are supported", "invalidFilter");
    const prefix = CORE + type + ":";
    const key = match[1].toLowerCase().startsWith(prefix.toLowerCase()) ? match[1].slice(prefix.length) : match[1];
    let value;
    try { value = JSON.parse(match[2]); } catch { throw invalid("Invalid filter value", "invalidFilter"); }
    if (key.toLowerCase() === definitions[type].name.toLowerCase()) return { nameKey: value.toLowerCase() };
    if (key.toLowerCase() === "externalid") return { externalId: value };
    if (key.toLowerCase() === "id") return { id: value.toLowerCase() };
    throw invalid("Unsupported filter attribute", "invalidFilter");
};

const membersFilter = new RegExp(`^members\\[value\\s+eq\\s+(${jsonString})\\]$`, "i");
const patch = (type, document, input, id) => {
    if (!object(input) || !Array.isArray(input.schemas) || !input.schemas.includes(MESSAGES + "PatchOp")
        || !Array.isArray(input.Operations) || !input.Operations.length || input.Operations.length > 100)
        throw invalid("Expected a SCIM PatchOp with 1–100 operations", "invalidSyntax");
    const changed = structuredClone(document);
    const apply = (verb, path, value) => {
        if (typeof path !== "string" || !path || path.length > 320) throw invalid("Invalid PATCH path", "invalidPath");
        const match = type === "Group" && path.match(membersFilter);
        if (match) {
            if (verb !== "remove") throw invalid("Only removal supports a filtered members path", "invalidPath");
            let member;
            try { member = JSON.parse(match[1]).toLowerCase(); } catch { throw invalid("Invalid members path", "invalidPath"); }
            changed.members = (changed.members || []).filter(m => m.value !== member);
            return;
        }
        const prefix = CORE + type + ":";
        const relative = path.toLowerCase().startsWith(prefix.toLowerCase()) ? path.slice(prefix.length) : path;
        if (/^(id|meta|groups)(\.|$)/i.test(relative)) throw invalid("The attribute is read-only", "mutability");
        const attr = canonical(relative, Object.keys(fields[type]));
        if (!attr) {
            const [, container, sub] = /^(name)\.([a-z]+)$/i.exec(relative) || [];
            const subAttr = container && canonical(sub, ["formatted", "familyName", "givenName", "middleName", "honorificPrefix", "honorificSuffix"]);
            if (type !== "User" || !subAttr) throw invalid("Unsupported PATCH path", "invalidPath");
            if (verb === "remove") {
                if (changed.name) delete changed.name[subAttr];
            } else changed.name = { ...changed.name, [subAttr]: value };
            return;
        }
        if (verb === "remove") {
            if (type === "User" && attr === "active") throw invalid("Set active explicitly to true or false");
            delete changed[attr];
        } else if (verb === "add" && Array.isArray(value) && Array.isArray(changed[attr])) {
            changed[attr] = [...changed[attr], ...value];
        } else if (verb === "add" && object(value) && object(changed[attr])) {
            changed[attr] = { ...changed[attr], ...value };
        } else changed[attr] = value;
    };
    for (const operation of input.Operations) {
        const verb = typeof operation?.op === "string" && operation.op.toLowerCase();
        if (!["add", "remove", "replace"].includes(verb)) throw invalid("Unsupported PATCH operation", "invalidSyntax");
        if (operation.path === undefined || operation.path === null) {
            if (verb === "remove" || !object(operation.value)) throw invalid("PATCH requires a path or resource object", "noTarget");
            for (const [path, value] of Object.entries(operation.value)) {
                if (path.toLowerCase() === "schemas") validateSchemas(type, value);
                else apply(verb, path, value);
            }
        } else apply(verb, operation.path, operation.value);
    }
    return validate(type, changed, id);
};

const asAttributes = row => typeof row.attributes === "string" ? JSON.parse(row.attributes) : row.attributes;
const location = (row, base) => `${base}/${definitions[row.type].path}/${row.id}`;
const resource = (row, base) => {
    const data = asAttributes(row);
    const schemas = [CORE + row.type];
    if (data[ENTERPRISE]) schemas.push(ENTERPRISE);
    return {
        schemas, id: row.id, ...data,
        ...(row.type === "Group" ? { members: data.members.map(m => ({ ...m, "$ref": `${base}/Users/${m.value}` })) } : {}),
        meta: {
            resourceType: row.type, location: location(row, base),
            created: new Date(row.createdAt).toISOString(),
            lastModified: new Date(row.updatedAt).toISOString(),
        },
    };
};
const list = (resources, totalResults = resources.length, startIndex = 1) => ({
    schemas: [MESSAGES + "ListResponse"], totalResults, startIndex,
    itemsPerPage: resources.length, Resources: resources,
});

module.exports = {
    CORE, MESSAGES, ENTERPRISE, MEDIA, definitions, fields, ScimError, invalid, conflict, notFound,
    asAttributes, validate, parseFilter, patch, resource, list, location, uid,
};
