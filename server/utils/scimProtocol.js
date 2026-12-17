const Joi = require("joi");
const { Schemas, Types, Messages } = require("scimmy");

const CORE = "urn:ietf:params:scim:schemas:core:2.0:";
const MESSAGES = "urn:ietf:params:scim:api:messages:2.0:";
const ENTERPRISE = Schemas.EnterpriseUser.id;
const MEDIA = "application/scim+json";
const MAX_PATCH_OPERATIONS = 100;
const MAX_DOCUMENT_BYTES = 256 * 1024;
const MAX_GROUP_MEMBERS = 10000;
const definitions = {
    User: { path: "Users", name: "userName", Schema: Schemas.User },
    Group: { path: "Groups", name: "displayName", Schema: Schemas.Group },
};

Schemas.User.extend(Schemas.EnterpriseUser);
// Credentials and authorization are not SCIM resources in Nexterm.
Schemas.User.truncate(["password", "groups"]);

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
const unsafeKey = /(?:^|[.:\s\[\]])(?:__proto__|constructor|prototype)(?=$|[.:\s\[\]])/i;
const quoted = /"(?:[^"\\]|\\.)*"/g;

const checkTree = (value, depth = 0) => {
    if (depth > 12) throw invalid("SCIM value is nested too deeply", "invalidSyntax");
    if (Array.isArray(value)) {
        for (const item of value) checkTree(item, depth + 1);
    } else if (object(value)) {
        const keys = new Set();
        for (const [key, item] of Object.entries(value)) {
            const lower = key.toLowerCase();
            if (unsafeKey.test(key) || keys.has(lower)) throw invalid("Unsafe or duplicate SCIM attribute", "invalidSyntax");
            keys.add(lower);
            checkTree(item, depth + 1);
        }
    }
};

const sameField = (field, name) => field.toLowerCase() === name.toLowerCase();
const validateSchemas = (type, value) => {
    if (!Array.isArray(value) || !value.includes(CORE + type)
        || value.some(s => s !== CORE + type && !(type === "User" && s === ENTERPRISE)))
        throw invalid("Unexpected resource schema");
};

const fromLibrary = (error, type = "invalidValue") => {
    if (error instanceof Types.Error) {
        // SCIMMY reports some attempts to write immutable attributes as invalidValue.
        const reason = /not mutable|read.?only|immutable/i.test(error.message) ? "mutability" : error.scimType;
        return invalid(error.message, reason || type);
    }
    if (error instanceof TypeError) return invalid(error.message, type);
    return error;
};

const normalize = (type, instance) => {
    const { schemas, meta, id, ...data } = JSON.parse(JSON.stringify(instance));
    const { name } = definitions[type];
    for (const key of [name, "externalId"]) {
        if (key === name || data[key] !== undefined) {
            if (username.validate(data[key], { convert: false }).error || typeof data[key] !== "string")
                throw invalid(`Invalid ${key}`);
        }
    }
    if (type === "Group") {
        const members = data.members ?? [];
        if (members.length > MAX_GROUP_MEMBERS) throw invalid("Too many SCIM group members");
        if (members.some(m => uid.validate(m.value).error || typeof m.value !== "string" || (m.type && m.type !== "User")))
            throw invalid("Group members must refer to SCIM users");
        data.members = [...new Set(members.map(m => m.value.toLowerCase()))].map(value => ({ value, type: "User" }));
    }
    if (Buffer.byteLength(JSON.stringify(data)) > MAX_DOCUMENT_BYTES) throw invalid("SCIM resource is too large");
    return data;
};

const validate = (type, input, id) => {
    if (!object(input)) throw invalid("Expected a resource object", "invalidSyntax");
    checkTree(input);
    const { Schema } = definitions[type];
    const fields = {};
    for (const [key, value] of Object.entries(input)) {
        if (sameField(key, "id")) {
            if (!id || value !== id) throw invalid("id is read-only", "mutability");
        } else if (sameField(key, "schemas")) {
            validateSchemas(type, value);
            fields.schemas = value;
        } else if (!(sameField(key, "meta") || (type === "User" && sameField(key, "groups")))) {
            const qualified = key.includes(".") || key.includes(":");
            const extension = type === "User" && (sameField(key, ENTERPRISE)
                || key.toLowerCase().startsWith(ENTERPRISE.toLowerCase() + ":"));
            if (qualified && !extension) throw invalid("Unsupported qualified resource attribute");
            try { Schema.definition.attribute(key); }
            catch { throw invalid("Unsupported resource attribute"); }
            if (type === "User" && sameField(key, "active") && typeof value !== "boolean")
                throw invalid("active must be a boolean");
            fields[key] = value;
        }
    }
    let instance;
    try { instance = new Schema(fields, "in"); }
    catch (error) { throw fromLibrary(error); }
    const data = normalize(type, instance);
    if (type === "User") data.active ??= true;
    return data;
};

// SCIMMY parses filter expressions. Only indexed string equality predicates are
// exposed, including AND/OR. Decode JSON string literals ourselves because the
// library's tokenizer does not preserve escaped quotes in quoted values.
const parseFilter = (type, filter) => {
    if (filter === undefined) return null;
    if (typeof filter !== "string" || !filter.trim() || filter.length > 1024)
        throw invalid("Invalid filter", "invalidFilter");
    const values = [];
    const prefix = CORE + type + ":";
    const attributes = new Map([[definitions[type].name.toLowerCase(), "nameKey"], ["externalid", "externalId"], ["id", "id"]]);
    let parsed;
    try {
        // Limit the token vocabulary and logical complexity before passing input
        // to the library. Replace each RFC JSON string with an opaque marker.
        const token = /\s+|[()]|"(?:[^"\\]|\\.)*"|[a-z][\w:.-]*/gyi;
        const output = [];
        let logical = 0;
        for (let offset = 0; offset < filter.length;) {
            token.lastIndex = offset;
            const match = token.exec(filter);
            if (!match) throw invalid("Unsupported filter token", "invalidFilter");
            const raw = match[0];
            const lower = raw.toLowerCase();
            offset = token.lastIndex;
            if (raw.startsWith('"')) output.push('"s' + (values.push(JSON.parse(raw)) - 1) + '"');
            else if (lower === "and" || lower === "or") {
                if (++logical > 8) throw invalid("Filter is too complex", "invalidFilter");
                output.push(lower);
            } else if (lower === "eq" || /^[()\s]+$/.test(raw)) output.push(lower);
            else {
                const key = lower.startsWith(prefix.toLowerCase()) ? lower.slice(prefix.length) : lower;
                if (!attributes.has(key)) throw invalid("Unsupported filter attribute", "invalidFilter");
                output.push(key);
            }
        }
        parsed = new Types.Filter(output.join(""));
    } catch { throw invalid("Only equality filters on id, externalId and the resource name are supported", "invalidFilter"); }
    if (!parsed.length) throw invalid("Empty SCIM filter", "invalidFilter");
    return parsed.map(clause => {
        if (!Object.keys(clause).length) throw invalid("Empty SCIM filter clause", "invalidFilter");
        return Object.entries(clause).flatMap(([path, expression]) => {
            const key = path.toLowerCase().startsWith(prefix.toLowerCase()) ? path.slice(prefix.length) : path;
            const column = attributes.get(key.toLowerCase());
            const terms = Array.isArray(expression?.[0]) ? expression : [expression];
            return terms.map(term => {
                const index = typeof term?.[1] === "string" && /^s(\d+)$/.exec(term[1]);
                if (!column || !Array.isArray(term) || term.length !== 2 || term[0] !== "eq" || !index
                    || !Number.isInteger(Number(index[1])) || Number(index[1]) >= values.length)
                    throw invalid("Only equality filters on id, externalId and the resource name are supported", "invalidFilter");
                const value = values[Number(index[1])];
                return { column, value: column === "externalId" ? value : value.toLowerCase() };
            });
        });
    });
};

const patch = async (type, document, input, id) => {
    if (!object(input) || !Array.isArray(input.schemas) || !Array.isArray(input.Operations)
        || !input.Operations.length || input.Operations.length > MAX_PATCH_OPERATIONS)
        throw invalid(`Expected a SCIM PatchOp with 1–${MAX_PATCH_OPERATIONS} operations`, "invalidSyntax");
    checkTree(input);
    const { Schema } = definitions[type];
    const prefix = CORE + type + ":";
    const pathFor = (path, verb) => {
        if (typeof path !== "string" || !path || path.length > 384) throw invalid("Invalid PATCH path", "invalidPath");
        const bare = path.replace(quoted, '""');
        if (!/^[\w:$-]+(?:\[[^\[\]]+\])?(?:\.[\w:$-]+(?:\[[^\[\]]+\])?)*$/u.test(bare)
            || unsafeKey.test(bare) || (bare.match(/\b(?:and|or|not)\b/gi) || []).length > 6)
            throw invalid("Unsupported PATCH path", "invalidPath");
        const relative = path.toLowerCase().startsWith(prefix.toLowerCase()) ? path.slice(prefix.length) : path;
        if (/^(id|meta|groups)(\.|\[|$)/i.test(relative)) throw invalid("The attribute is read-only", "mutability");
        if (/^(password|schemas)(\.|\[|$)/i.test(relative)) throw invalid("Unsupported PATCH attribute", "invalidPath");
        if (type === "User" && sameField(relative, "active") && verb === "remove")
            throw invalid("Set active explicitly to true or false");
        return relative;
    };
    const Operations = input.Operations.map(operation => {
        if (!object(operation) || typeof operation.op !== "string") throw invalid("Invalid PATCH operation", "invalidSyntax");
        let { path, value } = operation;
        const op = operation.op.toLowerCase();
        if (op === "remove" && value !== undefined)
            throw invalid("Use a value filter in the path to remove elements", "invalidValue");
        if (path !== undefined) {
            path = pathFor(path, op);
            if (sameField(path, "active") && typeof value !== "boolean") throw invalid("active must be a boolean");
        } else {
            if (!object(value)) throw invalid("PATCH requires a path or resource object", "noTarget");
            const attributes = {};
            for (const [key, item] of Object.entries(value)) {
                if (sameField(key, "schemas")) validateSchemas(type, item);
                else {
                    const relative = pathFor(key, op);
                    if (sameField(relative, "active") && typeof item !== "boolean") throw invalid("active must be a boolean");
                    attributes[relative] = item;
                }
            }
            value = attributes;
        }
        return { op, path, value };
    });
    let updated;
    const source = new Schema({ ...document, id });
    try { updated = await new Messages.PatchOp({ schemas: input.schemas, Operations }).apply(source); }
    catch (error) { throw fromLibrary(error); }
    const data = normalize(type, updated ?? source);
    if (type === "User" && typeof data.active !== "boolean") throw invalid("Set active explicitly to true or false");
    return data;
};

const asAttributes = row => typeof row.attributes === "string" ? JSON.parse(row.attributes) : row.attributes;
const location = (row, base) => `${base}/${definitions[row.type].path}/${row.id}`;
const resource = (row, base) => {
    const data = asAttributes(row);
    const { path, Schema } = definitions[row.type];
    return new Schema({
        id: row.id, ...data,
        ...(row.type === "Group" ? { members: data.members.map(m => ({ ...m, "$ref": `${base}/Users/${m.value}` })) } : {}),
        meta: {
            created: new Date(row.createdAt).toISOString(),
            lastModified: new Date(row.updatedAt).toISOString(),
        },
    }, "out", `${base}/${path}`);
};

const list = (resources, totalResults = resources.length, startIndex = 1) => {
    // The database has already applied the offset. Do not have SCIMMY paginate it again.
    const response = new Messages.ListResponse(resources, { totalResults, itemsPerPage: resources.length });
    response.startIndex = startIndex;
    return response;
};

const describeSchemas = base => [Schemas.User, Schemas.Group, Schemas.EnterpriseUser]
    .map(Schema => Schema.definition.describe(`${base}/Schemas`));

module.exports = {
    CORE, ENTERPRISE, MESSAGES, MEDIA, MAX_PATCH_OPERATIONS, definitions, ScimError, invalid, conflict, notFound,
    asAttributes, validate, parseFilter, patch, resource, list, location, uid, describeSchemas,
};
