const { randomUUID, randomBytes } = require("node:crypto");
const { Op, Transaction, UniqueConstraintError, fn, col, where: sqlWhere } = require("sequelize");
const { hash } = require("bcrypt");
const db = require("../utils/database");
const Account = require("../models/Account");
const ApiKey = require("../models/ApiKey");
const Session = require("../models/Session");
const ScimResource = require("../models/ScimResource");
const stateBroadcaster = require("../lib/StateBroadcaster");
const sessionManager = require("../lib/SessionManager");
const logger = require("../utils/logger");
const {
    definitions, asAttributes, validate, parseFilter, patch, invalid, conflict, notFound, uid,
} = require("../utils/scimProtocol");

const transactionOptions = () => db.getDialect() === "sqlite" ? { type: Transaction.TYPES.IMMEDIATE } : {};
const write = async handler => {
    try { return await db.transaction(transactionOptions(), handler); }
    catch (error) {
        if (error instanceof UniqueConstraintError) throw conflict();
        throw error;
    }
};

const boundedInt = (input, fallback, min, max) => {
    if (input === undefined) return fallback;
    if (typeof input !== "string" || !/^-?\d{1,15}$/.test(input)) throw invalid("Invalid pagination parameter");
    return Math.max(min, Math.min(Number(input), max));
};

const find = async (type, id, transaction) => {
    if (uid.validate(id).error) throw notFound();
    const row = await ScimResource.findOne({
        where: { type, id: id.toLowerCase(), deleted: false },
        transaction, ...(transaction ? { lock: transaction.LOCK.UPDATE } : {}),
    });
    if (!row) throw notFound();
    return row;
};

const getList = async (type, query = {}) => {
    const startIndex = boundedInt(query.startIndex, 1, 1, 2147483647);
    const count = boundedInt(query.count, 100, 0, 100);
    const where = { type, deleted: false, ...parseFilter(type, query.filter) };
    const total = await ScimResource.count({ where });
    const rows = count === 0 || startIndex > total ? [] : await ScimResource.findAll({
        where, limit: count, offset: startIndex - 1, order: [["id", "ASC"]],
    });
    return { rows, total, startIndex };
};

const accountAttributes = data => ({
    username: data.userName,
    firstName: data.name?.givenName ?? data.displayName ?? data.userName,
    lastName: data.name?.familyName ?? "",
    scimDisabled: !data.active,
});

const ensureAccountNameAvailable = async (name, accountId, transaction) => {
    const conditions = [sqlWhere(fn("LOWER", col("username")), name.toLowerCase())];
    if (accountId !== null) conditions.push({ id: { [Op.ne]: accountId } });
    if (await Account.findOne({ where: { [Op.and]: conditions }, attributes: ["id"], transaction }))
        throw conflict();
};

const ensureGroupMembers = async (data, transaction) => {
    const ids = data.members.map(member => member.value);
    for (let i = 0; i < ids.length; i += 250) {
        const chunk = ids.slice(i, i + 250);
        if (await ScimResource.count({ where: { type: "User", deleted: false, id: chunk }, transaction }) !== chunk.length)
            throw invalid("Group members must refer to existing SCIM users");
    }
};

const resourceFields = (type, data) => ({
    nameKey: data[definitions[type].name].toLowerCase(),
    externalId: data.externalId ?? null,
    attributes: data,
});

const endAccess = async (accountId, transaction) => {
    const where = { accountId };
    const sessions = await Session.findAll({ where, attributes: ["id"], transaction });
    await Session.destroy({ where, transaction });
    await ApiKey.destroy({ where, transaction });
    return sessions.map(session => session.id);
};

const disconnect = async (accountId, sessions) => {
    for (const id of sessions) stateBroadcaster.forceLogoutSession(id);
    sessionManager.disconnectAccountParticipants(accountId);
    await sessionManager.removeAllByAccountId(accountId);
};

const create = async (type, body) => {
    const data = validate(type, body);
    // Generate an unusable password: provisioned users sign in through the configured OIDC issuer.
    const password = type === "User" ? await hash(randomBytes(32).toString("hex"), 10) : null;
    const candidate = resourceFields(type, data);
    return write(async transaction => {
        if (type === "Group") {
            await ensureGroupMembers(data, transaction);
            return ScimResource.create({ id: randomUUID(), type, ...candidate }, { transaction });
        }
        const previous = data.externalId && await ScimResource.findOne({
            where: { type, externalId: data.externalId, deleted: true },
            transaction, lock: transaction.LOCK.UPDATE,
        });
        if (previous && previous.externalId !== data.externalId) throw conflict();
        const accountId = previous?.accountId ?? null;
        await ensureAccountNameAvailable(data.userName, accountId, transaction);
        if (previous) {
            await Account.update(accountAttributes(data), { where: { id: accountId, scimManaged: true }, transaction });
            await ScimResource.update({ ...candidate, deleted: false }, { where: { id: previous.id }, transaction });
            return find(type, previous.id, transaction);
        }
        const account = await Account.create({
            ...accountAttributes(data), scimManaged: true, password,
        }, { transaction });
        return ScimResource.create({ id: randomUUID(), type, accountId: account.id, ...candidate }, { transaction });
    });
};

const update = async (type, id, body, isPatch) => {
    const result = await write(async transaction => {
        const row = await find(type, id, transaction);
        const current = asAttributes(row);
        const data = isPatch ? patch(type, current, body, row.id) : validate(type, body, row.id);
        // Clients may omit the optional active attribute on PUT. Only an explicit true can reactivate an account.
        if (type === "User" && !isPatch && !Object.keys(body).some(key => key.toLowerCase() === "active"))
            data.active = current.active;
        if (row.externalId && data.externalId !== undefined && data.externalId !== row.externalId)
            throw invalid("An established externalId cannot be changed", "mutability");
        if (row.externalId) data.externalId = row.externalId;
        if (type === "Group") await ensureGroupMembers(data, transaction);
        let sessions = null;
        if (type === "User") {
            await ensureAccountNameAvailable(data.userName, row.accountId, transaction);
            await Account.update(accountAttributes(data), { where: { id: row.accountId, scimManaged: true }, transaction });
            if (!data.active) sessions = await endAccess(row.accountId, transaction);
        }
        await ScimResource.update(resourceFields(type, data), { where: { id: row.id }, transaction });
        return { row: await find(type, row.id, transaction), sessions };
    });
    if (result.sessions) await disconnect(result.row.accountId, result.sessions);
    return result.row;
};

const remove = async (type, id) => {
    const result = await write(async transaction => {
        const row = await find(type, id, transaction);
        if (type === "Group") {
            await ScimResource.destroy({ where: { id: row.id }, transaction });
            return null;
        }
        await Account.update({ scimDisabled: true }, { where: { id: row.accountId, scimManaged: true }, transaction });
        const sessions = await endAccess(row.accountId, transaction);
        await ScimResource.update({ deleted: true }, { where: { id: row.id }, transaction });
        // Remove SCIM group references, without modifying manual or OIDC authorization.
        const groupRows = await ScimResource.findAll({
            where: { type: "Group", deleted: false }, transaction, lock: transaction.LOCK.UPDATE,
        });
        for (const group of groupRows) {
            const attrs = asAttributes(group);
            const members = attrs.members.filter(member => member.value !== row.id);
            if (members.length !== attrs.members.length) await ScimResource.update({
                attributes: { ...attrs, members },
            }, { where: { id: group.id }, transaction });
        }
        return { accountId: row.accountId, sessions };
    });
    if (result) await disconnect(result.accountId, result.sessions);
};

const reportError = error => logger.error("SCIM request failed", { type: error.name });

module.exports = { find, getList, create, update, remove, reportError };
