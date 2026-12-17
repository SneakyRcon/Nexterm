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
const { disconnectScimSockets } = require("../utils/scimSockets");
const logger = require("../utils/logger");
const {
    definitions, asAttributes, validate, parseFilter, patch, invalid, conflict, notFound, uid, ScimError,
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

const groupsWithVisibleMembers = async (rows, transaction) => {
    const ids = [...new Set(rows.flatMap(row => asAttributes(row).members.map(member => member.value)))];
    const visible = new Set();
    for (let i = 0; i < ids.length; i += 250) {
        const batch = await ScimResource.findAll({
            attributes: ["id"], where: { type: "User", deleted: false, id: ids.slice(i, i + 250) }, transaction,
        });
        for (const user of batch) visible.add(user.id);
    }
    return rows.map(row => {
        const attrs = asAttributes(row);
        return { ...row, attributes: { ...attrs, members: attrs.members.filter(member => visible.has(member.value)) } };
    });
};

const get = async (type, id) => {
    const row = await find(type, id);
    return type === "Group" ? (await groupsWithVisibleMembers([row]))[0] : row;
};

const getList = async (type, query = {}) => {
    const startIndex = boundedInt(query.startIndex, 1, 1, 2147483647);
    const count = boundedInt(query.count, 100, 0, 100);
    const filter = parseFilter(type, query.filter);
    const where = { type, deleted: false };
    if (filter) where[Op.or] = filter.map(clause => ({
        [Op.and]: clause.map(({ column, value }) => column === "externalId" ? {
            // Use the ordinary index, then check bytes even on case-insensitive MySQL.
            [Op.and]: [{ externalId: value }, sqlWhere(fn("HEX", col("externalId")), Buffer.from(value).toString("hex").toUpperCase())],
        } : { [column]: value }),
    }));
    const total = await ScimResource.count({ where });
    const rows = count === 0 || startIndex > total ? [] : await ScimResource.findAll({
        where, limit: count, offset: startIndex - 1, order: [["id", "ASC"]],
    });
    return { rows: type === "Group" ? await groupsWithVisibleMembers(rows) : rows, total, startIndex };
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
    stateBroadcaster.forceLogout(accountId);
    disconnectScimSockets(accountId);
    sessionManager.disconnectAccountParticipants(accountId);
    await sessionManager.removeAllByAccountId(accountId);
};

const findAdoptableAccount = async (accountProvider, externalId, transaction) => {
    if (!accountProvider || !externalId) return null;
    const exact = (column, value) => sqlWhere(fn("HEX", col(column)), Buffer.from(value).toString("hex").toUpperCase());
    const matches = await Account.findAll({
        attributes: ["id", "externalProvider", "externalId", "scimManaged", "scimDisabled"],
        where: {
            externalProvider: accountProvider, externalId,
            [Op.and]: [exact("externalProvider", accountProvider), exact("externalId", externalId)],
        },
        limit: 2, transaction, lock: transaction.LOCK.UPDATE,
    });
    if (matches.length > 1) throw conflict();
    const [account] = matches;
    if (!account) return null;
    if (account.scimManaged || account.scimDisabled ||
        account.externalProvider !== accountProvider || account.externalId !== externalId) throw conflict();
    return account;
};

const create = async (type, body, accountProvider) => {
    const data = validate(type, body);
    // Generate an unusable password: provisioned users sign in through the configured OIDC issuer.
    const password = type === "User" ? await hash(randomBytes(32).toString("hex"), 10) : null;
    const candidate = resourceFields(type, data);
    const result = await write(async transaction => {
        // Nexterm treats its first account as the setup admin. SCIM must never create that account.
        if (type === "User" && !await Account.count({ transaction }))
            throw new ScimError(409, "Complete Nexterm's initial administrator setup before provisioning users");
        const sameName = await ScimResource.findOne({
            where: { type, nameKey: candidate.nameKey }, transaction, lock: transaction.LOCK.UPDATE,
        });
        // On 409 Authentik may auto-adopt the matching username. A different stable identity must never be adopted.
        if (sameName && sameName.externalId !== candidate.externalId)
            throw invalid(`${definitions[type].name} belongs to a different directory identity`);
        if (type === "Group") {
            await ensureGroupMembers(data, transaction);
            return { row: await ScimResource.create({ id: randomUUID(), type, ...candidate }, { transaction }) };
        }
        const previous = data.externalId && await ScimResource.findOne({
            where: { type, externalId: data.externalId, deleted: true },
            transaction, lock: transaction.LOCK.UPDATE,
        });
        if (previous && previous.externalId !== data.externalId) throw conflict();
        const existing = previous ? null : await findAdoptableAccount(accountProvider, candidate.externalId, transaction);
        const accountId = previous?.accountId ?? existing?.id ?? null;
        await ensureAccountNameAvailable(data.userName, accountId, transaction);
        if (previous) {
            await Account.update({ ...accountAttributes(data), scimRevision: db.literal("scimRevision + 1") },
                { where: { id: accountId, scimManaged: true }, transaction });
            await ScimResource.update({ ...candidate, deleted: false }, { where: { id: previous.id }, transaction });
            return { row: await find(type, previous.id, transaction) };
        }
        if (existing) {
            const values = { ...accountAttributes(data), scimManaged: true, allowExternalLink: false };
            if (!data.active) values.scimRevision = db.literal("scimRevision + 1");
            const [updated] = await Account.update(values, { where: { id: accountId, scimManaged: false }, transaction });
            if (updated !== 1) throw conflict();
            const row = await ScimResource.create({ id: randomUUID(), type, accountId, ...candidate }, { transaction });
            const sessions = !data.active ? await endAccess(accountId, transaction) : null;
            return { row, sessions };
        }
        const account = await Account.create({
            ...accountAttributes(data), scimManaged: true, password,
        }, { transaction });
        return { row: await ScimResource.create({ id: randomUUID(), type, accountId: account.id, ...candidate }, { transaction }) };
    });
    if (result.sessions) await disconnect(result.row.accountId, result.sessions);
    return result.row;
};

const update = async (type, id, body, isPatch) => {
    const result = await write(async transaction => {
        const row = await find(type, id, transaction);
        const current = asAttributes(type === "Group" ? (await groupsWithVisibleMembers([row], transaction))[0] : row);
        const data = isPatch ? await patch(type, current, body, row.id) : validate(type, body, row.id);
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
            const accountChanges = accountAttributes(data);
            if (data.active !== current.active) accountChanges.scimRevision = db.literal("scimRevision + 1");
            await Account.update(accountChanges, { where: { id: row.accountId, scimManaged: true }, transaction });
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
        await Account.update({ scimDisabled: true, scimRevision: db.literal("scimRevision + 1") },
            { where: { id: row.accountId, scimManaged: true }, transaction });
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

module.exports = { get, getList, create, update, remove, reportError };
