const { createHash } = require("node:crypto");
const { Op, Transaction, UniqueConstraintError, ForeignKeyConstraintError } = require("sequelize");
const db = require("../utils/database");
const logger = require("../utils/logger");
const PermissionGroup = require("../models/PermissionGroup");
const ScimResource = require("../models/ScimResource");
const ScimGroupMapping = require("../models/ScimGroupMapping");
const ScimSettings = require("../models/ScimSettings");
const { asAttributes } = require("../utils/scimProtocol");

const getMappings = transaction => ScimGroupMapping.findAll({
    order: [["scimGroupId", "ASC"], ["permissionGroupId", "ASC"]], transaction,
});
const revisionOf = rows => createHash("sha256").update(JSON.stringify(rows.map(
    ({ scimGroupId, permissionGroupId }) => [scimGroupId, permissionGroupId],
))).digest("hex");

const list = async () => {
    const [groups, permissionGroups, mappings] = await Promise.all([
        ScimResource.findAll({ attributes: ["id", "attributes"], where: { type: "Group", deleted: false }, order: [["nameKey", "ASC"]] }),
        PermissionGroup.findAll({
            attributes: ["id", "name", "isAdmin"], where: { isDefault: false }, order: [["sortOrder", "ASC"], ["id", "ASC"]],
        }),
        getMappings(),
    ]);
    return {
        groups: groups.map(group => ({ id: group.id, displayName: asAttributes(group).displayName })),
        permissionGroups: permissionGroups.map(group => ({ ...group, isAdmin: Boolean(group.isAdmin) })),
        mappings, revision: revisionOf(mappings),
    };
};

const replace = async (mappings, revision, actorId) => {
    const options = db.getDialect() === "sqlite" ? { type: Transaction.TYPES.IMMEDIATE } : {};
    try {
        const result = await db.transaction(options, async transaction => {
            // Serialize editors on the pinned provisioning configuration.
            if (!await ScimSettings.findByPk(1, { attributes: ["id"], transaction, lock: transaction.LOCK.UPDATE }))
                return { code: 400, message: "Save the SCIM provisioning settings before editing group mappings." };
            if (revision !== revisionOf(await getMappings(transaction)))
                return { code: 409, message: "Group mappings changed. Reload and try again." };
            const sourceIds = [...new Set(mappings.map(mapping => mapping.scimGroupId))];
            const targetIds = [...new Set(mappings.map(mapping => mapping.permissionGroupId))];
            if (sourceIds.length) {
                const sources = await ScimResource.count({
                    where: { id: { [Op.in]: sourceIds }, type: "Group", deleted: false }, transaction,
                });
                const targets = await PermissionGroup.count({
                    where: { id: { [Op.in]: targetIds }, isDefault: false }, transaction,
                });
                if (sources !== sourceIds.length || targets !== targetIds.length)
                    return { code: 400, message: "Map a synced SCIM group to an existing non-default Nexterm permission group." };
            }
            await ScimGroupMapping.destroy({ where: {}, transaction });
            if (mappings.length) await ScimGroupMapping.bulkCreate(mappings, { transaction });
            return null;
        });
        if (result) return result;
    } catch (error) {
        if (error instanceof UniqueConstraintError || error instanceof ForeignKeyConstraintError)
            return { code: 409, message: "Group mappings changed. Reload and try again." };
        throw error;
    }
    logger.system("SCIM group mappings updated", { by: actorId, count: mappings.length });
    return list();
};

module.exports = { list, replace };
