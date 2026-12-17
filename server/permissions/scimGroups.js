const { Op } = require("sequelize");
const Account = require("../models/Account");
const ScimGroupMapping = require("../models/ScimGroupMapping");
const ScimResource = require("../models/ScimResource");
const ScimSettings = require("../models/ScimSettings");
const { asAttributes } = require("../utils/scimProtocol");

// Keep directory-derived grants separate from editable local group memberships.
const getScimGroupsByAccount = async accountIds => {
    const result = new Map();
    if (!accountIds.length) return result;
    const mappings = await ScimGroupMapping.findAll();
    if (!mappings.length || !await ScimSettings.findByPk(1, { attributes: ["id"] })) return result;

    const [users, accounts] = await Promise.all([
        ScimResource.findAll({
            attributes: ["id", "accountId"],
            where: { accountId: { [Op.in]: accountIds }, type: "User", deleted: false },
        }),
        Account.findAll({
            attributes: ["id"], where: { id: { [Op.in]: accountIds }, scimManaged: true, scimDisabled: false },
        }),
    ]);

    const active = new Set(accounts.map(account => account.id));
    const accountByScimId = new Map(users.filter(user => active.has(user.accountId))
        .map(user => [user.id, user.accountId]));
    if (!accountByScimId.size) return result;

    const groupIds = [...new Set(mappings.map(mapping => mapping.scimGroupId))];
    const groups = await ScimResource.findAll({
        attributes: ["id", "attributes"], where: { id: { [Op.in]: groupIds }, type: "Group", deleted: false },
    });
    const rolesByGroup = new Map();
    for (const { scimGroupId, permissionGroupId } of mappings) {
        if (!rolesByGroup.has(scimGroupId)) rolesByGroup.set(scimGroupId, []);
        rolesByGroup.get(scimGroupId).push(permissionGroupId);
    }

    for (const group of groups) {
        let members;
        try { members = asAttributes(group)?.members; }
        catch { continue; }
        if (!Array.isArray(members)) continue;
        for (const member of members) {
            if (member?.type !== "User") continue;
            const accountId = accountByScimId.get(member.value);
            if (!accountId) continue;
            if (!result.has(accountId)) result.set(accountId, new Set());
            for (const groupId of rolesByGroup.get(group.id)) result.get(accountId).add(groupId);
        }
    }
    return result;
};

module.exports = { getScimGroupsByAccount };
