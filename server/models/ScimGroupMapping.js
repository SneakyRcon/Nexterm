const { INTEGER, STRING } = require("sequelize");
const db = require("../utils/database");

module.exports = db.define("scim_group_mappings", {
    scimGroupId: { type: STRING(36), primaryKey: true },
    permissionGroupId: { type: INTEGER, primaryKey: true },
}, { freezeTableName: true, timestamps: false });
