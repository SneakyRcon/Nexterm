const { BOOLEAN, INTEGER, STRING } = require("sequelize");
const db = require("../utils/database");

module.exports = db.define("scim_settings", {
    id: { type: INTEGER, primaryKey: true },
    enabled: { type: BOOLEAN, allowNull: false, defaultValue: false },
    baseUrl: { type: STRING(2048), allowNull: false },
    issuer: { type: STRING, allowNull: false },
    tokenHash: { type: STRING(64), allowNull: false },
}, { freezeTableName: true, timestamps: false });
