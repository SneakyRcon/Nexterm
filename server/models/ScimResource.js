const { DataTypes } = require("sequelize");
const db = require("../utils/database");

module.exports = db.define("scimResources", {
    id: { type: DataTypes.STRING(36), primaryKey: true },
    type: { type: DataTypes.STRING(8), allowNull: false },
    nameKey: { type: DataTypes.STRING(255), allowNull: false },
    externalId: DataTypes.STRING,
    accountId: DataTypes.INTEGER,
    attributes: { type: DataTypes.JSON, allowNull: false },
    deleted: { type: DataTypes.BOOLEAN, defaultValue: false },
}, { freezeTableName: true });
