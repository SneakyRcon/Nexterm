module.exports = {
    async up(queryInterface, { BOOLEAN, INTEGER, STRING }) {
        if ((await queryInterface.showAllTables()).includes("scim_settings")) return;
        await queryInterface.createTable("scim_settings", {
            id: { type: INTEGER, primaryKey: true },
            enabled: { type: BOOLEAN, allowNull: false, defaultValue: false },
            baseUrl: { type: STRING(2048), allowNull: false },
            issuer: { type: STRING, allowNull: false },
            tokenHash: { type: STRING(64), allowNull: false },
        });
    },
};
