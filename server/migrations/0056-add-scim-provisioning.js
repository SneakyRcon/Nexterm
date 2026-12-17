module.exports = {
    async up(queryInterface, { STRING, BOOLEAN, DATE, INTEGER, JSON }) {
        const columns = await queryInterface.describeTable("accounts");
        for (const name of ["scimManaged", "scimDisabled"]) {
            if (!columns[name]) await queryInterface.addColumn("accounts", name, {
                type: BOOLEAN, allowNull: false, defaultValue: false,
            });
        }
        if (!(await queryInterface.showAllTables()).includes("scimResources")) {
            await queryInterface.createTable("scimResources", {
                id: { type: STRING(36), primaryKey: true },
                type: { type: STRING(8), allowNull: false },
                nameKey: { type: STRING(255), allowNull: false },
                externalId: { type: STRING(255), allowNull: true },
                accountId: {
                    type: INTEGER, allowNull: true, unique: true,
                    references: { model: "accounts", key: "id" }, onDelete: "CASCADE",
                },
                attributes: { type: JSON, allowNull: false },
                deleted: { type: BOOLEAN, allowNull: false, defaultValue: false },
                createdAt: { type: DATE, allowNull: false },
                updatedAt: { type: DATE, allowNull: false },
            });
        }
        for (const key of ["nameKey", "externalId"]) {
            const name = `scim_resources_type_${key.toLowerCase()}`;
            if (!(await queryInterface.showIndex("scimResources")).some(index => index.name === name))
                await queryInterface.addIndex("scimResources", ["type", key], { unique: true, name });
        }
    },
};
