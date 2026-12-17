module.exports = {
    async up(queryInterface, { INTEGER, STRING }) {
        if ((await queryInterface.showAllTables()).includes("scim_group_mappings")) return;
        await queryInterface.createTable("scim_group_mappings", {
            scimGroupId: {
                type: STRING(36), primaryKey: true, allowNull: false,
                references: { model: "scimResources", key: "id" }, onDelete: "CASCADE",
            },
            permissionGroupId: {
                type: INTEGER, primaryKey: true, allowNull: false,
                references: { model: "permission_groups", key: "id" }, onDelete: "CASCADE",
            },
        });
    },
};
