module.exports = {
    async up(queryInterface, { BOOLEAN }) {
        const columns = await queryInterface.describeTable("oidc_providers");
        if (!columns.requireScimProvisioning) await queryInterface.addColumn("oidc_providers", "requireScimProvisioning", {
            type: BOOLEAN, allowNull: false, defaultValue: false,
        });
    },
};
