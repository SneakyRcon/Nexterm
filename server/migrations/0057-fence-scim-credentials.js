module.exports = {
    async up(queryInterface, { INTEGER }) {
        for (const table of ["accounts", "sessions", "api_keys"]) {
            if (!(await queryInterface.describeTable(table)).scimRevision)
                await queryInterface.addColumn(table, "scimRevision", { type: INTEGER, allowNull: false, defaultValue: 0 });
        }
    },
};
