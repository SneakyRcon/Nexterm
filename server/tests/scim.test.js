const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const { mkdtemp, rm } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { once } = require("node:events");
const { test } = require("node:test");
const express = require("express");
const { hash } = require("bcrypt");

const USER = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const token = randomBytes(32).toString("hex");
const issuer = "https://idp.example.test/application/o/nexterm/";
const baseUrl = "https://nexterm.example.test/api/scim/v2";
const scimMime = "application/scim+json";

test("SCIM is opt-in and HTTPS-only off loopback", () => {
    const { loadConfig } = require("../utils/scimConfig");
    assert.equal(loadConfig({}), null);
    assert.throws(() => loadConfig({ SCIM_TOKEN: "short" }), /SCIM_TOKEN/);
    assert.throws(() => loadConfig({ SCIM_TOKEN: token, SCIM_BASE_URL: "http://nexterm.example.test" }), /HTTPS/);
    assert.throws(() => loadConfig({ SCIM_TOKEN: token, SCIM_BASE_URL: baseUrl }), /SCIM_OIDC_ISSUER/);
});

test("SCIM Users and Groups lifecycle over the application routes", async t => {
    const oldCwd = process.cwd();
    const tmp = await mkdtemp(join(tmpdir(), "nexterm-scim-"));
    process.chdir(tmp);
    const env = {
        SCIM_TOKEN: token, SCIM_BASE_URL: baseUrl, SCIM_OIDC_ISSUER: issuer,
        ENCRYPTION_KEY: randomBytes(32).toString("hex"), DB_TYPE: "sqlite", LOG_LEVEL: "error", DEMO_MODE: "false",
    };
    const previousEnv = Object.entries(env).map(([key]) => [key, process.env[key]]);
    Object.assign(process.env, env);

    const db = require("../utils/database");
    let server;
    t.after(async () => {
        if (server) { server.close(); await once(server, "close"); }
        await db.close();
        for (const [key, value] of previousEnv) {
            if (value === undefined) delete process.env[key]; else process.env[key] = value;
        }
        process.chdir(oldCwd);
        await rm(tmp, { recursive: true, force: true });
    });

    const MigrationRunner = require("../utils/migrationRunner");
    const oldMigration = new MigrationRunner();
    const migrationFiles = await oldMigration.getMigrationFiles();
    oldMigration.getMigrationFiles = async () => migrationFiles.filter(name => !name.startsWith("0056-"));
    await oldMigration.runMigrations();
    const password = "local-test-password";
    await db.getQueryInterface().bulkInsert("accounts",
        [{ username: "local-admin", firstName: "Local", lastName: "Admin", password: await hash(password, 4) }]);
    await new MigrationRunner().runMigrations();

    const Account = require("../models/Account");
    const ApiKey = require("../models/ApiKey");
    const Session = require("../models/Session");
    const { findExternalAccount, applyExternalAccount } = require("../utils/externalAccount");
    const { createApiKey } = require("../controllers/apiKey");
    await require("../controllers/oidc").ensureInternalProvider();
    const app = express();
    require("../routes")(app);
    server = app.listen(0, "127.0.0.1");
    await once(server, "listening");
    const origin = `http://127.0.0.1:${server.address().port}`;
    const request = async (path, { method = "GET", data, auth = token, raw, api = false, ...options } = {}) => {
        const res = await fetch(origin + (api ? "/api" : "/api/scim/v2") + path, {
            method,
            headers: {
                ...(auth ? { authorization: `Bearer ${auth}` } : {}),
                ...(data || raw ? { "content-type": api ? "application/json" : scimMime } : {}),
            },
            body: raw ?? (data ? JSON.stringify(data) : undefined),
            ...options,
        });
        return { status: res.status, headers: res.headers, body: res.status === 204 ? undefined : await res.json() };
    };
    const user = (userName, externalId) => ({
        schemas: [USER], userName, externalId, active: true,
        name: { givenName: "Ada", familyName: "Lovelace" }, emails: [{ value: userName, primary: true }],
    });
    const create = (userName, externalId) => request("/Users", { method: "POST", data: user(userName, externalId) });
    const update = (path, ...Operations) => request(path, { method: "PATCH", data: { schemas: [PATCH], Operations } });
    const identity = {
        provider: "oidc:" + issuer, externalId: "stable-oidc-subject",
        username: "ada@example.test", firstName: "Stale", lastName: "Claim",
    };

    await t.test("auth comes before parsing, discovery advertises supported behavior", async () => {
        const denied = await request("/Users", { method: "POST", auth: "", raw: "invalid json" });
        assert.equal(denied.status, 401);
        assert.equal(denied.body.status, "401");
        assert.match(denied.headers.get("content-type"), /application\/scim\+json/);
        assert.equal((await request("/Users", { auth: "wrong" })).status, 401);
        const invalid = await request("/Users", { method: "POST", raw: "{" });
        assert.equal(invalid.status, 400);
        assert.equal(invalid.body.scimType, "invalidSyntax");
        const cfg = await request("/ServiceProviderConfig");
        assert.equal(cfg.body.patch.supported, true);
        assert.equal(cfg.body.bulk.supported, false);
        assert.equal((await request("/ResourceTypes")).body.totalResults, 2);
        assert.equal((await request("/Schemas")).body.totalResults, 3);
    });

    await t.test("existing local accounts stay local and remain usable", async () => {
        assert.equal((await create("LOCAL-ADMIN", "id-admin")).status, 409);
        const login = await request("/auth/login", { method: "POST", data: { username: "local-admin", password }, api: true, auth: "" });
        assert.ok(login.body.token);
        assert.equal((await request("/Users")).body.totalResults, 0);
        const local = await Account.findOne({ where: { username: "local-admin" } });
        assert.equal(Boolean(local.scimManaged), false);
    });

    let ada;
    let group;
    let account;
    let session;
    let apiKey;
    await t.test("creation, filtering, pagination and uniqueness", async () => {
        const created = await create(identity.username, "directory-1");
        assert.equal(created.status, 201);
        ada = created.body;
        assert.equal(created.headers.get("location"), `${baseUrl}/Users/${ada.id}`);
        assert.equal(ada.active, true);
        assert.ok(!("password" in ada));
        assert.equal((await create("ADA@example.test", "directory-2")).body.scimType, "uniqueness");
        assert.equal((await create("other@example.test", "directory-1")).status, 409);
        assert.equal((await create("other@example.test", "directory-2")).status, 201);
        assert.equal((await request("/Users?count=0")).body.totalResults, 2);
        assert.equal((await request("/Users?startIndex=2&count=1")).body.Resources.length, 1);
        const f = q => request("/Users?filter=" + encodeURIComponent(q));
        assert.equal((await f('userName eq "ADA@EXAMPLE.TEST"')).body.Resources[0].id, ada.id);
        assert.equal((await f('externalId eq "directory-1"')).body.Resources[0].id, ada.id);
        assert.equal((await f('userName co "ada"')).body.scimType, "invalidFilter");
        const wrongType = await request("/Users", { method: "POST", data: { ...user("third", "3"), active: "false" } });
        assert.equal(wrongType.status, 400);
    });

    await t.test("only the chosen OIDC issuer can link the managed account", async () => {
        assert.equal((await findExternalAccount({ ...identity, provider: "ldap" })).action, "conflict");
        assert.equal((await findExternalAccount({ ...identity, provider: "oidc:https://other.example.test/" })).action, "conflict");
        const plan = await findExternalAccount(identity);
        assert.equal(plan.action, "link");
        account = await applyExternalAccount(plan, identity);
        assert.equal(account.firstName, "Ada");
        assert.equal((await findExternalAccount({ ...identity, externalId: "different-subject" })).action, "conflict");
        session = await Session.create({ accountId: account.id, ip: "127.0.0.1", userAgent: "test" });
        apiKey = await createApiKey(account.id, { name: "test" });
        assert.equal((await request("/accounts/me", { auth: session.token, api: true })).status, 200);
        assert.equal((await request("/accounts/me", { auth: apiKey.token, api: true })).status, 200);
    });

    await t.test("standard PATCH and Authentik-style PUT keep IDs stable and reject partial invalid writes", async () => {
        const path = "/Users/" + ada.id;
        const failed = await update(path, { op: "replace", path: "name.givenName", value: "Eve" },
            { op: "replace", path: "id", value: "other" });
        assert.equal(failed.body.scimType, "mutability");
        assert.equal((await request(path)).body.name.givenName, "Ada");
        const put = await request(path, {
            method: "PUT", data: { ...user("ada-renamed@example.test", "directory-1"), id: ada.id },
        });
        assert.equal(put.status, 200);
        assert.equal(put.body.id, ada.id);
        const linked = await findExternalAccount({ ...identity, username: put.body.userName });
        assert.equal(linked.account.id, account.id);
        assert.equal(linked.account.username, "ada-renamed@example.test");
        assert.equal((await update(path, { op: "replace", value: { displayName: "Ada L." } })).body.displayName, "Ada L.");
    });

    await t.test("groups use SCIM IDs but do not grant Nexterm permissions", async () => {
        const created = await request("/Groups", { method: "POST", data: {
            schemas: [GROUP], displayName: "Nexterm admins", externalId: "group-1",
        } });
        assert.equal(created.status, 201);
        group = created.body;
        const path = "/Groups/" + group.id;
        const renamed = await update(path, {
            op: "replace", value: { schemas: [GROUP], displayName: "Provisioned group", externalId: "group-1" },
        });
        assert.equal(renamed.body.displayName, "Provisioned group");
        const member = { value: ada.id, type: "User" };
        const added = await update(path, { op: "add", path: "members", value: [member] });
        assert.equal(added.body.members[0].value, ada.id);
        assert.equal((await require("../permissions/engine").getSystemPermissions(account.id)).isAdmin, false);
        assert.equal((await update(path, { op: "remove", path: `members[value eq "${ada.id}"]` })).body.members.length, 0);
        assert.equal((await update(path, { op: "add", path: "members", value: [member] })).status, 200);
    });

    await t.test("suspension and DELETE revoke access while preserving account data", async () => {
        const path = "/Users/" + ada.id;
        assert.equal((await update(path, { op: "replace", path: "active", value: false })).body.active, false);
        assert.equal(await Session.count({ where: { accountId: account.id } }), 0);
        assert.equal(await ApiKey.count({ where: { accountId: account.id } }), 0);
        assert.equal((await request("/accounts/me", { auth: session.token, api: true })).status, 401);
        assert.equal((await request("/accounts/me", { auth: apiKey.token, api: true })).status, 401);
        assert.equal((await findExternalAccount(identity)).action, "conflict");
        await assert.rejects(() => Session.create({ accountId: account.id, ip: "-", userAgent: "-" }), /unavailable/);
        assert.equal((await request(path, { method: "DELETE" })).status, 204);
        assert.equal((await request(path)).status, 404);
        assert.equal((await request("/Groups/" + group.id)).body.members.length, 0);
        assert.ok(await Account.findByPk(account.id));
        assert.equal((await create("ada-renamed@example.test", "different-directory-id")).status, 409);
        const restored = await create("ada-renamed@example.test", "directory-1");
        assert.equal(restored.body.id, ada.id);
        assert.equal(Boolean((await Account.findByPk(account.id)).scimDisabled), false);
        assert.equal((await request("/accounts/me", { auth: apiKey.token, api: true })).status, 401);
        assert.equal((await request("/Groups/" + group.id, { method: "DELETE" })).status, 204);
    });
});
