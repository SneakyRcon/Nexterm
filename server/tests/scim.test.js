const assert = require("node:assert/strict");
const { randomBytes, createHash } = require("node:crypto");
const { mkdtemp, rm } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { once } = require("node:events");
const { test } = require("node:test");
const express = require("express");
const { hash } = require("bcrypt");

const USER = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
const ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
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
    const bare = "https://idp.example.test";
    assert.equal(loadConfig({ SCIM_TOKEN: token, SCIM_BASE_URL: baseUrl, SCIM_OIDC_ISSUER: bare }).accountProvider, "oidc:" + bare);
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
    oldMigration.getMigrationFiles = async () => migrationFiles.filter(name => !/^(005[6789]|0060)-/.test(name));
    await oldMigration.runMigrations();
    const password = "local-test-password";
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
        provider: "oidc:" + issuer, externalId: "directory-1",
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
        assert.equal(cfg.body.bulk.maxOperations, 100);
        assert.equal((await request("/ResourceTypes")).body.totalResults, 2);
        const schemas = (await request("/Schemas")).body;
        assert.equal(schemas.totalResults, 3);
        const userSchema = schemas.Resources.find(r => r.id === USER);
        assert.equal(userSchema.attributes.find(a => a.name === "photos").subAttributes.find(a => a.name === "value").type, "reference");
        assert.ok(!userSchema.attributes.some(a => ["password", "groups"].includes(a.name)));
    });

    await t.test("SCIM does not take over first-time setup", async () => {
        const denied = await create("staff@example.test", "from-idp");
        assert.equal(denied.status, 409);
        assert.equal(await Account.count(), 0);
        await Account.create({
            username: "local-admin", firstName: "Local", lastName: "Admin", password: await hash(password, 4),
        });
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
    let scimSocket;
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
        assert.equal((await create("ADA@example.test", "directory-2")).body.scimType, "invalidValue");
        assert.equal((await create("ADA@example.test", "directory-1")).body.scimType, "uniqueness");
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

    await t.test("SCIMMY parses compound filters and the database paginates once", async () => {
        const f = q => request("/Users?filter=" + encodeURIComponent(q));
        assert.equal((await f('(userName eq "ADA@EXAMPLE.TEST" or userName eq "other@example.test") and externalId eq "directory-1"')).body.Resources[0].id, ada.id);
        assert.equal((await f('externalId eq "Directory-1" or externalId eq "DiReCtOrY-2"')).body.totalResults, 0);
        assert.equal((await f(USER + ':userName EQ "ADA@EXAMPLE.TEST"')).body.totalResults, 1);
        assert.equal((await f('externalId eq "directory-1" or userName eq s0')).body.scimType, "invalidFilter");
        const extra = await create("pagination@example.test", "pagination-3");
        assert.equal(extra.status, 201);
        const all = (await request("/Users")).body.Resources;
        const page = (await request("/Users?startIndex=2&count=2")).body;
        assert.equal(page.startIndex, 2);
        assert.deepEqual(page.Resources.map(row => row.id), all.slice(1).map(row => row.id));
        const startAfter = (await request("/Users?startIndex=4&count=2")).body;
        assert.equal(startAfter.startIndex, 4);
        assert.equal(startAfter.totalResults, 3);
        assert.deepEqual(startAfter.Resources, []);
        assert.equal((await request("/Users/" + extra.body.id, { method: "DELETE" })).status, 204);
    });

    await t.test("only the chosen OIDC issuer can link the managed account", async () => {
        assert.equal((await findExternalAccount({ ...identity, provider: "ldap" })).action, "conflict");
        assert.equal((await findExternalAccount({ ...identity, provider: "oidc:https://other.example.test/" })).action, "conflict");
        assert.equal((await findExternalAccount({ ...identity, externalId: "different-subject" })).action, "conflict");
        assert.equal((await findExternalAccount({ ...identity, externalId: "not-provisioned", username: "new@example.test" })).action, "provisioning-required");
        const plan = await findExternalAccount({ ...identity, username: "not-the-directory-username@example.test" });
        assert.equal(plan.action, "link");
        account = await applyExternalAccount(plan, identity);
        assert.equal(account.firstName, "Ada");
        assert.equal((await findExternalAccount({ ...identity, externalId: "different-subject" })).action, "conflict");
        session = await Session.create({ accountId: account.id, ip: "127.0.0.1", userAgent: "test" });
        apiKey = await createApiKey(account.id, { name: "test" });
        assert.equal((await request("/accounts/me", { auth: session.token, api: true })).status, 200);
        assert.equal((await request("/accounts/me", { auth: apiKey.token, api: true })).status, 200);
        const { EventEmitter } = require("node:events");
        scimSocket = Object.assign(new EventEmitter(), {
            readyState: 1, OPEN: 1,
            close(code) { this.closeCode = code; this.readyState = 3; this.emit("close"); },
        });
        assert.ok(await require("../middlewares/wsAuth").authenticateToken(scimSocket, session.token));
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

    await t.test("SCIMMY handles enterprise and filtered multivalue PATCH without relaxing account rules", async () => {
        const path = "/Users/" + ada.id;
        const patched = await update(path,
            { op: "replace", path: ENTERPRISE + ":department", value: "Platform" },
            { op: "add", path: "emails", value: { type: "work", value: "work@example.test" } },
            { op: "replace", path: 'emails[type eq "work"].value', value: "platform@example.test" },
            { op: "add", path: "roles", value: [{ value: "administrator" }] });
        assert.equal(patched.status, 200);
        assert.ok(patched.body.schemas.includes(ENTERPRISE));
        assert.equal(patched.body[ENTERPRISE].department, "Platform");
        assert.equal(patched.body.emails.find(e => e.type === "work").value, "platform@example.test");
        assert.equal(patched.body.emails.find(e => !e.type).value, "ada-renamed@example.test");
        assert.equal((await require("../permissions/engine").getSystemPermissions(account.id)).isAdmin, false);
        assert.equal((await update(path, { op: "replace", path: "externalId", value: "new-id" })).body.scimType, "mutability");
        assert.equal((await update(path, { op: "replace", path: "password", value: "forbidden" })).body.scimType, "invalidPath");
        assert.equal((await update(path, { op: "remove", path: "active." })).body.scimType, "invalidPath");
        assert.equal((await update(path, { op: "replace", path: "active", value: "false" })).body.scimType, "invalidValue");
        const persisted = (await request(path)).body;
        assert.equal(persisted.active, true);
        assert.equal(persisted.externalId, "directory-1");
    });

    await t.test("groups use SCIM IDs but do not grant Nexterm permissions", async () => {
        const created = await request("/Groups", { method: "POST", data: {
            schemas: [GROUP], displayName: "Nexterm admins", externalId: "group-1",
        } });
        assert.equal(created.status, 201);
        group = created.body;
        assert.equal((await request("/Groups", { method: "POST", data: {
            schemas: [GROUP], displayName: "Nexterm admins", externalId: "different-group",
        } })).status, 400);
        const path = "/Groups/" + group.id;
        const quotedName = 'Group "quoted"';
        assert.equal((await update(path, { op: "replace", path: "displayName", value: quotedName })).status, 200);
        assert.equal((await request("/Groups?filter=" + encodeURIComponent("displayName eq " + JSON.stringify(quotedName)))).body.Resources[0].id, group.id);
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
        const limit = (await request("/ServiceProviderConfig")).body.bulk.maxOperations;
        const changes = Array.from({ length: limit }, () => ({ op: "add", path: "members", value: [member] }));
        assert.equal((await update(path, ...changes)).status, 200);
        assert.equal((await update(path, ...changes, changes[0])).body.scimType, "invalidSyntax");
    });

    await t.test("suspension and DELETE revoke access while preserving account data", async () => {
        const path = "/Users/" + ada.id;
        assert.equal((await update(path, { op: "replace", path: "active", value: false })).body.active, false);
        assert.equal(await Session.count({ where: { accountId: account.id } }), 0);
        assert.equal(scimSocket.closeCode, 4010);
        assert.equal(await ApiKey.count({ where: { accountId: account.id } }), 0);
        assert.equal((await request("/accounts/me", { auth: session.token, api: true })).status, 401);
        assert.equal((await request("/accounts/me", { auth: apiKey.token, api: true })).status, 401);
        assert.equal((await findExternalAccount(identity)).action, "conflict");
        await assert.rejects(() => Session.create({ accountId: account.id, ip: "-", userAgent: "-" }), /unavailable/);
        assert.equal((await request(path, { method: "DELETE" })).status, 204);
        assert.equal((await request(path)).status, 404);
        assert.equal((await request("/Groups/" + group.id)).body.members.length, 0);
        assert.ok(await Account.findByPk(account.id));
        assert.equal((await create("ada-renamed@example.test", "different-directory-id")).status, 400);
        // Old credentials surviving an in-flight write remain invalid after reactivation.
        const tokenHash = raw => createHash("sha256").update(raw).digest("hex");
        const oldSession = randomBytes(48).toString("hex");
        const oldKey = "nxt_" + randomBytes(32).toString("hex");
        await db.getQueryInterface().bulkInsert("sessions", [{
            accountId: account.id, ip: "-", userAgent: "-", tokenHash: tokenHash(oldSession),
            scimRevision: session.scimRevision, createdAt: new Date(), lastActivity: new Date(),
        }]);
        await db.getQueryInterface().bulkInsert("api_keys", [{
            accountId: account.id, name: "unusable prior revision", prefix: "nxt_", tokenHash: tokenHash(oldKey),
            scimRevision: account.scimRevision, createdAt: new Date(),
        }]);
        const restored = await create("ada-renamed@example.test", "directory-1");
        assert.equal(restored.body.id, ada.id);
        assert.equal(Boolean((await Account.findByPk(account.id)).scimDisabled), false);
        assert.equal((await request("/accounts/me", { auth: apiKey.token, api: true })).status, 401);
        assert.equal((await request("/accounts/me", { auth: oldSession, api: true })).status, 401);
        assert.equal((await request("/accounts/me", { auth: oldKey, api: true })).status, 401);
        const fresh = await Session.create({ accountId: account.id, ip: "-", userAgent: "-" });
        assert.equal((await request("/accounts/me", { auth: fresh.token, api: true })).status, 200);
        assert.equal((await request("/Groups/" + group.id, { method: "DELETE" })).status, 204);
    });
    await t.test("SCIM adopts only a unique exact OIDC link, keeps account data, and can disable it", async () => {
        const linkedUser = async (username, subject, host = issuer) => Account.create({
            username, firstName: "Existing", lastName: "User", password: await hash(password, 4),
            externalProvider: "oidc:" + host, externalId: subject,
        });
        const existing = await linkedUser("old-name@example.test", "existing-subject");
        const perm = require("../permissions/registry").Permission.USERS_VIEW;
        const AccountPermission = require("../models/AccountPermission");
        await AccountPermission.create({ accountId: existing.id, permission: perm, value: "allow" });
        const oldSession = await Session.create({ accountId: existing.id, ip: "-", userAgent: "-" });
        const oldKey = await createApiKey(existing.id, { name: "existing key" });
        let closeCode;
        const { EventEmitter } = require("node:events");
        const beforeAdoption = Object.assign(new EventEmitter(), {
            readyState: 1, OPEN: 1, close(code) { closeCode = code; this.readyState = 3; this.emit("close"); },
        });
        assert.ok(await require("../middlewares/wsAuth").authenticateToken(beforeAdoption, oldSession.token));

        assert.equal((await create(existing.username, "Existing-Subject")).status, 409);
        const otherIssuer = await linkedUser("other-issuer@example.test", "other-issuer-subject", issuer.slice(0, -1));
        assert.equal((await create(otherIssuer.username, otherIssuer.externalId)).status, 409);
        await linkedUser("duplicate-one@example.test", "duplicate-subject");
        await linkedUser("duplicate-two@example.test", "duplicate-subject");
        assert.equal((await create("duplicate-three@example.test", "duplicate-subject")).status, 409);
        assert.equal((await create(otherIssuer.username, existing.externalId)).status, 409);
        assert.equal(Boolean((await Account.findByPk(existing.id)).scimManaged), false);

        const before = await Account.count();
        const adopted = await create("new-name@example.test", existing.externalId);
        assert.equal(adopted.status, 201);
        assert.equal(await Account.count(), before);
        const managed = await Account.findByPk(existing.id);
        assert.equal(managed.username, "new-name@example.test");
        assert.equal(Boolean(managed.scimManaged), true);
        assert.equal(managed.externalId, "existing-subject");
        assert.equal(managed.externalProvider, "oidc:" + issuer);
        assert.ok(await AccountPermission.findOne({ where: { accountId: existing.id, permission: perm } }));
        const viaOidc = await findExternalAccount({ provider: managed.externalProvider, externalId: managed.externalId, username: managed.username });
        assert.equal(viaOidc.account.id, existing.id);
        assert.equal(viaOidc.action, "login");
        assert.equal((await require("../controllers/account").updateExternalLink(existing.id, { allow: false })).code, 403);
        const users = await request("/users/list?search=new-name", { auth: oldSession.token, api: true });
        assert.equal(users.status, 200);
        assert.equal(users.body.users[0].scimManaged, true);
        assert.equal(users.body.users[0].externalId, undefined);
        assert.equal(users.body.users[0].password, undefined);
        assert.equal((await create(managed.username, managed.externalId)).status, 409);
        assert.equal((await update("/Users/" + adopted.body.id, { op: "replace", path: "active", value: false })).status, 200);
        assert.equal(closeCode, 4010);
        assert.equal((await request("/accounts/me", { auth: oldSession.token, api: true })).status, 401);
        assert.equal((await request("/accounts/me", { auth: oldKey.token, api: true })).status, 401);

        const inactive = await linkedUser("inactive-on-adoption@example.test", "inactive-subject");
        const session = await Session.create({ accountId: inactive.id, ip: "-", userAgent: "-" });
        const disabled = await request("/Users", { method: "POST", data: {
            ...user(inactive.username, inactive.externalId), active: false,
        } });
        assert.equal(disabled.status, 201);
        assert.equal(Boolean((await Account.findByPk(inactive.id)).scimDisabled), true);
        assert.equal(await Session.count({ where: { accountId: inactive.id } }), 0);
        assert.equal((await request("/accounts/me", { auth: session.token, api: true })).status, 401);
    });

    await t.test("admin settings use the shared database, preserve existing setup, and rotate tokens live", async () => {
        const path = "/auth/scim/settings";
        const admin = await Account.findOne({ where: { username: "local-admin" } });
        const adminRole = await require("../models/PermissionGroup").findOne({ where: { isAdmin: true } });
        await require("../models/GroupMember").findOrCreate({ where: { accountId: admin.id, groupId: adminRole.id } });
        const delegate = await Account.create({
            username: "settings-admin@example.test", password: await hash(password, 4), firstName: "Settings", lastName: "Admin",
        });
        const delegated = await Session.create({ accountId: delegate.id, ip: "-", userAgent: "-" });
        const impersonated = await Session.create({
            accountId: admin.id, ip: "Admin", userAgent: "-", expiresAt: new Date(Date.now() + 3600000),
        });
        const adminSession = await Session.create({ accountId: admin.id, ip: "-", userAgent: "-" });
        const regularSession = await Session.create({ accountId: account.id, ip: "-", userAgent: "-" });
        const api = (opts = {}) => request(path, { auth: adminSession.token, api: true, ...opts });
        const save = data => api({ method: "PATCH", data });
        await require("../models/AccountPermission").create({
            accountId: delegate.id, permission: require("../permissions/registry").Permission.SETTINGS_AUTH_PROVIDERS, value: "allow",
        });
        await require("../models/OIDCProvider").create({
            name: "Test OIDC", issuer, clientId: "test", redirectUri: "https://nexterm.example.test/api/auth/oidc/callback",
            enabled: true,
        });

        const fallback = await api();
        assert.equal(fallback.headers.get("cache-control"), "no-store");
        assert.deepEqual(fallback.body, { source: "environment", enabled: true, hasToken: true, baseUrl, issuer });
        assert.equal((await api({ auth: regularSession.token })).status, 403);
        assert.equal((await api({ auth: regularSession.token, method: "PATCH", data: { enabled: false } })).status, 403);
        assert.equal((await api({ auth: token })).status, 401);
        const key = await createApiKey(admin.id, { name: "settings check" });
        for (const auth of [delegated.token, impersonated.token, key.token]) {
            assert.equal((await api({ auth })).status, 403);
            assert.equal((await api({ auth, method: "PATCH", data: { enabled: false } })).status, 403);
            const providerList = await request("/auth/providers/admin", { auth, api: true });
            assert.equal(providerList.body.scimSupported, false);
        }
        assert.equal((await save({ token: "short" })).status, 400);
        assert.equal((await save({ token: token + "\n" })).status, 400);
        assert.equal((await save({ baseUrl: "https://nexterm.example.test/not-scim" })).status, 400);
        assert.equal((await save({ issuer: issuer.slice(0, -1) })).status, 409);

        const imported = await save({ enabled: true });
        assert.deepEqual(imported.body, { ...fallback.body, source: "database" });
        const row = await require("../models/ScimSettings").findByPk(1);
        assert.equal(row.tokenHash, createHash("sha256").update(token).digest("hex"));
        assert.equal((await request("/Users")).status, 200);

        const nextToken = randomBytes(32).toString("hex");
        const updatedUrl = "https://new.example.test/api/scim/v2";
        assert.equal((await save({ token: nextToken, baseUrl: updatedUrl })).status, 200);
        assert.equal((await request("/Users")).status, 401);
        assert.equal((await request("/ServiceProviderConfig", { auth: nextToken })).body.meta.location,
            updatedUrl + "/ServiceProviderConfig");
        assert.equal((await request("/ResourceTypes/User", { auth: nextToken })).body.meta.location,
            updatedUrl + "/ResourceTypes/User");
        assert.deepEqual((await api()).body, { ...imported.body, baseUrl: updatedUrl });

        assert.equal((await save({ enabled: false })).body.enabled, false);
        assert.equal((await request("/Users", { auth: nextToken })).status, 404);
        assert.equal((await findExternalAccount(identity)).account.id, account.id);
        assert.equal((await save({ enabled: true })).body.enabled, true);
        assert.equal((await request("/Users", { auth: nextToken })).status, 200);

        const settingsModel = require("../models/ScimSettings");
        await settingsModel.destroy({ where: { id: 1 } });
        delete process.env.SCIM_TOKEN;
        try {
            assert.equal((await api()).body.source, "none");
            assert.equal((await request("/Users")).status, 404);
            const oidcPath = "/auth/providers/admin/oidc";
            const options = { auth: adminSession.token, api: true };
            const providers = await request("/auth/providers/admin", options);
            assert.equal(providers.body.scimProvisioningPolicySupported, true);
            const oidcData = {
                name: "Before provisioning", issuer: "https://before.example.test/", clientId: "before",
                redirectUri: "https://nexterm.example.test/api/auth/oidc/callback", requireScimProvisioning: true,
            };
            const added = await request(oidcPath, { ...options, method: "PUT", data: oidcData });
            assert.equal(added.status, 201);
            const oidcId = oidcPath + "/" + added.body.id;
            const saved = await request(oidcId, options);
            assert.equal(saved.body.requireScimProvisioning, true);
            const newcomer = { ...identity, provider: "oidc:" + oidcData.issuer, username: "new@example.test" };
            assert.equal((await findExternalAccount(newcomer, saved.body)).action, "provisioning-required");
            const linked = await Account.create({
                ...newcomer, externalProvider: newcomer.provider, firstName: "Existing", lastName: "User",
                password: await hash(password, 4),
            });
            assert.equal((await findExternalAccount(newcomer, saved.body)).account.id, linked.id);
            assert.equal((await request(oidcId, { ...options, method: "PATCH", data: { requireScimProvisioning: false } })).status, 200);
            const reopened = await request(oidcId, options);
            assert.equal(reopened.body.requireScimProvisioning, false);
            assert.equal((await findExternalAccount({ ...newcomer, username: "another-new@example.test", externalId: "different-subject" }, reopened.body)).action, "create");
            assert.equal((await save({ baseUrl, issuer, token: nextToken, enabled: false })).status, 400);
            assert.equal((await save({ baseUrl, issuer: issuer.slice(0, -1), token: nextToken, enabled: true })).status, 400);
            const setup = await save({ baseUrl, issuer, token: nextToken, enabled: true });
            assert.deepEqual(setup.body, { source: "database", hasToken: true, enabled: true, issuer, baseUrl });
            assert.equal((await request("/Users", { auth: nextToken })).status, 200);
        } finally {
            process.env.SCIM_TOKEN = token;
        }
    });

    await t.test("background profile refresh does not extend an idle session or API key activity", async () => {
        const local = await Account.findOne({ where: { username: "local-admin" } });
        const lastActivity = new Date(Date.now() - 60000);
        const session = await Session.create({ accountId: local.id, ip: "original", userAgent: "-", lastActivity });
        const profile = (suffix = "", auth = session.token) => request("/accounts/me" + suffix, { api: true, auth });
        const background = await profile("?background=1");
        assert.equal(background.status, 200);
        assert.equal(background.body.permissionRefreshSupported, true);
        assert.equal(background.headers.get("cache-control"), "no-store");
        let row = await Session.findByPk(session.id);
        assert.equal(new Date(row.lastActivity).getTime(), lastActivity.getTime());
        assert.equal(row.ip, "original");

        assert.equal((await profile()).status, 200);
        row = await Session.findByPk(session.id);
        assert.ok(new Date(row.lastActivity) > lastActivity);

        const key = await createApiKey(local.id, { name: "profile activity check" });
        assert.equal((await profile("?background=1", key.token)).status, 200);
        assert.equal((await ApiKey.findOne({ where: { accountId: local.id, name: "profile activity check" } })).lastUsedAt, null);

        await Session.update({ expiresAt: new Date(Date.now() - 1000) }, { where: { id: session.id } });
        assert.equal((await profile("?background=1")).status, 401);
    });

    await t.test("explicit SCIM mappings grant and revoke only directory-derived permission groups", async () => {
        const GroupMember = require("../models/GroupMember");
        const PermissionGroup = require("../models/PermissionGroup");
        const ScimResource = require("../models/ScimResource");
        const { getSystemPermissions } = require("../permissions/engine");
        const { Permission } = require("../permissions/registry");
        const { countAdmins } = require("../utils/permission");
        const mappingPath = "/auth/scim/group-mappings";
        const local = await Account.findOne({ where: { username: "local-admin" } });
        const adminRole = await PermissionGroup.findOne({ where: { isAdmin: true } });
        const defaultRole = await PermissionGroup.findOne({ where: { isDefault: true } });
        await GroupMember.findOrCreate({ where: { accountId: local.id, groupId: adminRole.id } });
        const localSession = await Session.create({ accountId: local.id, ip: "-", userAgent: "-" });
        const localAuth = { api: true, auth: localSession.token };
        const mappingRequest = (opts = {}) => request(mappingPath, { ...localAuth, ...opts });
        const save = async (mappings, revision) => mappingRequest({
            method: "PUT", data: { mappings, revision: revision ?? (await mappingRequest()).body.revision },
        });
        assert.equal((await request("/auth/scim/settings", { ...localAuth, method: "PATCH", data: { token } })).status, 200);

        const delegate = await Account.findOne({ where: { username: "settings-admin@example.test" } });
        const delegateSession = await Session.create({ accountId: delegate.id, ip: "-", userAgent: "-" });
        const delegated = { api: true, auth: delegateSession.token };
        assert.equal((await request("/auth/providers/admin", delegated)).body.scimGroupMappingsSupported, false);
        assert.equal((await mappingRequest({ ...delegated, method: "PUT", data: { mappings: [] } })).status, 403);
        const adminKey = await createApiKey(local.id, { name: "no mapping API key" });
        assert.equal((await mappingRequest({ auth: adminKey.token })).status, 403);
        const impersonated = await Session.create({
            accountId: local.id, ip: "Admin", userAgent: "-", expiresAt: new Date(Date.now() + 3600000),
        });
        assert.equal((await mappingRequest({ auth: impersonated.token })).status, 403);
        assert.equal((await request("/auth/providers/admin", localAuth)).body.scimGroupMappingsSupported, true);

        const person = (await create("scim-role-user@example.test", "scim-role-user")).body;
        const personId = (await ScimResource.findByPk(person.id)).accountId;
        const personSession = await Session.create({ accountId: personId, ip: "-", userAgent: "-" });
        const createGroup = (displayName, externalId) => request("/Groups", { method: "POST",
            data: { schemas: [GROUP], displayName, externalId, members: [{ value: person.id }] },
        });
        const setMembership = (id, members) =>
            update("/Groups/" + id, { op: "replace", path: "members", value: members });
        const source = (await createGroup("nexterm-admins", "scim-role-team")).body;
        const second = (await createGroup("second-admins", "scim-second-team")).body;
        const firstGrant = { scimGroupId: source.id, permissionGroupId: adminRole.id };
        const secondGrant = { ...firstGrant, scimGroupId: second.id };
        const originalAdminCount = await countAdmins();
        const canManage = () => request("/auth/providers/admin", { api: true, auth: personSession.token });
        const profile = () => request("/accounts/me?background=1", { api: true, auth: personSession.token });
        const scimSettingsAccess = () => request("/auth/scim/settings", { api: true, auth: personSession.token });
        assert.equal((await update("/Users/" + person.id, { op: "add", path: "roles", value: [{ value: "Administrator" }] })).status, 200);
        assert.equal((await canManage()).status, 403);
        assert.equal((await save([{ ...firstGrant, scimGroupId: person.id }])).status, 400);
        assert.equal((await save([{ ...firstGrant, permissionGroupId: defaultRole.id }])).status, 400);
        assert.equal((await save([firstGrant, firstGrant])).status, 400);
        const staleRevision = (await mappingRequest()).body.revision;
        assert.equal((await profile()).body.isAdmin, false);
        assert.equal((await save([firstGrant, secondGrant])).status, 200);
        assert.equal((await profile()).body.isAdmin, true);
        assert.equal((await save([], staleRevision)).status, 409);
        assert.equal((await canManage()).status, 200);
        assert.equal((await getSystemPermissions(String(personId))).isAdmin, true);
        assert.equal((await canManage()).body.scimGroupMappingsSupported, false);
        assert.equal((await scimSettingsAccess()).status, 403);
        assert.equal((await mappingRequest({ auth: personSession.token })).status, 403);
        assert.equal((await countAdmins()), originalAdminCount);
        assert.equal(await GroupMember.count({ where: { accountId: personId } }), 0);
        assert.equal((await request("/users/list?search=scim-role-user", localAuth)).body.users[0].groups.some(g => g.id === adminRole.id), true);

        assert.equal((await update("/Groups/" + source.id, { op: "replace", path: "displayName", value: "renamed-admins" })).status, 200);
        assert.equal((await mappingRequest()).body.groups.find(g => g.id === source.id).displayName, "renamed-admins");
        assert.equal((await setMembership(source.id, [])).status, 200);
        assert.equal((await canManage()).status, 200);
        assert.equal((await setMembership(second.id, [])).status, 200);
        assert.equal((await profile()).body.isAdmin, false);
        assert.equal((await canManage()).status, 403);
        assert.equal((await setMembership(source.id, [{ value: person.id }])).status, 200);
        assert.equal((await canManage()).status, 200);
        assert.equal((await update("/Users/" + person.id, { op: "replace", path: "active", value: false })).status, 200);
        assert.equal((await getSystemPermissions(personId)).isAdmin, false);
        assert.equal((await update("/Users/" + person.id, { op: "replace", path: "active", value: true })).status, 200);
        assert.equal((await getSystemPermissions(personId)).isAdmin, true);
        assert.equal((await request("/Groups/" + source.id, { method: "DELETE" })).status, 204);
        const replacement = await createGroup("renamed-admins", "scim-role-team");
        assert.equal(replacement.status, 201);
        assert.notEqual(replacement.body.id, source.id);
        assert.deepEqual((await mappingRequest()).body.mappings, [secondGrant]);
        assert.equal((await getSystemPermissions(personId)).isAdmin, false);
        await GroupMember.create({ accountId: personId, groupId: adminRole.id });
        assert.equal((await save([])).status, 200);
        assert.equal((await getSystemPermissions(personId)).isAdmin, true);
        assert.equal(await GroupMember.count({ where: { accountId: personId, groupId: adminRole.id } }), 1);
        assert.ok((await getSystemPermissions(local.id)).permissions.includes(Permission.SETTINGS_AUTH_PROVIDERS));
    });

});
