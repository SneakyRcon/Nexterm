// Most sockets join a managed remote session. Track authenticated sockets as
// well so deprovisioning also closes standalone AI and tunnel connections.
const sockets = new Map();

const trackScimSocket = (accountId, ws) => {
    if (ws.readyState !== ws.OPEN) return;
    if (!sockets.has(accountId)) sockets.set(accountId, new Set());
    const accountSockets = sockets.get(accountId);
    accountSockets.add(ws);
    ws.once("close", () => {
        accountSockets.delete(ws);
        if (!accountSockets.size && sockets.get(accountId) === accountSockets) sockets.delete(accountId);
    });
};

const disconnectScimSockets = accountId => {
    const accountSockets = sockets.get(accountId);
    sockets.delete(accountId);
    for (const ws of accountSockets || []) {
        if (ws.readyState === ws.OPEN) ws.close(4010, "Account disabled");
    }
};

module.exports = { trackScimSocket, disconnectScimSockets };
