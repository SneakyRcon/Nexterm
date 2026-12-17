import { createContext, useCallback, useEffect, useRef, useState } from "react";
import { lazyDialog } from "@/common/utils/lazyDialog.jsx";
import TranslationsReady from "@/common/components/TranslationsReady.jsx";
import { getRequest, getToken, postRequest, sessionRequest } from "@/common/utils/RequestUtil.js";
import { useLocation, useNavigate } from "react-router-dom";
import { useToast } from "@/common/contexts/ToastContext.jsx";
import { isTauri, getActiveServerUrl, setActiveServerUrl } from "@/common/utils/TauriUtil.js";
import { markExplicitLogout } from "@/common/utils/OIDCLogoutUtil.js";
import {
    getServers, getActiveServerId,
    removeServer, updateServerToken, switchServer as switchServerUtil
} from "@/common/utils/ConnectorServers.js";

const LoginDialog = lazyDialog(() => import("@/common/components/LoginDialog"));
const ConnectorSetup = lazyDialog(() => import("@/common/components/ConnectorSetup"));

const PROFILE_REFRESH_MS = 60_000;
const FOCUS_REFRESH_THROTTLE_MS = 1_000;

export const UserContext = createContext({});

export const UserProvider = ({ children }) => {
    const location = useLocation();
    const navigate = useNavigate();

    const isConnectorMode = isTauri();
    const [session, setSession] = useState(() => ({
        token: getToken(),
        serverUrl: isConnectorMode ? getActiveServerUrl() : "",
    }));
    const { token: sessionToken, serverUrl } = session;
    const [firstTimeSetup, setFirstTimeSetup] = useState(false);
    const [user, setUser] = useState(null);
    const [addingServer, setAddingServer] = useState(false);
    const {sendToast} = useToast();
    const profileRequest = useRef(null);
    const loggingOut = useRef(false);

    const changeSession = token => {
        profileRequest.current = null;
        setUser(null);
        setSession({ token, serverUrl: isConnectorMode ? getActiveServerUrl() : "" });
    };

    const updateSessionToken = token => {
        localStorage.removeItem("overrideToken");
        localStorage.setItem("sessionToken", token);
        const activeId = getActiveServerId();
        if (activeId) updateServerToken(activeId, token);
        changeSession(token);
    };

    const refreshProfile = useCallback(async (background = false) => {
        const sessionMatches = () => !loggingOut.current && getToken() === sessionToken
            && (!isConnectorMode || (!!serverUrl && getActiveServerUrl() === serverUrl));
        if (!sessionToken || !sessionMatches()) return;
        if (background && profileRequest.current) return;
        const pending = {};
        profileRequest.current = pending;
        const isCurrent = () => profileRequest.current === pending && sessionMatches();

        try {
            // Pin the URL as well as the token: Connector Setup can temporarily target another server.
            const path = background ? "accounts/me?background=1" : "accounts/me";
            const profile = await sessionRequest(path, "GET", sessionToken, undefined, serverUrl);
            if (!isCurrent()) return;
            if (background) {
                setUser(current => {
                    if (!current || current.id !== profile.id) return current;
                    const permissions = profile.permissions || [];
                    const previous = current.permissions || [];
                    if (current.isAdmin === profile.isAdmin && previous.length === permissions.length
                        && previous.every((permission, index) => permission === permissions[index])) return current;
                    return { ...current, isAdmin: profile.isAdmin, permissions };
                });
            } else {
                setUser(profile);
            }
        } catch (error) {
            if (error.message !== "Unauthorized" || !isCurrent()) return;
            if (localStorage.getItem("overrideToken") === sessionToken)
                localStorage.removeItem("overrideToken");
            else
                localStorage.removeItem("sessionToken");
            setUser(null);
            setSession({ token: getToken(), serverUrl });
        } finally {
            if (profileRequest.current === pending) profileRequest.current = null;
        }
    }, [sessionToken, serverUrl, isConnectorMode]);

    const login = useCallback(() => refreshProfile(), [refreshProfile]);

    const logout = async () => {
        loggingOut.current = true;
        profileRequest.current = null;
        let result = null;
        if (!isConnectorMode) markExplicitLogout();

        try {
            result = await postRequest("auth/logout", { token: sessionToken });
        } catch {}

        if (isConnectorMode) {
            const activeId = getActiveServerId();
            if (activeId) removeServer(activeId);

            const remaining = getServers();
            if (remaining.length > 0) {
                switchServerUtil(remaining[0].id);
                return;
            }

            setActiveServerUrl(null);
            localStorage.removeItem("nexterm_active_server");
        }

        localStorage.removeItem("sessionToken");
        localStorage.removeItem("overrideToken");

        if (!isConnectorMode && result?.logoutUrl) {
            window.location.href = result.logoutUrl;
            return;
        }

        window.location.reload();
    };

    const overrideToken = (token) => {
        localStorage.setItem("overrideToken", token);
        changeSession(token);
    };

    const hasPermission = (permission) =>
        !!user && (user.isAdmin || (user.permissions || []).includes(permission));

    useEffect(() => {
        const searchParams = new URLSearchParams(location.search);
        const tokenFromUrl = searchParams.get('token');
        const error = searchParams.get('error');
        
        if (tokenFromUrl) {
            updateSessionToken(tokenFromUrl);
            navigate('/servers', { replace: true });
        } else if (error) {
            sendToast("Error", error);
        }
    }, [location]);

    useEffect(() => {
        if (!user?.demoExpiresAt) return;
        const timer = setTimeout(logout, Math.max(0, new Date(user.demoExpiresAt).getTime() - Date.now()));
        return () => clearTimeout(timer);
    }, [user?.demoExpiresAt]);

    useEffect(() => () => { profileRequest.current = null; }, []);

    useEffect(() => {
        if (sessionToken) {
            login();
            return;
        }
        if (isConnectorMode && !getActiveServerUrl()) return;

        let active = true;
        getRequest("service/is-fts").then(result => {
            if (active && !getToken()) setFirstTimeSetup(result);
        }).catch(console.error);
        return () => { active = false; };
    }, [session, login, isConnectorMode]);

    const permissionRefreshSupported = user?.permissionRefreshSupported === true;
    useEffect(() => {
        if (!sessionToken || !permissionRefreshSupported || addingServer) return;

        let lastAttempt = 0;
        const refresh = () => {
            const now = Date.now();
            if (document.visibilityState !== "visible" || now - lastAttempt < FOCUS_REFRESH_THROTTLE_MS) return;
            lastAttempt = now;
            refreshProfile(true);
        };
        document.addEventListener("visibilitychange", refresh);
        window.addEventListener("focus", refresh);
        const timer = setInterval(refresh, PROFILE_REFRESH_MS);
        return () => {
            clearInterval(timer);
            document.removeEventListener("visibilitychange", refresh);
            window.removeEventListener("focus", refresh);
        };
    }, [sessionToken, permissionRefreshSupported, addingServer, refreshProfile]);

    return (
        <UserContext.Provider value={{ updateSessionToken, user, sessionToken, firstTimeSetup, login, logout, overrideToken, hasPermission, isConnectorMode, addingServer, setAddingServer }}>
            <TranslationsReady>
                {isConnectorMode ? (
                    <ConnectorSetup open={!sessionToken || addingServer} isAddMode={addingServer} onCancelAdd={() => setAddingServer(false)} />
                ) : (
                    <LoginDialog open={!sessionToken} />
                )}
            </TranslationsReady>
            {children}
        </UserContext.Provider>
    );
};