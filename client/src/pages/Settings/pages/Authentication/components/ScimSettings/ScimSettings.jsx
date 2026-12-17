import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { mdiAccountSyncOutline, mdiContentCopy, mdiContentSaveOutline, mdiKey, mdiLink } from "@mdi/js";
import Icon from "@mdi/react";
import Button from "@/common/components/Button";
import Input from "@/common/components/IconInput";
import ToggleSwitch from "@/common/components/ToggleSwitch";
import { SettingsHeading } from "@/common/components/SettingsDialog/SettingsHeading.jsx";
import { useToast } from "@/common/contexts/ToastContext.jsx";
import { getRequest, patchRequest } from "@/common/utils/RequestUtil.js";
import { getBaseUrl } from "@/common/utils/ConnectionUtil.js";
import { ScimGroupMappings } from "./ScimGroupMappings.jsx";
import "./styles.sass";

const endpoint = "auth/scim/settings";
const key = "settings.authentication.scim.";

export const ScimSettings = ({ providers, groupMappingsSupported }) => {
    const { t } = useTranslation();
    const { sendToast } = useToast();
    const [saved, setSaved] = useState(null);
    const [form, setForm] = useState(null);
    const [token, setToken] = useState("");
    const [generated, setGenerated] = useState(false);
    const [busy, setBusy] = useState(false);

    useEffect(() => {
        let cancelled = false;
        getRequest(endpoint).then(settings => {
            if (cancelled) return;
            setSaved(settings);
            const origin = (getBaseUrl() || window.location.origin).replace(/\/$/, "");
            setForm({ enabled: settings.enabled, baseUrl: settings.baseUrl || `${origin}/api/scim/v2`, issuer: settings.issuer });
        }).catch(error => {
            if (!cancelled && error?.code !== 403) sendToast(t("common.error"), t(`${key}loadError`));
        });
        return () => { cancelled = true; };
    }, [sendToast, t]);

    if (!form) return null;

    const change = (field, value) => setForm(previous => ({ ...previous, [field]: value }));
    const generate = () => {
        setToken(Array.from(crypto.getRandomValues(new Uint8Array(32)), byte => byte.toString(16).padStart(2, "0")).join(""));
        setGenerated(true);
    };
    const copy = async () => {
        try {
            await navigator.clipboard.writeText(token);
            sendToast(t(`${key}title`), t(`${key}copied`));
        } catch {
            sendToast(t("common.error"), t(`${key}copyError`));
        }
    };
    const save = async event => {
        event.preventDefault();
        if (busy) return;
        setBusy(true);
        try {
            const changes = {};
            for (const field of ["enabled", "baseUrl", "issuer"])
                if (form[field] !== saved[field]) changes[field] = form[field];
            if (saved.source === "environment") changes.enabled = form.enabled;
            if (token) changes.token = token;
            const result = await patchRequest(endpoint, changes);
            setSaved(result);
            setForm({ enabled: result.enabled, baseUrl: result.baseUrl, issuer: result.issuer });
            setToken("");
            setGenerated(false);
            sendToast(t(`${key}title`), t(`${key}saved`));
        } catch (error) {
            sendToast(t("common.error"), error?.message || t(`${key}saveError`));
        } finally {
            setBusy(false);
        }
    };

    const oidcOptions = [
        { value: "", label: t(`${key}selectIssuer`) },
        ...new Map(providers.filter(provider => provider.enabled && !provider.isInternal)
            .map(provider => [provider.issuer, { value: provider.issuer, label: provider.name }])).values(),
    ];
    const dirty = Boolean(token) || saved.source === "environment" || ["enabled", "baseUrl", "issuer"]
        .some(field => form[field] !== saved[field]);

    return (
        <section className="scim-settings settings-page-section">
            <SettingsHeading><Icon path={mdiAccountSyncOutline} size={0.8} />{t(`${key}title`)}</SettingsHeading>
            <p>{t(`${key}description`)}</p>
            {saved.source === "environment" && <p>{t(`${key}environment`)}</p>}
            {oidcOptions.length === 1 && !saved.issuer && <p>{t(`${key}needsOidc`)}</p>}
            <form onSubmit={save}>
                <div className="scim-settings__toggle">
                    <label htmlFor="scim-enabled">{t(`${key}enabled`)}</label>
                    <ToggleSwitch id="scim-enabled" checked={form.enabled} disabled={busy || (!form.enabled && oidcOptions.length === 1)}
                                  onChange={value => change("enabled", value)} />
                </div>
                <small>{t(`${key}pauseHint`)}</small>
                <div className="scim-settings__field">
                    <label htmlFor="scim-endpoint">{t(`${key}endpoint`)}</label>
                    <Input id="scim-endpoint" type="url" icon={mdiLink} required value={form.baseUrl}
                           setValue={value => change("baseUrl", value)} disabled={busy} />
                </div>
                <div className="scim-settings__field">
                    <label htmlFor="scim-issuer">{t(`${key}issuer`)}</label>
                    {saved.issuer ? (
                        <>
                            <Input id="scim-issuer" icon={mdiLink} value={saved.issuer} disabled />
                            <small>{t(`${key}issuerLocked`)}</small>
                        </>
                    ) : (
                        <select id="scim-issuer" value={form.issuer} onChange={event => change("issuer", event.target.value)}
                                disabled={busy || oidcOptions.length === 1} required>
                            {oidcOptions.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
                        </select>
                    )}
                </div>
                <div className="scim-settings__field">
                    <label htmlFor="scim-token">{t(`${key}token`)}</label>
                    <div className="scim-settings__actions">
                        <Input id="scim-token" type={generated ? "text" : "password"} icon={mdiKey} autoComplete="new-password"
                               value={token} setValue={value => { setToken(value); setGenerated(false); }}
                               placeholder={t(`${key}${saved.hasToken ? "keepToken" : "newToken"}`)} disabled={busy} />
                        <Button buttonType="button" type="secondary" text={t(`${key}generate`)} onClick={generate} disabled={busy} />
                        {generated && <Button buttonType="button" type="secondary" icon={mdiContentCopy}
                                              title={t(`${key}copy`)} onClick={copy} disabled={busy} />}
                    </div>
                    <small>{t(`${key}tokenHint`)}</small>
                </div>
                <Button buttonType="submit" icon={mdiContentSaveOutline} text={t("common.save")}
                        disabled={busy || !dirty || (!saved.issuer && !form.enabled) || !form.issuer || !form.baseUrl || (!saved.hasToken && !token)} />
            </form>
            {groupMappingsSupported && <ScimGroupMappings />}
        </section>
    );
};
