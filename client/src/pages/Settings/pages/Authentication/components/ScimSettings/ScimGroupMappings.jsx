import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { mdiAccountGroupOutline, mdiContentSaveOutline, mdiPlus, mdiTrashCanOutline } from "@mdi/js";
import Icon from "@mdi/react";
import Button from "@/common/components/Button";
import { SettingsHeading } from "@/common/components/SettingsDialog/SettingsHeading.jsx";
import { useToast } from "@/common/contexts/ToastContext.jsx";
import { getRequest, putRequest } from "@/common/utils/RequestUtil.js";

const endpoint = "auth/scim/group-mappings";
const key = "settings.authentication.scim.groupMappings.";
const mappingKey = mapping => JSON.stringify([String(mapping.scimGroupId), String(mapping.permissionGroupId)]);
const labelOrder = (left, right) => left.label.localeCompare(right.label);

export const ScimGroupMappings = () => {
    const { t } = useTranslation();
    const { sendToast } = useToast();
    const [data, setData] = useState(null);
    const [mappings, setMappings] = useState([]);
    const [groupId, setGroupId] = useState("");
    const [permissionGroupId, setPermissionGroupId] = useState("");
    const [loading, setLoading] = useState(true);
    const [busy, setBusy] = useState(false);
    const [unavailable, setUnavailable] = useState(false);
    const [error, setError] = useState("");
    const [conflict, setConflict] = useState(false);
    const [retry, setRetry] = useState(0);

    useEffect(() => {
        let cancelled = false;
        getRequest(endpoint).then(response => {
            if (cancelled) return;
            setData(response);
            setMappings(response.mappings);
        }).catch(error => {
            if (cancelled) return;
            if (error?.code === 403) setUnavailable(true);
            else setError("loadError");
        }).finally(() => {
            if (!cancelled) setLoading(false);
        });
        return () => { cancelled = true; };
    }, [retry]);

    if (unavailable) return null;

    const groups = (data?.groups ?? []).map(group => ({ id: group.id, label: group.displayName })).sort(labelOrder);
    const permissionGroups = new Map((data?.permissionGroups ?? []).map(group => [String(group.id), group]));
    const targets = [...permissionGroups.values()].map(group => ({ id: group.id, label: group.name, isAdmin: group.isAdmin })).sort(labelOrder);
    const group = groups.find(item => String(item.id) === groupId);
    const target = targets.find(item => String(item.id) === permissionGroupId);
    const proposal = group && target ? { scimGroupId: group.id, permissionGroupId: target.id } : null;
    const activeKeys = new Set(mappings.map(mappingKey));
    const canAdd = proposal && !activeKeys.has(mappingKey(proposal));
    const dirty = data && (data.mappings.length !== mappings.length || data.mappings.some(item => !activeKeys.has(mappingKey(item))));
    const savedKeys = new Set((data?.mappings ?? []).map(mappingKey));
    const grantsAdmin = target?.isAdmin || mappings.some(item =>
        !savedKeys.has(mappingKey(item)) && permissionGroups.get(String(item.permissionGroupId))?.isAdmin);

    const reload = () => {
        setError("");
        setConflict(false);
        setLoading(true);
        setGroupId("");
        setPermissionGroupId("");
        setRetry(current => current + 1);
    };

    const blocked = busy || conflict;
    const add = () => {
        if (blocked || !canAdd) return;
        setMappings(current => [...current, proposal]);
        setGroupId("");
        setPermissionGroupId("");
    };

    const save = async event => {
        event.preventDefault();
        if (blocked || !dirty) return;
        setBusy(true);
        try {
            const response = await putRequest(endpoint, { mappings, revision: data.revision });
            setData(response);
            setMappings(response.mappings);
            sendToast(t(`${key}title`), t(`${key}saved`));
        } catch (error) {
            if (error?.code === 409) setConflict(true);
            else sendToast(t("common.error"), error?.message || t(`${key}saveError`));
        } finally {
            setBusy(false);
        }
    };

    return (
        <section className="scim-settings__group-mappings">
            <SettingsHeading><Icon path={mdiAccountGroupOutline} size={0.8} />{t(`${key}title`)}</SettingsHeading>
            <p>{t(`${key}description`)}</p>
            {loading ? <p role="status">{t(`${key}loading`)}</p> : error ? (
                <div className="scim-settings__actions">
                    <p role="alert">{t(`${key}${error}`)}</p>
                    <Button type="secondary" text={t(`${key}retry`)}
                            onClick={reload} />
                </div>
            ) : data && (
                <form onSubmit={save} aria-busy={busy}>
                    {conflict && (
                        <div className="scim-settings__actions">
                            <p role="alert">{t(`${key}conflict`)}</p>
                            <Button buttonType="button" type="secondary" text={t(`${key}reload`)} onClick={reload} />
                        </div>
                    )}
                    {mappings.length > 0 && (
                        <ul className="scim-settings__mapping-list">
                            {mappings.map(mapping => {
                                const sourceLabel = groups.find(item => String(item.id) === String(mapping.scimGroupId))?.label
                                    ?? t(`${key}unavailableGroup`, { id: mapping.scimGroupId });
                                const targetLabel = permissionGroups.get(String(mapping.permissionGroupId))?.name
                                    ?? t(`${key}unavailableGroup`, { id: mapping.permissionGroupId });
                                const label = t(`${key}mappingPair`, { source: sourceLabel, target: targetLabel });
                                return (
                                    <li key={mappingKey(mapping)}>
                                        <span>{label}</span>
                                        <Button buttonType="button" type="secondary" icon={mdiTrashCanOutline} disabled={blocked}
                                                title={t(`${key}removeMapping`, { mapping: label })}
                                                onClick={() => setMappings(current => current.filter(item => mappingKey(item) !== mappingKey(mapping)))} />
                                    </li>
                                );
                            })}
                        </ul>
                    )}
                    {groups.length > 0 && targets.length > 0 ? (
                        <div className="scim-settings__add-mapping">
                            <div className="scim-settings__field">
                                <label htmlFor="scim-source-group">{t(`${key}sourceGroup`)}</label>
                                <select id="scim-source-group" value={groupId} onChange={event => setGroupId(event.target.value)} disabled={blocked}>
                                    <option value="">{t(`${key}selectGroup`)}</option>
                                    {groups.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
                                </select>
                            </div>
                            <div className="scim-settings__field">
                                <label htmlFor="scim-permission-group">{t(`${key}targetGroup`)}</label>
                                <select id="scim-permission-group" value={permissionGroupId}
                                        onChange={event => setPermissionGroupId(event.target.value)} disabled={blocked}>
                                    <option value="">{t(`${key}selectGroup`)}</option>
                                    {targets.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
                                </select>
                            </div>
                            <Button buttonType="button" type="secondary" icon={mdiPlus} text={t(`${key}add`)} onClick={add} disabled={blocked || !canAdd} />
                        </div>
                    ) : (
                        <p>{t(`${key}${groups.length ? "noTargets" : "noGroups"}`)}</p>
                    )}
                    {grantsAdmin && <small className="scim-settings__admin-warning" role="status">{t(`${key}adminWarning`)}</small>}
                    <Button buttonType="submit" icon={mdiContentSaveOutline} text={t(`${key}save`)} disabled={blocked || !dirty} />
                </form>
            )}
        </section>
    );
};
