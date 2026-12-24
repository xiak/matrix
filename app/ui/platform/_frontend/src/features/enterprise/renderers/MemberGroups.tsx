"use client";

import { useCallback, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, Button, Dialog, FormField, NativeSelect } from "@ui/xiak";
import { AccountAccessProvider, useAccountAccess, type GroupAccessClient } from "@/features/auth/application/AccountAccessProvider";
import { useGroupMembershipMutation } from "@/features/auth/application/groupMembershipMutation";
import type { GroupAccess } from "@/features/auth/domain/accounts";
import { httpAccountRepository } from "@/features/auth/repositories/httpIamRepository";
import { findActionCapability } from "@/features/auth/scenes/accountAccessScene";
import { useConsoleRead } from "@/features/control-plane/application/useConsoleAccess";
import { ConsoleLink as Link } from "@/features/control-plane/routes/ConsoleNavigation";
import type { Member } from "../domain/enterprise";
import { ReadState } from "./EnterpriseFeedback";
import styles from "./Enterprise.module.css";

type Props = { member: Member; accountId: string; actorId: string; close(): void; done(): void };

async function readGroups(accountId: string, list: GroupAccessClient["list"]) {
  const rows: GroupAccess[] = [];
  const cursors = new Set<string>();
  let after: string | undefined;
  do {
    const page = await list(after);
    if (page.items.some(item => item.group.accountId !== accountId)) throw new Error("INVALID_GROUP_SCOPE");
    rows.push(...page.items);
    after = page.nextAfter ?? undefined;
    if (after && cursors.has(after)) throw new Error("INVALID_GROUP_CURSOR");
    if (after) cursors.add(after);
  } while (after);
  return rows;
}

function mayListMembers(group: GroupAccess) {
  return !!findActionCapability(group.capabilities, "iam.group-membership.list", "GROUP", group.group.id)?.available;
}

// IAM grants group discovery and membership reads independently. Bound the
// automatic fan-out and use the selected group for larger directories.
export function useOrganizationGroups(accountId: string, enabled: boolean, selected: string) {
  const read = useCallback((credential: string) =>
    readGroups(accountId, after => httpAccountRepository.listGroups(credential, accountId, after)), [accountId]);
  const directory = useConsoleRead(read, enabled);
  const groups = directory.value;
  const large = !!groups && groups.length > 8;
  const target = large ? selected : "";
  const members = useCallback(async (credential: string) => {
    const result = new Map<string, Array<{ id: string; name: string }>>();
    for (const group of groups ?? []) {
      const { id, name } = group.group;
      if (!mayListMembers(group) || target && id !== target) continue;
      let after: string | undefined;
      do {
        const page = await httpAccountRepository.listGroupMemberships(credential, accountId, id, after);
        if (page.accountId !== accountId || page.groupId !== id) throw new Error("INVALID_MEMBERSHIP_SCOPE");
        for (const { membership } of page.items) {
          if (membership.accountId !== accountId || membership.groupId !== id) throw new Error("INVALID_MEMBERSHIP_SCOPE");
          const names = result.get(membership.userId) ?? [];
          names.push({ id, name });
          result.set(membership.userId, names);
        }
        after = page.nextAfter ?? undefined;
      } while (after);
    }
    return result;
  }, [accountId, groups, target]);
  const membership = useConsoleRead(members, !!groups && (!large || !!selected));
  return {
    groups: groups?.filter(mayListMembers) ?? [],
    partial: large && !selected || !!groups?.some(item => !mayListMembers(item)),
    byUser: membership.value, error: directory.error ?? membership.error,
    loading: directory.loading || membership.loading, reload: directory.retry
  };
}

function Relationship({ client, group, member, done, close }: Props & { client: GroupAccessClient; group: GroupAccess }) {
  const t = useTranslations("Enterprise");
  const a = useTranslations("AccountAccess");
  const id = group.group.id;
  const canList = mayListMembers(group);
  const command = useGroupMembershipMutation(client, id);
  const read = useCallback(async () => {
    let after: string | undefined;
    do {
      const page = await client.listMemberships(id, after);
      if (page.accountId !== client.accountId || page.groupId !== id) throw new Error("INVALID_MEMBERSHIP_SCOPE");
      const item = page.items.find(entry => entry.membership.userId === member.userId);
      if (item) return item;
      after = page.nextAfter ?? undefined;
    } while (after);
    return null;
  }, [client, id, member.userId]);
  const query = useConsoleRead(read, canList);
  const membership = query.value;
  const canWrite = membership ?
    findActionCapability(membership.capabilities, "iam.group-membership.remove", "GROUP_MEMBERSHIP", membership.membership.id)?.available :
    findActionCapability(group.capabilities, "iam.group-membership.create", "GROUP", id)?.available;
  const locked = !command.ready || !!command.pending || !canWrite || !canList || membership === undefined;
  async function commit() {
    if (locked) return;
    const result = await command.begin(membership ? { operation: "REMOVE", membership: membership.membership } :
      { operation: "CREATE", userId: member.userId });
    if (result.status === "applied" && command.acknowledge()) done();
    else if (result.status === "rejected" && result.reason === "conflict") query.retry();
  }
  return <Dialog open title={t("groupAction")} busy={command.busy} onClose={close} closeLabel={a("cancel")}
    footer={<>
      <Button disabled={command.busy} variant="secondary" onClick={close}>{a("cancel")}</Button>
      {membership !== undefined && !command.pending && <Button disabled={locked} loading={command.busy}
        variant={membership ? "danger" : "primary"} onClick={commit}>{t(membership ? "removeGroup" : "joinGroup")}</Button>}
    </>}>
    <div className={styles.stack}>
      <dl className={styles.facts}>
        <div><dt>{t("member")}</dt><dd>{member.displayName} · {member.loginName}</dd></div>
        <div><dt>{t("group")}</dt><dd>{command.busy ? group.group.name :
          <Link className={styles.link} href={"/console/access/groups/?id=" + encodeURIComponent(id)}>{group.group.name}</Link>}</dd></div>
        <div><dt>{t("policies")}</dt><dd>{group.policyAttachments.map(item => item.policyId).join(", ") || t("noPolicies")}</dd></div>
      </dl>
      {command.pending || command.recoveryError ? <Alert status="warning">{t("pendingGroup")}</Alert> :
        !canList ? <Alert status="warning">{t("denied")}</Alert> :
        membership === undefined ? <ReadState query={query} /> :
        <Alert status={membership ? "warning" : "info"}>{!canWrite ? t("denied") : t(membership ? "removeHint" : "joinHint")}</Alert>}
      {command.error && !command.pending && <Alert status="danger">{a(`errors.${command.error}`)}</Alert>}
    </div>
  </Dialog>;
}

function PickGroup(props: Props) {
  const t = useTranslations("Enterprise");
  const a = useTranslations("AccountAccess");
  const { groups, loading, authorityPending, error, reload } = useAccountAccess();
  const [selection, setSelection] = useState("");
  const [review, setReview] = useState(false);
  const allowed = groups?.canList && groups.accountId === props.accountId && groups.actorPrincipalId === props.actorId;
  const read = useCallback(() => readGroups(props.accountId, after => groups!.list(after)), [groups, props.accountId]);
  const query = useConsoleRead(read, !!allowed);
  const selected = query.value?.find(item => item.group.id === selection);
  if (review && selected && groups && allowed) return <Relationship {...props} client={groups} group={selected} />;
  return <Dialog open title={t("groupAction")} closeLabel={a("cancel")} onClose={props.close}
    loading={loading || authorityPending || query.loading ? t("loading") : undefined}
    footer={<>
      <Button variant="secondary" onClick={props.close}>{a("cancel")}</Button>
      <Button disabled={!selected} onClick={() => setReview(true)}>{t("review")}</Button>
    </>}>
    {error || !allowed ? <Alert status="warning">{error ? a(`errors.${error}`) : t("denied")} <Button variant="ghost" onClick={reload}>{t("reload")}</Button></Alert> :
      !query.value ? <ReadState query={query} /> : !query.value.length ?
        <div className={styles.stack}>{t("noGroups")}{groups?.canCreate && <Link className={styles.link} href="/console/access/create-group/">{t("newGroup")}</Link>}</div> :
        <FormField id="group-target" label={t("chooseGroup", { name: props.member.displayName })} hint={t("groupHint")}>
          <NativeSelect id="group-target" value={selection} onChange={event => setSelection(event.target.value)}>
            <option value="">{t("select")}</option>
            {query.value.map(({ group }) => <option key={group.id} value={group.id}>{group.name}</option>)}
          </NativeSelect>
        </FormField>}
  </Dialog>;
}

export function MemberGroups(props: Props) {
  return <AccountAccessProvider directoryScope="account"><PickGroup {...props} /></AccountAccessProvider>;
}
