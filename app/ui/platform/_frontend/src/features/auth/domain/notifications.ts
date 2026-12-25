export const subscriptionTopics = ["RESOURCE_ALERT", "DEPLOYMENT_RESULT"] as const;
export const notificationLevels = ["INFO", "WARNING", "CRITICAL"] as const;
export const notificationChannels = ["INBOX", "EMAIL"] as const;

export type SubscriptionTopic = typeof subscriptionTopics[number];
export type NotificationLevel = typeof notificationLevels[number];
export type NotificationChannel = typeof notificationChannels[number];

export const resourceMessageLevels = {
  RESOURCE_WARNING: "WARNING",
  RESOURCE_CRITICAL: "CRITICAL",
  RESOURCE_RECOVERED: "INFO",
  DEPLOYMENT_SUCCEEDED: "INFO",
  DEPLOYMENT_FAILED: "CRITICAL"
} as const satisfies Record<string, NotificationLevel>;

export type PersonalNotification = {
  id: string;
  createdAt: string;
  readAt?: string;
} & (
  | { type: "GROUP_JOINED" | "GROUP_LEFT"; groupId: string }
  | { type: keyof typeof resourceMessageLevels; resourceId: string; level: NotificationLevel }
  | { type: "PLATFORM" }
);

export const notificationCategories = {
  RESOURCE_ALERT: ["RESOURCE_WARNING", "RESOURCE_CRITICAL", "RESOURCE_RECOVERED"],
  DEPLOYMENT_RESULT: ["DEPLOYMENT_SUCCEEDED", "DEPLOYMENT_FAILED"],
  ACCOUNT_ACCESS: ["GROUP_JOINED", "GROUP_LEFT"]
} as const satisfies Record<string, readonly PersonalNotification["type"][]>;

export type NotificationCategory = keyof typeof notificationCategories;
export type NotificationEvent = typeof notificationCategories[NotificationCategory][number];
export const notificationGroups = Object.keys(notificationCategories) as NotificationCategory[];
export const notificationEvents = Object.values(notificationCategories).flat();

export function messageCategory(type: PersonalNotification["type"]) {
  return notificationGroups.find(key => notificationCategories[key].some(event => event === type));
}

// Both reading and acknowledging use the same predicate. Pagination belongs
// only to the read request, never to the scope of an acknowledgement.
export type NotificationFilter = {
  category?: NotificationCategory;
  type?: NotificationEvent;
  status?: "UNREAD" | "READ";
  q?: string;
  titleTypes?: NotificationEvent[];
};

export function notificationFilter(selection: string | null, read: string | null, search: string,
  titles: Record<NotificationEvent, string>): NotificationFilter {
  const category = notificationGroups.find(key => key === selection);
  const type = notificationEvents.find(key => key === selection);
  const status = read === "unread" ? "UNREAD" : read === "read" ? "READ" : undefined;
  const q = search.trim();
  const matches = q ? notificationEvents.filter(key => titles[key].toLowerCase().includes(q.toLowerCase())) : [];
  return {
    ...(category && { category }), ...(type && { type }), ...(status && { status }),
    ...(q && { q }), ...(matches.length && { titleTypes: matches })
  };
}

export type PersonalNotificationList = {
  unreadByType: Record<NotificationEvent, number>;
  filteredUnreadCount: number;
  totalCount: number;
  unreadCount: number;
  through: string;
  items: PersonalNotification[];
  nextAfter?: string;
};

export type NotificationSubscription = {
  topic: SubscriptionTopic;
  enabled: boolean;
  scope: "ALL" | "SELECTED";
  resourceIds: string[];
  minimumLevel: NotificationLevel;
  channels: NotificationChannel[];
  resourceVersion: number;
};

export type SubscriptionCenter = {
  resources: { id: string; displayName: string }[];
  emailAvailable: boolean;
  items: NotificationSubscription[];
};

export const subscriptionSelectionLimit = 50;

export function subscriptionIssue(rule: NotificationSubscription, center: SubscriptionCenter) {
  if (rule.scope === "ALL" && rule.resourceIds.length) return "selection";
  if (rule.scope === "SELECTED" && ((rule.enabled && !rule.resourceIds.length) ||
    rule.resourceIds.length > subscriptionSelectionLimit || new Set(rule.resourceIds).size !== rule.resourceIds.length ||
    rule.resourceIds.some(id => !center.resources.some(resource => resource.id === id)))) return "selection";
  if ((rule.enabled && !rule.channels.length) || new Set(rule.channels).size !== rule.channels.length ||
    (!center.emailAvailable && rule.channels.includes("EMAIL"))) return "channel";
  return null;
}
