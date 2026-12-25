import type { EnqueueDeliveryResult, IncomingMessagePayload } from "../contracts";
import { AppError } from "./errors";
import { MAX_KEY_LENGTH, MAX_META_JSON_BYTES, MAX_TEXT_LENGTH, readBoundedBodyText } from "./validation";

export const COMPAT_WEBHOOK_PROVIDERS = ["wecom", "dingtalk", "feishu", "bark", "slack", "discord"] as const;
export type CompatWebhookProvider = (typeof COMPAT_WEBHOOK_PROVIDERS)[number];

export interface WebhookTokenResolution {
  token: string | null;
  source: "header" | "url" | "body" | "none";
  blockedUrlToken: boolean;
}

export interface ParsedCompatWebhook {
  payload: IncomingMessagePayload;
  bodyToken?: string;
}

const textEncoder = new TextEncoder();

const COMPAT_PROVIDER_SET = new Set<string>(COMPAT_WEBHOOK_PROVIDERS);
const SAFE_CONTEXT_META_KEYS = [
  ["source", "upstreamSource"],
  ["timestamp", "timestamp"],
  ["group", "group"],
  ["url", "url"],
  ["level", "level"],
  ["event", "event"],
  ["msgtype", "msgtype"],
  ["msg_type", "msg_type"],
  ["subtitle", "subtitle"],
  ["username", "username"]
] as const;

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const pickNonEmptyString = (value: unknown): string | undefined => {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
};

const pickNestedString = (container: unknown, key: string): string | undefined => {
  if (!isPlainObject(container)) {
    return undefined;
  }
  return pickNonEmptyString(container[key]);
};

const combineTitleAndBody = (title: string | undefined, body: string | undefined): string => {
  const cleanTitle = title?.trim();
  const cleanBody = body?.trim();

  if (cleanTitle && cleanBody) {
    if (cleanBody === cleanTitle || cleanBody.startsWith(cleanTitle)) {
      return cleanBody;
    }
    return `${cleanTitle}\n\n${cleanBody}`;
  }

  return cleanBody || cleanTitle || "";
};

const joinNonEmpty = (parts: Array<string | undefined>, separator = "\n\n"): string =>
  parts
    .map((part) => part?.trim())
    .filter((part): part is string => Boolean(part))
    .join(separator);

const normalizeContentType = (headerValue: string | null): string =>
  (headerValue ?? "").split(";")[0]?.trim().toLowerCase() ?? "";

const extractBearerHeaderToken = (authorizationHeader: string | null): string | null => {
  if (!authorizationHeader || !authorizationHeader.startsWith("Bearer ")) {
    return null;
  }
  const token = authorizationHeader.slice("Bearer ".length).trim();
  return token || null;
};

const parseFormUrlEncoded = (rawText: string): Record<string, string> => {
  const params = new URLSearchParams(rawText);
  const result: Record<string, string> = {};
  for (const [key, value] of params.entries()) {
    result[key] = value;
  }
  return result;
};

const parseJsonObjectOrThrow = (rawText: string): Record<string, unknown> => {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText) as unknown;
  } catch (error) {
    throw new AppError(400, "invalid_json", "请求体必须是合法 JSON。", {
      cause: error instanceof Error ? error.message : String(error)
    });
  }

  if (!isPlainObject(parsed)) {
    throw new AppError(400, "invalid_payload", "请求体必须是对象。");
  }

  return parsed;
};

export const parseStructuredRequestObject = async (request: Request): Promise<Record<string, unknown>> => {
  const rawText = await readBoundedBodyText(request);
  const contentType = normalizeContentType(request.headers.get("Content-Type"));
  if (contentType === "application/x-www-form-urlencoded") {
    return parseFormUrlEncoded(rawText);
  }
  return parseJsonObjectOrThrow(rawText);
};

export const extractBarkBodyToken = (payload: Record<string, unknown>): string | undefined =>
  pickNonEmptyString(payload.device_key) ?? pickNonEmptyString(payload.deviceKey);

const validateOptionalMeta = (meta: unknown): Record<string, unknown> | undefined => {
  if (meta === undefined) {
    return undefined;
  }

  if (!isPlainObject(meta)) {
    throw new AppError(400, "invalid_meta", "meta 必须是对象。");
  }

  if (textEncoder.encode(JSON.stringify(meta)).byteLength > MAX_META_JSON_BYTES) {
    throw new AppError(400, "meta_too_large", "meta 序列化后不能超过 16KB。");
  }

  return meta;
};

const validateOptionalKey = (value: string | undefined, errorCode: string, fieldName: string): string | undefined => {
  if (value && value.length > MAX_KEY_LENGTH) {
    throw new AppError(400, errorCode, `${fieldName} 长度不能超过 ${MAX_KEY_LENGTH} 个字符。`);
  }
  return value;
};

const extractSafeContextMeta = (
  payload: Record<string, unknown>,
  extra?: Record<string, unknown>
): Record<string, unknown> | undefined => {
  const meta: Record<string, unknown> = {};

  if (extra) {
    for (const [key, value] of Object.entries(extra)) {
      if (value !== undefined && value !== null && value !== "") {
        meta[key] = value;
      }
    }
  }

  for (const [sourceKey, targetKey] of SAFE_CONTEXT_META_KEYS) {
    const raw = payload[sourceKey];
    if (typeof raw === "string") {
      const trimmed = raw.trim();
      if (trimmed) {
        meta[targetKey] = trimmed;
      }
    } else if (typeof raw === "number" || typeof raw === "boolean") {
      meta[targetKey] = raw;
    }
  }

  if (Object.keys(meta).length === 0) {
    return undefined;
  }

  if (textEncoder.encode(JSON.stringify(meta)).byteLength > MAX_META_JSON_BYTES) {
    return extra && Object.keys(extra).length > 0 ? extra : undefined;
  }

  return meta;
};

const finalizeMessagePayload = (
  text: string,
  payload: Record<string, unknown>,
  fallbackMeta?: Record<string, unknown>
): IncomingMessagePayload => {
  const cleanText = text.trim();
  if (!cleanText) {
    throw new AppError(400, "missing_text", "text 不能为空。");
  }

  if (cleanText.length > MAX_TEXT_LENGTH) {
    throw new AppError(400, "text_too_long", `text 长度不能超过 ${MAX_TEXT_LENGTH} 个字符。`);
  }

  const traceId = validateOptionalKey(
    pickNonEmptyString(payload.traceId) ?? pickNonEmptyString(payload.trace_id),
    "invalid_trace_id",
    "traceId"
  );
  const dedupeKey = validateOptionalKey(
    pickNonEmptyString(payload.dedupeKey) ??
      pickNonEmptyString(payload.dedupe_key) ??
      pickNonEmptyString(payload.event_id),
    "invalid_dedupe_key",
    "dedupeKey"
  );
  const explicitMeta = validateOptionalMeta(payload.meta);

  return {
    text: cleanText,
    traceId,
    dedupeKey,
    meta: explicitMeta ?? fallbackMeta
  };
};

export const isCompatWebhookProvider = (value: string): value is CompatWebhookProvider =>
  COMPAT_PROVIDER_SET.has(value);

export const resolveWebhookToken = (
  request: Request,
  options: {
    allowUrlToken: boolean;
    pathToken?: string;
    bodyToken?: string;
  }
): WebhookTokenResolution => {
  const headerToken =
    pickNonEmptyString(request.headers.get("X-Webhook-Token")) ??
    extractBearerHeaderToken(request.headers.get("Authorization"));

  if (headerToken) {
    return {
      token: headerToken,
      source: "header",
      blockedUrlToken: false
    };
  }

  const url = new URL(request.url);
  const urlToken =
    pickNonEmptyString(options.pathToken) ??
    pickNonEmptyString(url.searchParams.get("token")) ??
    pickNonEmptyString(url.searchParams.get("key")) ??
    pickNonEmptyString(url.searchParams.get("access_token"));

  if (urlToken) {
    if (options.allowUrlToken) {
      return {
        token: urlToken,
        source: "url",
        blockedUrlToken: false
      };
    }

    return {
      token: null,
      source: "none",
      blockedUrlToken: true
    };
  }

  const bodyToken = pickNonEmptyString(options.bodyToken);
  if (bodyToken) {
    return {
      token: bodyToken,
      source: "body",
      blockedUrlToken: false
    };
  }

  return {
    token: null,
    source: "none",
    blockedUrlToken: false
  };
};

export const sanitizeLogPathname = (pathname: string): string => {
  const segments = pathname.split("/").filter(Boolean);
  if (segments[0] !== "webhook") {
    return pathname;
  }

  if (segments[1] === "compat") {
    if (segments[2] === "bark" && segments.length >= 5 && segments[4] === "push") {
      segments[3] = "***";
      return `/${segments.join("/")}`;
    }

    if (segments.length >= 4 && !(segments[2] === "bark" && segments[3] === "push")) {
      segments[3] = "***";
      return `/${segments.join("/")}`;
    }

    return pathname;
  }

  if (segments.length >= 3) {
    segments[2] = "***";
    return `/${segments.join("/")}`;
  }

  return pathname;
};

export const normalizeGenericWebhookPayload = (input: unknown): IncomingMessagePayload => {
  if (!isPlainObject(input)) {
    throw new AppError(400, "invalid_payload", "请求体必须是对象。");
  }

  const payload = input;
  const title =
    pickNonEmptyString(payload.title) ??
    pickNonEmptyString(payload.subject) ??
    pickNestedString(payload.markdown, "title");

  const directText = typeof payload.text === "string" ? payload.text.trim() : "";
  if (directText) {
    const combinedText = title ? combineTitleAndBody(title, directText) : directText;
    const fallbackMeta = title ? extractSafeContextMeta(payload) : undefined;
    return finalizeMessagePayload(combinedText, payload, fallbackMeta);
  }

  const fallbackBody =
    pickNonEmptyString(payload.message) ??
    pickNonEmptyString(payload.content) ??
    pickNonEmptyString(payload.body) ??
    pickNonEmptyString(payload.desp) ??
    pickNestedString(payload.text, "content") ??
    pickNestedString(payload.content, "text") ??
    pickNestedString(payload.markdown, "text") ??
    pickNestedString(payload.markdown, "content") ??
    pickNestedString(payload.markdown_v2, "content");

  const combinedText = combineTitleAndBody(title, fallbackBody);
  const fallbackMeta = combinedText ? extractSafeContextMeta(payload) : undefined;

  return finalizeMessagePayload(combinedText, payload, fallbackMeta);
};

export const parseGenericWebhookRequest = async (request: Request): Promise<IncomingMessagePayload> => {
  const rawText = await readBoundedBodyText(request);
  const contentType = normalizeContentType(request.headers.get("Content-Type"));

  if (contentType === "text/plain" || contentType === "text/markdown") {
    const cleanText = rawText.trim();
    if (!cleanText) {
      throw new AppError(400, "missing_text", "text 不能为空。");
    }
    if (cleanText.length > MAX_TEXT_LENGTH) {
      throw new AppError(400, "text_too_long", `text 长度不能超过 ${MAX_TEXT_LENGTH} 个字符。`);
    }
    return {
      text: cleanText,
      traceId: undefined,
      dedupeKey: undefined,
      meta: undefined
    };
  }

  if (contentType === "application/x-www-form-urlencoded") {
    return normalizeGenericWebhookPayload(parseFormUrlEncoded(rawText));
  }

  return normalizeGenericWebhookPayload(parseJsonObjectOrThrow(rawText));
};

const extractWeComText = (payload: Record<string, unknown>): string | undefined => {
  const msgtype = pickNonEmptyString(payload.msgtype)?.toLowerCase();

  if (msgtype === "text") {
    return pickNestedString(payload.text, "content");
  }
  if (msgtype === "markdown") {
    return pickNestedString(payload.markdown, "content");
  }
  if (msgtype === "markdown_v2") {
    return pickNestedString(payload.markdown_v2, "content");
  }
  if (msgtype === "news" && isPlainObject(payload.news) && Array.isArray(payload.news.articles)) {
    const lines = payload.news.articles
      .filter(isPlainObject)
      .map((article) =>
        joinNonEmpty(
          [
            pickNonEmptyString(article.title),
            pickNonEmptyString(article.description),
            pickNonEmptyString(article.url) ? `链接: ${pickNonEmptyString(article.url)}` : undefined
          ],
          "\n"
        )
      )
      .filter(Boolean);
    return lines.length > 0 ? lines.join("\n\n") : undefined;
  }

  return (
    pickNestedString(payload.text, "content") ??
    pickNestedString(payload.markdown, "content") ??
    pickNestedString(payload.markdown_v2, "content")
  );
};

const extractDingTalkText = (payload: Record<string, unknown>): string | undefined => {
  const msgtype = pickNonEmptyString(payload.msgtype)?.toLowerCase();

  if (msgtype === "text") {
    return pickNestedString(payload.text, "content");
  }
  if (msgtype === "markdown") {
    return combineTitleAndBody(pickNestedString(payload.markdown, "title"), pickNestedString(payload.markdown, "text"));
  }
  if (msgtype === "link" && isPlainObject(payload.link)) {
    const url = pickNonEmptyString(payload.link.messageUrl);
    return combineTitleAndBody(
      pickNonEmptyString(payload.link.title),
      joinNonEmpty([pickNonEmptyString(payload.link.text), url ? `链接: ${url}` : undefined], "\n")
    );
  }
  if (msgtype === "actioncard" && isPlainObject(payload.actionCard)) {
    const url = pickNonEmptyString(payload.actionCard.singleURL);
    return combineTitleAndBody(
      pickNonEmptyString(payload.actionCard.title),
      joinNonEmpty([pickNonEmptyString(payload.actionCard.text), url ? `链接: ${url}` : undefined], "\n")
    );
  }

  return (
    combineTitleAndBody(pickNestedString(payload.markdown, "title"), pickNestedString(payload.markdown, "text")) ||
    pickNestedString(payload.text, "content")
  );
};

const extractFeishuPostText = (postContainer: unknown): string | undefined => {
  if (!isPlainObject(postContainer)) {
    return undefined;
  }

  const locale =
    (isPlainObject(postContainer.zh_cn) ? postContainer.zh_cn : undefined) ??
    (isPlainObject(postContainer.en_us) ? postContainer.en_us : undefined) ??
    Object.values(postContainer).find(isPlainObject);

  if (!locale) {
    return undefined;
  }

  const title = pickNonEmptyString(locale.title);
  const paragraphs: string[] = [];

  if (Array.isArray(locale.content)) {
    for (const row of locale.content) {
      if (!Array.isArray(row)) {
        continue;
      }
      const rowText = row
        .filter(isPlainObject)
        .map((node) => {
          const rawText = typeof node.text === "string" ? node.text : "";
          const trimmedText = rawText.trim();
          const href = pickNonEmptyString(node.href);
          if (trimmedText && href && trimmedText !== href) {
            return `${trimmedText} (${href})`;
          }
          if (trimmedText) {
            return rawText;
          }
          return href ?? "";
        })
        .join("")
        .trim();
      if (rowText) {
        paragraphs.push(rowText);
      }
    }
  }

  return combineTitleAndBody(title, paragraphs.join("\n")) || undefined;
};

const extractFeishuCardText = (card: unknown): string | undefined => {
  if (!isPlainObject(card)) {
    return undefined;
  }

  const headerTitle = isPlainObject(card.header)
    ? pickNestedString(card.header.title, "content") ?? pickNonEmptyString(card.header.title)
    : undefined;

  const elementTexts: string[] = [];
  if (Array.isArray(card.elements)) {
    for (const element of card.elements) {
      if (!isPlainObject(element)) {
        continue;
      }
      const directContent = pickNonEmptyString(element.content);
      if (directContent) {
        elementTexts.push(directContent);
      }
      const textContent = pickNestedString(element.text, "content");
      if (textContent) {
        elementTexts.push(textContent);
      }
    }
  }

  return combineTitleAndBody(headerTitle, elementTexts.join("\n\n")) || undefined;
};

const extractFeishuText = (payload: Record<string, unknown>): string | undefined => {
  const msgType = pickNonEmptyString(payload.msg_type)?.toLowerCase();
  let content: unknown = payload.content;

  if (typeof content === "string" && content.trim().startsWith("{")) {
    try {
      content = JSON.parse(content) as unknown;
    } catch {
      // Keep original string if not JSON.
    }
  }

  if (msgType === "text") {
    return pickNestedString(content, "text") ?? pickNonEmptyString(content);
  }
  if (msgType === "post" && isPlainObject(content)) {
    return extractFeishuPostText(content.post);
  }
  if (msgType === "interactive") {
    return extractFeishuCardText(payload.card);
  }

  return pickNestedString(content, "text") ?? extractFeishuCardText(payload.card);
};

const extractBarkPayload = (payload: Record<string, unknown>): { text: string; bodyToken?: string } => {
  const bodyToken = extractBarkBodyToken(payload);
  const title = pickNonEmptyString(payload.title);
  const subtitle = pickNonEmptyString(payload.subtitle);
  const body =
    pickNonEmptyString(payload.body) ??
    pickNonEmptyString(payload.text) ??
    pickNonEmptyString(payload.message) ??
    pickNonEmptyString(payload.content);
  const url = pickNonEmptyString(payload.url);

  const header = joinNonEmpty([title, subtitle], "\n");
  let combined = combineTitleAndBody(header || undefined, body);
  if (url && combined && !combined.includes(url)) {
    combined = `${combined}\n链接: ${url}`;
  } else if (url && !combined) {
    combined = url;
  }

  return {
    text: combined,
    bodyToken
  };
};

const extractSlackText = (payload: Record<string, unknown>): string | undefined => {
  const parts: string[] = [];
  const mainText = pickNonEmptyString(payload.text);
  if (mainText) {
    parts.push(mainText);
  }

  if (Array.isArray(payload.attachments)) {
    for (const attachment of payload.attachments) {
      if (!isPlainObject(attachment)) {
        continue;
      }
      const section = joinNonEmpty(
        [
          pickNonEmptyString(attachment.pretext),
          combineTitleAndBody(
            pickNonEmptyString(attachment.title),
            pickNonEmptyString(attachment.text) ?? pickNonEmptyString(attachment.fallback)
          )
        ],
        "\n"
      );
      if (section && !parts.includes(section)) {
        parts.push(section);
      }
    }
  }

  if (parts.length === 0 && Array.isArray(payload.blocks)) {
    for (const block of payload.blocks) {
      if (!isPlainObject(block)) {
        continue;
      }
      const blockText = pickNestedString(block.text, "text");
      if (blockText) {
        parts.push(blockText);
      }
      if (Array.isArray(block.fields)) {
        const fieldLines = block.fields
          .filter(isPlainObject)
          .map((field) => pickNonEmptyString(field.text))
          .filter((line): line is string => Boolean(line));
        if (fieldLines.length > 0) {
          parts.push(fieldLines.join("\n"));
        }
      }
    }
  }

  return parts.length > 0 ? parts.join("\n\n") : undefined;
};

const extractDiscordText = (payload: Record<string, unknown>): string | undefined => {
  const parts: string[] = [];
  const content = pickNonEmptyString(payload.content);
  if (content) {
    parts.push(content);
  }

  if (Array.isArray(payload.embeds)) {
    for (const embed of payload.embeds) {
      if (!isPlainObject(embed)) {
        continue;
      }
      const fieldLines = Array.isArray(embed.fields)
        ? embed.fields
            .filter(isPlainObject)
            .map((field) => {
              const name = pickNonEmptyString(field.name);
              const value = pickNonEmptyString(field.value);
              if (name && value) {
                return `${name}: ${value}`;
              }
              return name ?? value ?? "";
            })
            .filter(Boolean)
        : [];
      const url = pickNonEmptyString(embed.url);
      const body = joinNonEmpty(
        [
          pickNonEmptyString(embed.description),
          fieldLines.length > 0 ? fieldLines.join("\n") : undefined,
          url ? `链接: ${url}` : undefined
        ],
        "\n"
      );
      const section = combineTitleAndBody(pickNonEmptyString(embed.title), body);
      if (section) {
        parts.push(section);
      }
    }
  }

  return parts.length > 0 ? parts.join("\n\n") : undefined;
};

export const parseCompatWebhookPayload = (
  provider: CompatWebhookProvider,
  input: unknown
): ParsedCompatWebhook => {
  if (!isPlainObject(input)) {
    throw new AppError(400, "invalid_payload", "请求体必须是对象。");
  }

  const payload = input;
  const metaExtra = { compatProvider: provider };

  if (provider === "bark") {
    const { text, bodyToken } = extractBarkPayload(payload);
    return {
      payload: finalizeMessagePayload(text, payload, extractSafeContextMeta(payload, metaExtra)),
      bodyToken
    };
  }

  let extracted: string | undefined;
  switch (provider) {
    case "wecom":
      extracted = extractWeComText(payload);
      break;
    case "dingtalk":
      extracted = extractDingTalkText(payload);
      break;
    case "feishu":
      extracted = extractFeishuText(payload);
      break;
    case "slack":
      extracted = extractSlackText(payload);
      break;
    case "discord":
      extracted = extractDiscordText(payload);
      break;
  }

  if (extracted) {
    return {
      payload: finalizeMessagePayload(extracted, payload, extractSafeContextMeta(payload, metaExtra))
    };
  }

  const fallback = normalizeGenericWebhookPayload(payload);
  return {
    payload: {
      ...fallback,
      meta: fallback.meta ? { ...metaExtra, ...fallback.meta } : metaExtra
    }
  };
};

export const parseCompatWebhookRequest = async (
  provider: CompatWebhookProvider,
  request: Request
): Promise<ParsedCompatWebhook> => {
  const payload = await parseStructuredRequestObject(request);
  return parseCompatWebhookPayload(provider, payload);
};

export const buildCompatSuccessBody = (
  provider: CompatWebhookProvider,
  data: EnqueueDeliveryResult
): Record<string, unknown> => {
  switch (provider) {
    case "wecom":
    case "dingtalk":
      return {
        errcode: 0,
        errmsg: "ok",
        data
      };
    case "feishu":
      return {
        code: 0,
        StatusCode: 0,
        msg: "success",
        data
      };
    case "bark":
      return {
        code: 200,
        message: "success",
        timestamp: Math.floor(Date.now() / 1000),
        data
      };
    case "slack":
    case "discord":
      return {
        ok: true,
        code: 200,
        data
      };
  }
};
