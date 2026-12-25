import { describe, expect, it, vi } from "vitest";
import { createApp } from "../src/app";
import type { CloudflareBindings } from "../src/bindings";
import { createAppContext } from "../src/container";
import type { AppContext, AppServices } from "../src/contracts";
import { sanitizeLogPathname } from "../src/lib/webhook-adapter";

const createServices = (): AppServices => ({
  admin: {
    createLoginQrcode: vi.fn(),
    getLoginStatus: vi.fn(),
    verifyLoginCode: vi.fn(),
    activateBot: vi.fn(),
    getBotStatus: vi.fn()
  },
  delivery: {
    enqueueDelivery: vi.fn().mockResolvedValue({
      deliveryId: "delivery-compat-1",
      duplicate: false,
      status: "queued"
    }),
    listDeliveries: vi.fn(),
    getDelivery: vi.fn(),
    replayDelivery: vi.fn(),
    replayDeliveries: vi.fn(),
    deleteCompletedDeliveries: vi.fn(),
    replayFailedRetMinusTwo: vi.fn(),
    compensateStaleQueued: vi.fn(),
    enqueueKeepaliveIfDue: vi.fn(),
    processQueuedDelivery: vi.fn(),
    handleQueueProcessingError: vi.fn()
  },
  health: {
    probe: vi.fn()
  }
});

const createContext = (overrides?: Partial<AppContext["config"]>): AppContext => ({
  config: {
    adminToken: "admin-token",
    webhookSharedToken: "webhook-token",
    webhookAllowUrlToken: true,
    keepalive: {
      enabled: true,
      source: "keepalive",
      intervalHours: 24,
      text: "keepalive"
    },
    ...overrides
  },
  services: createServices()
});

describe("webhook auth & compatibility", () => {
  it("should support Authorization Bearer, query token/key/access_token, and path token auth", async () => {
    const context = createContext();
    const app = createApp(context);

    const cases: Array<{ url: string; headers: Record<string, string> }> = [
      {
        url: "http://localhost/webhook/ci",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer webhook-token"
        }
      },
      {
        url: "http://localhost/webhook/xianyu?token=webhook-token",
        headers: { "Content-Type": "application/json" }
      },
      {
        url: "http://localhost/webhook/xianyu?key=webhook-token",
        headers: { "Content-Type": "application/json" }
      },
      {
        url: "http://localhost/webhook/xianyu?access_token=webhook-token",
        headers: { "Content-Type": "application/json" }
      },
      {
        url: "http://localhost/webhook/xianyu/webhook-token",
        headers: { "Content-Type": "application/json" }
      }
    ];

    for (const item of cases) {
      const response = await app.request(item.url, {
        method: "POST",
        headers: item.headers,
        body: JSON.stringify({ text: "hello" })
      });
      expect(response.status).toBe(202);
    }

    expect(context.services.delivery.enqueueDelivery).toHaveBeenCalledTimes(cases.length);
  });

  it("should reject URL tokens when webhookAllowUrlToken is disabled while still allowing headers", async () => {
    const context = createContext({ webhookAllowUrlToken: false });
    const app = createApp(context);

    const queryRes = await app.request("http://localhost/webhook/xianyu?token=webhook-token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: "hi" })
    });
    expect(queryRes.status).toBe(401);

    const pathRes = await app.request("http://localhost/webhook/xianyu/webhook-token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: "hi" })
    });
    expect(pathRes.status).toBe(401);

    const headerRes = await app.request("http://localhost/webhook/xianyu", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Webhook-Token": "webhook-token"
      },
      body: JSON.stringify({ message: "hi" })
    });
    expect(headerRes.status).toBe(202);

    const barkBodyAuthRes = await app.request("http://localhost/webhook/compat/bark/push", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        device_key: "webhook-token",
        title: "通知",
        body: "正文"
      })
    });
    expect(barkBodyAuthRes.status).toBe(200);
  });

  it("should not fall back to query token when an invalid header token is explicitly provided", async () => {
    const app = createApp(createContext());

    const response = await app.request("http://localhost/webhook/xianyu?token=webhook-token", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Webhook-Token": "wrong-token"
      },
      body: JSON.stringify({ message: "hi" })
    });

    expect(response.status).toBe(401);
    expect(((await response.json()) as { error: string }).error).toBe("unauthorized");
  });

  it("should directly support Ydisks-Xianyu-Helper custom webhook payload via URL token", async () => {
    const context = createContext();
    const app = createApp(context);

    const response = await app.request("http://localhost/webhook/xianyu?token=webhook-token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message: "【付款发货】成功\n\n级别: 提示\n账号: acc-1",
        timestamp: "2026-07-05 12:00:00",
        source: "xianyu-auto-reply"
      })
    });

    expect(response.status).toBe(202);
    expect(context.services.delivery.enqueueDelivery).toHaveBeenCalledWith("xianyu", {
      text: "【付款发货】成功\n\n级别: 提示\n账号: acc-1",
      traceId: undefined,
      dedupeKey: undefined,
      meta: {
        upstreamSource: "xianyu-auto-reply",
        timestamp: "2026-07-05 12:00:00"
      }
    });
  });

  it("should support title combining, fallback JSON fields, snake_case keys, form-urlencoded, and plain text", async () => {
    const context = createContext();
    const app = createApp(context);

    const titleMessageRes = await app.request("http://localhost/webhook/monitor?token=webhook-token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: "磁盘告警",
        message: "使用率达到 92%",
        trace_id: "trace-snake-1",
        dedupe_key: "dedupe-snake-1"
      })
    });
    expect(titleMessageRes.status).toBe(202);
    expect(context.services.delivery.enqueueDelivery).toHaveBeenNthCalledWith(1, "monitor", {
      text: "磁盘告警\n\n使用率达到 92%",
      traceId: "trace-snake-1",
      dedupeKey: "dedupe-snake-1",
      meta: undefined
    });

    const formRes = await app.request("http://localhost/webhook/serverchan?token=webhook-token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "title=Server%E9%85%B1&desp=%E6%9C%8D%E5%8A%A1%E5%B7%B2%E6%81%A2%E5%A4%8D"
    });
    expect(formRes.status).toBe(202);
    expect(context.services.delivery.enqueueDelivery).toHaveBeenNthCalledWith(2, "serverchan", {
      text: "Server酱\n\n服务已恢复",
      traceId: undefined,
      dedupeKey: undefined,
      meta: undefined
    });

    const plainTextRes = await app.request("http://localhost/webhook/script/webhook-token", {
      method: "POST",
      headers: { "Content-Type": "text/plain; charset=utf-8" },
      body: "Backup finished cleanly"
    });
    expect(plainTextRes.status).toBe(202);
    expect(context.services.delivery.enqueueDelivery).toHaveBeenNthCalledWith(3, "script", {
      text: "Backup finished cleanly",
      traceId: undefined,
      dedupeKey: undefined,
      meta: undefined
    });
  });

  it("should support WeCom, DingTalk, Feishu, Bark, Slack, and Discord compat endpoints", async () => {
    const context = createContext();
    const app = createApp(context);

    // 1. WeCom (?key= & ?source=)
    const wecomRes = await app.request("http://localhost/webhook/compat/wecom?key=webhook-token&source=xianyu", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        msgtype: "text",
        text: { content: "企业微信格式通知" }
      })
    });
    expect(wecomRes.status).toBe(200);
    expect(await wecomRes.json()).toMatchObject({ errcode: 0, errmsg: "ok" });
    expect(context.services.delivery.enqueueDelivery).toHaveBeenNthCalledWith(1, "xianyu", {
      text: "企业微信格式通知",
      traceId: undefined,
      dedupeKey: undefined,
      meta: { compatProvider: "wecom", msgtype: "text" }
    });

    // 2. DingTalk (?access_token=, deduplicates headline already at start of text)
    const dingtalkRes = await app.request("http://localhost/webhook/compat/dingtalk?access_token=webhook-token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        msgtype: "markdown",
        markdown: {
          title: "【付款发货】成功",
          text: "【付款发货】成功\n\n订单号: 123456"
        }
      })
    });
    expect(dingtalkRes.status).toBe(200);
    expect(await dingtalkRes.json()).toMatchObject({ errcode: 0, errmsg: "ok" });
    expect(context.services.delivery.enqueueDelivery).toHaveBeenNthCalledWith(2, "dingtalk", {
      text: "【付款发货】成功\n\n订单号: 123456",
      traceId: undefined,
      dedupeKey: undefined,
      meta: { compatProvider: "dingtalk", msgtype: "markdown" }
    });

    // 3. Feishu (path token, strips sign from meta)
    const feishuRes = await app.request("http://localhost/webhook/compat/feishu/webhook-token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        msg_type: "text",
        content: { text: "飞书文本消息" },
        timestamp: "1735100000",
        sign: "super-secret-signature"
      })
    });
    expect(feishuRes.status).toBe(200);
    expect(await feishuRes.json()).toMatchObject({ code: 0, StatusCode: 0, msg: "success" });
    expect(context.services.delivery.enqueueDelivery).toHaveBeenNthCalledWith(3, "feishu", {
      text: "飞书文本消息",
      traceId: undefined,
      dedupeKey: undefined,
      meta: { compatProvider: "feishu", msg_type: "text", timestamp: "1735100000" }
    });

    // 4. Bark (/push with device_key auth in body, strips device_key from meta)
    const barkRes = await app.request("http://localhost/webhook/compat/bark/push", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        device_key: "webhook-token",
        title: "闲鱼通知",
        body: "收到一笔新订单",
        group: "xianyu",
        url: "https://example.com/order/1"
      })
    });
    expect(barkRes.status).toBe(200);
    expect(await barkRes.json()).toMatchObject({ code: 200, message: "success" });
    expect(context.services.delivery.enqueueDelivery).toHaveBeenNthCalledWith(4, "bark", {
      text: "闲鱼通知\n\n收到一笔新订单\n链接: https://example.com/order/1",
      traceId: undefined,
      dedupeKey: undefined,
      meta: { compatProvider: "bark", group: "xianyu", url: "https://example.com/order/1" }
    });

    // 5. Slack (attachments)
    const slackRes = await app.request("http://localhost/webhook/compat/slack/webhook-token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        attachments: [{ title: "Deploy", text: "v2.0 live" }]
      })
    });
    expect(slackRes.status).toBe(200);
    expect(await slackRes.json()).toMatchObject({ ok: true, code: 200 });
    expect(context.services.delivery.enqueueDelivery).toHaveBeenNthCalledWith(5, "slack", {
      text: "Deploy\n\nv2.0 live",
      traceId: undefined,
      dedupeKey: undefined,
      meta: { compatProvider: "slack" }
    });

    // 6. Discord (content + embeds)
    const discordRes = await app.request("http://localhost/webhook/compat/discord?token=webhook-token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        embeds: [
          {
            title: "Alert",
            description: "High CPU",
            fields: [{ name: "Host", value: "node-1" }]
          }
        ]
      })
    });
    expect(discordRes.status).toBe(200);
    expect(await discordRes.json()).toMatchObject({ ok: true, code: 200 });
    expect(context.services.delivery.enqueueDelivery).toHaveBeenNthCalledWith(6, "discord", {
      text: "Alert\n\nHigh CPU\nHost: node-1",
      traceId: undefined,
      dedupeKey: undefined,
      meta: { compatProvider: "discord" }
    });

    // 7. Feishu post & Bark path token + custom source
    const feishuPostRes = await app.request("http://localhost/webhook/compat/feishu?token=webhook-token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        msg_type: "post",
        content: {
          post: {
            zh_cn: {
              title: "发布报告",
              content: [[{ tag: "text", text: "全部检查通过 " }, { tag: "a", text: "详情", href: "https://example.com" }]]
            }
          }
        }
      })
    });
    expect(feishuPostRes.status).toBe(200);
    expect(context.services.delivery.enqueueDelivery).toHaveBeenNthCalledWith(7, "feishu", {
      text: "发布报告\n\n全部检查通过 详情 (https://example.com)",
      traceId: undefined,
      dedupeKey: undefined,
      meta: { compatProvider: "feishu", msg_type: "post" }
    });

    const barkPathRes = await app.request("http://localhost/webhook/compat/bark/webhook-token/push?source=xianyu", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: "【付款发货】成功",
        body: "【付款发货】成功\n\n订单已完成"
      })
    });
    expect(barkPathRes.status).toBe(200);
    expect(context.services.delivery.enqueueDelivery).toHaveBeenNthCalledWith(8, "xianyu", {
      text: "【付款发货】成功\n\n订单已完成",
      traceId: undefined,
      dedupeKey: undefined,
      meta: { compatProvider: "bark" }
    });
  });

  it("should authenticate Bark /push before payload validation and return 404 for unknown compat provider", async () => {
    const app = createApp(createContext());

    const unauthBark = await app.request("http://localhost/webhook/compat/bark/push", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    });
    expect(unauthBark.status).toBe(401);

    const unauthUnknown = await app.request("http://localhost/webhook/compat/unknown", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "hi" })
    });
    expect(unauthUnknown.status).toBe(401);

    const authUnknown = await app.request("http://localhost/webhook/compat/unknown?token=webhook-token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "hi" })
    });
    expect(authUnknown.status).toBe(404);
    expect(((await authUnknown.json()) as { error: string }).error).toBe("unsupported_webhook_provider");
  });

  it("should redact path tokens in error logs", async () => {
    expect(sanitizeLogPathname("/webhook/xianyu/secret-token")).toBe("/webhook/xianyu/***");
    expect(sanitizeLogPathname("/webhook/compat/feishu/secret-token")).toBe("/webhook/compat/feishu/***");
    expect(sanitizeLogPathname("/webhook/compat/bark/secret-token/push")).toBe("/webhook/compat/bark/***/push");
    expect(sanitizeLogPathname("/webhook/compat/bark/push")).toBe("/webhook/compat/bark/push");
    expect(sanitizeLogPathname("/webhook/github")).toBe("/webhook/github");

    const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const context = createContext();
    context.services.delivery.enqueueDelivery = vi.fn().mockRejectedValue(new Error("boom"));
    const app = createApp(context);

    const response = await app.request("http://localhost/webhook/xianyu/webhook-token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: "hello" })
    });

    expect(response.status).toBe(500);
    expect(consoleErrorSpy).toHaveBeenCalledWith(
      "[http] internal_error",
      expect.objectContaining({
        path: "/webhook/xianyu/***"
      })
    );
    consoleErrorSpy.mockRestore();
  });

  it("should parse WEBHOOK_ALLOW_URL_TOKEN binding in createAppContext", () => {
    const baseEnv = {
      DB: {} as D1Database,
      NOTIFICATION_QUEUE: {} as Queue<{ deliveryId: string }>,
      ADMIN_TOKEN: "admin-token",
      WEBHOOK_SHARED_TOKEN: "webhook-token",
      BOT_STATE_ENC_KEY: "enc-secret"
    } satisfies CloudflareBindings;

    expect(createAppContext(baseEnv).config.webhookAllowUrlToken).toBe(true);
    expect(
      createAppContext({ ...baseEnv, WEBHOOK_ALLOW_URL_TOKEN: "false" }).config.webhookAllowUrlToken
    ).toBe(false);
    expect(() =>
      createAppContext({ ...baseEnv, WEBHOOK_ALLOW_URL_TOKEN: "maybe" })
    ).toThrow(/WEBHOOK_ALLOW_URL_TOKEN/);
  });
});
