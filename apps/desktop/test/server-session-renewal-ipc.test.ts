import type { BbDesktopApi } from "@bb/desktop-contract";
import { generateDpopPrivateJwk } from "@bb/sdk/node";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  createDeviceCredentialStore,
  createDeviceSessionKeeper,
  type DeviceFetch,
  type DeviceSessionKeeper,
} from "../src/device-access.js";
import type { SessionCookieJar } from "../src/local-server-access.js";
import { registerServerSessionRenewalIpc } from "../src/server-session-renewal-ipc.js";

const ORIGIN = "https://box.tail1234.ts.net";
const WINDOW_ID = 42;

const electron = vi.hoisted(() => {
  type Handler = (event: unknown, payload?: unknown) => Promise<unknown>;
  const handlers = new Map<string, Handler>();
  const state: { exposed: unknown; senderOrigin: string } = {
    exposed: null,
    senderOrigin: "",
  };
  return {
    handlers,
    state,
    ipcMain: {
      handle(channel: string, handler: Handler): void {
        handlers.set(channel, handler);
      },
    },
    ipcRenderer: {
      invoke(channel: string, payload?: unknown): Promise<unknown> {
        const handler = handlers.get(channel);
        if (handler === undefined) return new Promise(() => {});
        const mainFrame = { origin: state.senderOrigin };
        return handler(
          { sender: { id: 42, mainFrame }, senderFrame: mainFrame },
          payload,
        );
      },
      on(): void {},
      send(): void {},
    },
    contextBridge: {
      exposeInMainWorld(name: string, api: unknown): void {
        if (name === "bbDesktop") state.exposed = api;
      },
    },
    webFrame: { getZoomFactor: () => 1 },
  };
});

vi.mock("electron", () => ({
  contextBridge: electron.contextBridge,
  ipcMain: electron.ipcMain,
  ipcRenderer: electron.ipcRenderer,
  webFrame: electron.webFrame,
}));

const encryption = {
  isEncryptionAvailable: () => true,
  encryptString: (plain: string) => Buffer.from(plain, "utf8"),
  decryptString: (encrypted: Buffer) => encrypted.toString("utf8"),
};

function memoryFs() {
  const files = new Map<string, Buffer>();
  return {
    async readFile(path: string) {
      const file = files.get(path);
      if (file === undefined) throw new Error("ENOENT");
      return file;
    },
    async rm(path: string) {
      files.delete(path);
    },
    async writeFile(path: string, data: Buffer) {
      files.set(path, data);
    },
  };
}

async function signedInKeeper() {
  const store = createDeviceCredentialStore({
    encryption,
    fs: memoryFs(),
    userDataPath: "/user-data",
  });
  await store.write(ORIGIN, {
    privateJwk: generateDpopPrivateJwk(),
    accessToken: "bbt_old",
    accessTokenExpiresAt: 10_000_000,
    credentialId: "acc_1",
  });
  const fetchImpl = vi.fn<DeviceFetch>(async () =>
    Response.json({
      token: "bbs_child",
      cookieName: "bb_session_443",
      expiresAt: 3_600_000,
    }),
  );
  const cookies: Parameters<SessionCookieJar["set"]>[0][] = [];
  const keeper = createDeviceSessionKeeper({
    cookieJar: {
      async get() {
        return [];
      },
      async set(details) {
        cookies.push(details);
      },
    },
    fetchImpl,
    logWarning: () => {},
    now: () => 0,
    onRevoked: () => {},
    origin: ORIGIN,
    schedule: () => () => {},
    store,
  });
  return { cookies, fetchImpl, keeper };
}

async function loadBridge(
  currentKeeper: () => DeviceSessionKeeper | null,
): Promise<BbDesktopApi> {
  electron.handlers.clear();
  electron.state.exposed = null;
  vi.resetModules();
  process.env.BB_DESKTOP_VERSION = "0.0.0-test";
  registerServerSessionRenewalIpc({
    applicationWindowWebContentsIds: new Set([WINDOW_ID]),
    currentKeeper,
  });
  await import("../src/preload.js");
  const api = electron.state.exposed;
  if (api === null) throw new Error("preload did not expose bbDesktop");
  return api as BbDesktopApi;
}

describe("renewing a window's session through the desktop bridge", () => {
  beforeEach(() => {
    electron.state.senderOrigin = ORIGIN;
  });

  it("renews the session for a bb window showing the signed-in server", async () => {
    const { cookies, keeper } = await signedInKeeper();
    const bridge = await loadBridge(() => keeper);

    expect(await bridge.renewServerSession?.()).toEqual({
      outcome: "renewed",
    });
    expect(cookies).toHaveLength(1);
  }, 30_000);

  it("sends a page from another origin to the code form without renewing", async () => {
    const { cookies, fetchImpl, keeper } = await signedInKeeper();
    const bridge = await loadBridge(() => keeper);
    electron.state.senderOrigin = "https://other.example";

    expect(await bridge.renewServerSession?.()).toEqual({
      outcome: "signed-out",
    });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(cookies).toHaveLength(0);
  }, 30_000);

  it("sends the window to the code form when the server has no device sign-in", async () => {
    const bridge = await loadBridge(() => null);

    expect(await bridge.renewServerSession?.()).toEqual({
      outcome: "signed-out",
    });
  }, 30_000);
});

describe("who may ask for a renewal", () => {
  function renewalHandler() {
    const handler = electron.handlers.get("bb-desktop:renew-server-session");
    if (handler === undefined) throw new Error("renewal handler missing");
    return handler;
  }

  it("refuses a web contents that isn't a bb window", async () => {
    const { fetchImpl, keeper } = await signedInKeeper();
    await loadBridge(() => keeper);
    const mainFrame = { origin: ORIGIN };

    await expect(
      renewalHandler()({
        sender: { id: 7, mainFrame },
        senderFrame: mainFrame,
      }),
    ).rejects.toThrow();
    expect(fetchImpl).not.toHaveBeenCalled();
  }, 30_000);

  it("refuses a frame inside a bb window, even on the server's origin", async () => {
    const { fetchImpl, keeper } = await signedInKeeper();
    await loadBridge(() => keeper);

    await expect(
      renewalHandler()({
        sender: { id: WINDOW_ID, mainFrame: { origin: ORIGIN } },
        senderFrame: { origin: ORIGIN },
      }),
    ).rejects.toThrow();
    expect(fetchImpl).not.toHaveBeenCalled();
  }, 30_000);
});
