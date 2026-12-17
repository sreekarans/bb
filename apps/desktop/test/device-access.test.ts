import { createNodeDpopSigner, generateDpopPrivateJwk } from "@bb/sdk/node";
import { describe, expect, it, vi, type Mock } from "vitest";
import { z } from "zod";
import {
  createDeviceCredentialStore,
  createDeviceSessionKeeper,
  nextKeepAliveDelayMs,
  pairDevice,
  refreshDeviceSession,
  sendDpopRequest,
  serverSessionRenewalResult,
  type DeviceCredentialFs,
  type DeviceFetch,
  type StoredDeviceCredential,
} from "../src/device-access.js";
import type { SessionCookieJar } from "../src/local-server-access.js";

const ORIGIN = "https://box.tail1234.ts.net";

function memoryFs(): DeviceCredentialFs & { files: Map<string, Buffer> } {
  const files = new Map<string, Buffer>();
  return {
    files,
    async readFile(path) {
      const file = files.get(path);
      if (file === undefined) throw new Error("ENOENT");
      return file;
    },
    async rm(path) {
      files.delete(path);
    },
    async writeFile(path, data) {
      files.set(path, data);
    },
  };
}

const reversibleEncryption = {
  isEncryptionAvailable: () => true,
  encryptString: (plain: string) =>
    Buffer.from([...plain].reverse().join(""), "utf8"),
  decryptString: (encrypted: Buffer) =>
    [...encrypted.toString("utf8")].reverse().join(""),
};

function store(fs = memoryFs()) {
  return {
    fs,
    store: createDeviceCredentialStore({
      encryption: reversibleEncryption,
      fs,
      userDataPath: "/user-data",
    }),
  };
}

function credential(
  overrides: Partial<StoredDeviceCredential> = {},
): StoredDeviceCredential {
  return {
    privateJwk: generateDpopPrivateJwk(),
    accessToken: "bbt_old",
    accessTokenExpiresAt: 10_000_000,
    credentialId: "acc_1",
    ...overrides,
  };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function proofPayload(proof: string | null): Record<string, unknown> {
  if (proof === null) throw new Error("expected a DPoP proof");
  return z
    .record(z.string(), z.unknown())
    .parse(
      JSON.parse(
        Buffer.from(proof.split(".")[1]!, "base64url").toString("utf8"),
      ),
    );
}

function cookieJar(): SessionCookieJar & {
  sets: Parameters<SessionCookieJar["set"]>[0][];
} {
  const sets: Parameters<SessionCookieJar["set"]>[0][] = [];
  return {
    sets,
    async get() {
      return [];
    },
    async set(details) {
      sets.push(details);
    },
  };
}

describe("device credential store", () => {
  it("keeps one encrypted key per origin and deletes the file once empty", async () => {
    const { fs, store: deviceStore } = store();
    const first = credential();
    await deviceStore.write(`${ORIGIN}/some/path`, first);
    await deviceStore.write(
      "http://192.168.1.5:38886",
      credential({ credentialId: "acc_2" }),
    );
    expect(await deviceStore.read(ORIGIN)).toEqual(first);
    expect(
      [...fs.files.values()][0]?.toString("utf8").includes(first.accessToken),
    ).toBe(false);
    await deviceStore.remove(ORIGIN);
    expect(await deviceStore.read(ORIGIN)).toBeNull();
    expect(
      (await deviceStore.read("http://192.168.1.5:38886"))?.credentialId,
    ).toBe("acc_2");
    await deviceStore.remove("http://192.168.1.5:38886");
    expect(fs.files.size).toBe(0);
  });
});

describe("keep-alive timing", () => {
  it("wakes for whichever comes first: token renewal or the WebView cookie re-mint", () => {
    expect(
      nextKeepAliveDelayMs({
        now: 0,
        accessTokenExpiresAt: 60 * 60_000,
        cookieExpiresAt: 60 * 60_000,
      }),
    ).toBe(45 * 60_000);
    expect(
      nextKeepAliveDelayMs({
        now: 0,
        accessTokenExpiresAt: 10 * 60_000,
        cookieExpiresAt: 60 * 60_000,
      }),
    ).toBe(9 * 60_000);
    expect(
      nextKeepAliveDelayMs({
        now: 0,
        accessTokenExpiresAt: 1_000,
        cookieExpiresAt: 60 * 60_000,
      }),
    ).toBe(5_000);
  });
});

describe("DPoP requests", () => {
  it("retries once with a fresh proof when the server rejects the proof", async () => {
    const fetchImpl = vi
      .fn<DeviceFetch>()
      .mockResolvedValueOnce(
        json({ code: "invalid_dpop_proof", message: "time_window" }, 401),
      )
      .mockResolvedValueOnce(json({ ok: true }));
    const response = await sendDpopRequest({
      accessToken: "bbt_live",
      bindAccessToken: true,
      fetchImpl,
      method: "GET",
      signer: createNodeDpopSigner(generateDpopPrivateJwk()),
      url: `${ORIGIN}/api/v1/projects`,
    });
    expect(response.status).toBe(200);
    const proofs = fetchImpl.mock.calls.map(([, init]) =>
      new Headers(init?.headers).get("dpop"),
    );
    expect(proofs[0]).not.toBe(proofs[1]);
  });
});

describe("pairing and keeping a direct server sign-in alive", () => {
  it("pairs with a proof but no token, then stores the key with the bound token", async () => {
    const { store: deviceStore } = store();
    const fetchImpl = vi.fn<DeviceFetch>(async () =>
      json({
        kind: "device",
        credential: { id: "acc_9" },
        accessToken: "bbt_new",
        accessTokenExpiresAt: 3_600_000,
      }),
    );
    const result = await pairDevice({
      code: "ABCDE-FGHJK",
      fetchImpl,
      label: "bb desktop on mac",
      origin: ORIGIN,
      store: deviceStore,
    });
    expect(result.ok).toBe(true);
    const [url, init] = fetchImpl.mock.calls[0] ?? [];
    expect(url).toBe(`${ORIGIN}/api/v1/access/pairings/redeem`);
    const headers = new Headers(init?.headers);
    expect(headers.get("authorization")).toBeNull();
    expect(proofPayload(headers.get("dpop"))).toMatchObject({
      htm: "POST",
      htu: `${ORIGIN}/api/v1/access/pairings/redeem`,
    });
    expect(await deviceStore.read(ORIGIN)).toMatchObject({
      accessToken: "bbt_new",
      credentialId: "acc_9",
    });
  });

  it("renews a nearly expired token without binding it, then mints a Secure WebView cookie bound to the new token", async () => {
    const { store: deviceStore } = store();
    await deviceStore.write(
      ORIGIN,
      credential({ accessTokenExpiresAt: 30_000 }),
    );
    const fetchImpl = vi.fn<DeviceFetch>(async (url) =>
      url.endsWith("/api/v1/access/token")
        ? json({
            accessToken: "bbt_renewed",
            accessTokenExpiresAt: 3_600_000,
            sessionExpiresAt: 99,
          })
        : json({
            token: "bbs_child",
            cookieName: "bb_session_443",
            expiresAt: 3_600_000,
          }),
    );
    const jar = cookieJar();
    const outcome = await refreshDeviceSession({
      cookieExpiresAt: null,
      cookieJar: jar,
      fetchImpl,
      now: () => 0,
      origin: ORIGIN,
      store: deviceStore,
    });
    expect(outcome).toEqual({
      kind: "active",
      accessTokenExpiresAt: 3_600_000,
      cookieExpiresAt: 3_600_000,
    });
    const [renewal, mint] = fetchImpl.mock.calls.map(
      ([, init]) => new Headers(init?.headers),
    );
    expect(renewal?.get("authorization")).toBe("DPoP bbt_old");
    expect(proofPayload(renewal?.get("dpop") ?? null).ath).toBeUndefined();
    expect(mint?.get("authorization")).toBe("DPoP bbt_renewed");
    expect(proofPayload(mint?.get("dpop") ?? null).ath).toEqual(
      expect.any(String),
    );
    expect(jar.sets).toEqual([
      expect.objectContaining({
        name: "bb_session_443",
        value: "bbs_child",
        httpOnly: true,
        secure: true,
        url: ORIGIN,
      }),
    ]);
  });

  it("forgets a revoked sign-in so the window asks for a new code", async () => {
    const { store: deviceStore } = store();
    await deviceStore.write(ORIGIN, credential({ accessTokenExpiresAt: 0 }));
    const fetchImpl = vi.fn<DeviceFetch>(async () =>
      json({ code: "unauthenticated", message: "revoked" }, 401),
    );
    const outcome = await refreshDeviceSession({
      cookieExpiresAt: null,
      cookieJar: cookieJar(),
      fetchImpl,
      now: () => 0,
      origin: ORIGIN,
      store: deviceStore,
    });
    expect(outcome).toEqual({ kind: "revoked" });
    expect(await deviceStore.read(ORIGIN)).toBeNull();
  });

  it("leaves a fresh cookie and token alone", async () => {
    const { store: deviceStore } = store();
    await deviceStore.write(ORIGIN, credential());
    const fetchImpl = vi.fn<DeviceFetch>();
    const outcome = await refreshDeviceSession({
      cookieExpiresAt: 60 * 60_000,
      cookieJar: cookieJar(),
      fetchImpl,
      now: () => 0,
      origin: ORIGIN,
      store: deviceStore,
    });
    expect(outcome.kind).toBe("active");
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});

describe("renewing the window's session when it lands on the sign-in screen", () => {
  function keeper(args: {
    fetchImpl: DeviceFetch;
    jar: SessionCookieJar;
    deviceStore: ReturnType<typeof store>["store"];
  }) {
    return createDeviceSessionKeeper({
      cookieJar: args.jar,
      fetchImpl: args.fetchImpl,
      logWarning: () => {},
      now: () => 0,
      onRevoked: () => {},
      origin: ORIGIN,
      schedule: () => () => {},
      store: args.deviceStore,
    });
  }

  const mintedCookie = () =>
    json({
      token: "bbs_child",
      cookieName: "bb_session_443",
      expiresAt: 3_600_000,
    });

  it("mints a new window cookie even when the last one has not expired yet", async () => {
    const { store: deviceStore } = store();
    await deviceStore.write(ORIGIN, credential());
    const fetchImpl = vi.fn<DeviceFetch>(async () => mintedCookie());
    const jar = cookieJar();
    const sessionKeeper = keeper({ fetchImpl, jar, deviceStore });
    await sessionKeeper.refresh();
    await sessionKeeper.refresh();
    expect(jar.sets).toHaveLength(1);

    const outcome = await sessionKeeper.renewBrowserSession();

    expect(outcome.kind).toBe("active");
    expect(jar.sets).toHaveLength(2);
  });

  it("reports a failure while the network is down, then renews once it is back", async () => {
    const { store: deviceStore } = store();
    await deviceStore.write(ORIGIN, credential());
    let online = false;
    const fetchImpl = vi.fn<DeviceFetch>(async () => {
      if (!online) throw new Error("net::ERR_NETWORK_CHANGED");
      return mintedCookie();
    });
    const jar = cookieJar();
    const sessionKeeper = keeper({ fetchImpl, jar, deviceStore });

    const offline = await sessionKeeper.renewBrowserSession();
    online = true;
    const back = await sessionKeeper.renewBrowserSession();

    expect(serverSessionRenewalResult(offline)).toEqual({ outcome: "failed" });
    expect(serverSessionRenewalResult(back)).toEqual({ outcome: "renewed" });
    expect(jar.sets).toHaveLength(1);
    expect(await deviceStore.read(ORIGIN)).not.toBeNull();
  });

  it("sends the window to the code form only when this computer has no sign-in or the server revoked it", async () => {
    const { store: emptyStore } = store();
    const noCredential = await keeper({
      fetchImpl: vi.fn<DeviceFetch>(),
      jar: cookieJar(),
      deviceStore: emptyStore,
    }).renewBrowserSession();

    const { store: revokedStore } = store();
    await revokedStore.write(ORIGIN, credential());
    const revoked = await keeper({
      fetchImpl: vi.fn<DeviceFetch>(async () =>
        json({ code: "unauthenticated", message: "revoked" }, 401),
      ),
      jar: cookieJar(),
      deviceStore: revokedStore,
    }).renewBrowserSession();

    expect(serverSessionRenewalResult(noCredential)).toEqual({
      outcome: "signed-out",
    });
    expect(serverSessionRenewalResult(revoked)).toEqual({
      outcome: "signed-out",
    });
    expect(serverSessionRenewalResult(null)).toEqual({
      outcome: "signed-out",
    });
  });
});

describe("renewals racing a new sign-in, another window or a stalled server", () => {
  function scheduledTasks() {
    const tasks: (() => void)[] = [];
    return {
      runAll() {
        for (const task of tasks.splice(0)) task();
      },
      schedule(task: () => void) {
        tasks.push(task);
        return () => {
          const index = tasks.indexOf(task);
          if (index >= 0) tasks.splice(index, 1);
        };
      },
    };
  }

  function firstRequestWaits() {
    const answers: ((response: Response) => void)[] = [];
    const fetchImpl: Mock<DeviceFetch> = vi.fn<DeviceFetch>(async () =>
      fetchImpl.mock.calls.length === 1
        ? new Promise<Response>((resolve) => answers.push(resolve))
        : json({
            token: "bbs_child",
            cookieName: "bb_session_443",
            expiresAt: 3_600_000,
          }),
    );
    return {
      fetchImpl,
      answer(response: Response) {
        const next = answers.shift();
        if (next === undefined) throw new Error("no request is waiting");
        next(response);
      },
    };
  }

  it.each([
    [
      "the server revokes the older sign-in",
      json({ code: "unauthenticated", message: "revoked" }, 401),
    ],
    [
      "the server renews the older sign-in",
      json({ accessToken: "bbt_late", accessTokenExpiresAt: 3_600_000 }),
    ],
  ])(
    "keeps a sign-in made with a code while an older renewal was waiting, when %s",
    async (_case, lateAnswer) => {
      const { store: deviceStore } = store();
      await deviceStore.write(
        ORIGIN,
        credential({ credentialId: "acc_old", accessTokenExpiresAt: 0 }),
      );
      const network = firstRequestWaits();
      const sessionKeeper = createDeviceSessionKeeper({
        cookieJar: cookieJar(),
        fetchImpl: network.fetchImpl,
        logWarning: () => {},
        now: () => 0,
        onRevoked: () => {},
        origin: ORIGIN,
        schedule: () => () => {},
        store: deviceStore,
      });

      const renewal = sessionKeeper.renewBrowserSession();
      await vi.waitFor(() => expect(network.fetchImpl).toHaveBeenCalled());
      await deviceStore.write(ORIGIN, credential({ credentialId: "acc_new" }));
      network.answer(lateAnswer);
      await renewal;

      expect(await deviceStore.read(ORIGIN)).toMatchObject({
        credentialId: "acc_new",
        accessToken: "bbt_old",
      });
    },
  );

  it("mints one cookie when two windows ask to renew at the same time", async () => {
    const { store: deviceStore } = store();
    await deviceStore.write(ORIGIN, credential());
    const fetchImpl = vi.fn<DeviceFetch>(async () =>
      json({
        token: "bbs_child",
        cookieName: "bb_session_443",
        expiresAt: 3_600_000,
      }),
    );
    const jar = cookieJar();
    const sessionKeeper = createDeviceSessionKeeper({
      cookieJar: jar,
      fetchImpl,
      logWarning: () => {},
      now: () => 0,
      onRevoked: () => {},
      origin: ORIGIN,
      schedule: () => () => {},
      store: deviceStore,
    });

    const outcomes = await Promise.all([
      sessionKeeper.renewBrowserSession(),
      sessionKeeper.renewBrowserSession(),
    ]);

    expect(outcomes.map((outcome) => outcome.kind)).toEqual([
      "active",
      "active",
    ]);
    expect(jar.sets).toHaveLength(1);
  });

  it("gives up on a renewal whose answer never finishes, so the window can try again", async () => {
    const { store: deviceStore } = store();
    await deviceStore.write(ORIGIN, credential());
    const fetchImpl = vi.fn<DeviceFetch>(
      async () =>
        new Response(new ReadableStream({ start() {} }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    const timers = scheduledTasks();
    const sessionKeeper = createDeviceSessionKeeper({
      cookieJar: cookieJar(),
      fetchImpl,
      logWarning: () => {},
      now: () => 0,
      onRevoked: () => {},
      origin: ORIGIN,
      schedule: timers.schedule,
      store: deviceStore,
    });

    const renewal = sessionKeeper.renewBrowserSession();
    await vi.waitFor(() => expect(fetchImpl).toHaveBeenCalled());
    timers.runAll();

    expect((await renewal).kind).toBe("failed");
  });
});

describe("renewals that overlap the keeper's own refresh", () => {
  function waitingNetwork() {
    const answers: {
      resolve: (response: Response) => void;
      reject: (error: Error) => void;
    }[] = [];
    const fetchImpl = vi.fn<DeviceFetch>(
      () =>
        new Promise<Response>((resolve, reject) =>
          answers.push({ resolve, reject }),
        ),
    );
    const next = () => {
      const answer = answers.shift();
      if (answer === undefined) throw new Error("no request is waiting");
      return answer;
    };
    return { fetchImpl, next };
  }

  function keeperWith(fetchImpl: DeviceFetch, jar = cookieJar()) {
    const { store: deviceStore } = store();
    return {
      jar,
      deviceStore,
      keeper: createDeviceSessionKeeper({
        cookieJar: jar,
        fetchImpl,
        logWarning: () => {},
        now: () => 0,
        onRevoked: () => {},
        origin: ORIGIN,
        schedule: () => () => {},
        store: deviceStore,
      }),
    };
  }

  it("uses the cookie the keeper is already minting instead of minting another", async () => {
    const network = waitingNetwork();
    const { jar, deviceStore, keeper } = keeperWith(network.fetchImpl);
    await deviceStore.write(ORIGIN, credential());

    const wakeRefresh = keeper.refresh();
    await vi.waitFor(() => expect(network.fetchImpl).toHaveBeenCalledTimes(1));
    const renewal = keeper.renewBrowserSession();
    network.next().resolve(
      json({
        token: "bbs_child",
        cookieName: "bb_session_443",
        expiresAt: 3_600_000,
      }),
    );

    expect((await wakeRefresh).kind).toBe("active");
    expect((await renewal).kind).toBe("active");
    expect(network.fetchImpl).toHaveBeenCalledTimes(1);
    expect(jar.sets).toHaveLength(1);
  });

  it("sends no request for a renewal that was waiting when the keeper stopped", async () => {
    const network = waitingNetwork();
    const { deviceStore, keeper } = keeperWith(network.fetchImpl);
    await deviceStore.write(ORIGIN, credential());

    const wakeRefresh = keeper.refresh();
    await vi.waitFor(() => expect(network.fetchImpl).toHaveBeenCalledTimes(1));
    const renewal = keeper.renewBrowserSession();
    keeper.stop();
    network.next().reject(new Error("net::ERR_NETWORK_CHANGED"));
    await wakeRefresh;

    expect((await renewal).kind).toBe("failed");
    expect(network.fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("renews the token and mints again when the server says the token expired before this computer's clock does", async () => {
    const { store: deviceStore } = store();
    await deviceStore.write(
      ORIGIN,
      credential({ accessTokenExpiresAt: 10_000_000 }),
    );
    let mints = 0;
    const fetchImpl = vi.fn<DeviceFetch>(async (url) => {
      if (url.endsWith("/api/v1/access/token")) {
        return json({
          accessToken: "bbt_renewed",
          accessTokenExpiresAt: 20_000_000,
        });
      }
      mints += 1;
      return mints === 1
        ? json({ code: "access_token_expired", message: "expired" }, 401)
        : json({
            token: "bbs_child",
            cookieName: "bb_session_443",
            expiresAt: 3_600_000,
          });
    });
    const jar = cookieJar();

    const outcome = await refreshDeviceSession({
      cookieExpiresAt: null,
      cookieJar: jar,
      fetchImpl,
      now: () => 0,
      origin: ORIGIN,
      store: deviceStore,
    });

    expect(outcome).toEqual({
      kind: "active",
      accessTokenExpiresAt: 20_000_000,
      cookieExpiresAt: 3_600_000,
    });
    expect(jar.sets).toHaveLength(1);
    expect(
      new Headers(fetchImpl.mock.calls.at(-1)?.[1]?.headers).get(
        "authorization",
      ),
    ).toBe("DPoP bbt_renewed");
  });
});

describe("keeper behavior found in the second review round", () => {
  const mintedCookie = (expiresAt = 3_600_000) =>
    json({ token: "bbs_old", cookieName: "bb_session_443", expiresAt });

  function recordingTimers() {
    const pending = new Set<() => void>();
    return {
      pending,
      runAll() {
        for (const task of [...pending]) {
          pending.delete(task);
          task();
        }
      },
      schedule(task: () => void) {
        pending.add(task);
        return () => {
          pending.delete(task);
        };
      },
    };
  }

  function waitingRequests() {
    const waiting: {
      resolve: (response: Response) => void;
      reject: (error: Error) => void;
      signal: AbortSignal | undefined;
    }[] = [];
    const fetchImpl = vi.fn<DeviceFetch>(
      (_url, init) =>
        new Promise<Response>((resolve, reject) =>
          waiting.push({ resolve, reject, signal: init?.signal ?? undefined }),
        ),
    );
    return {
      fetchImpl,
      oldest() {
        const request = waiting.shift();
        if (request === undefined) throw new Error("no request is waiting");
        return request;
      },
      peek() {
        return waiting[0];
      },
    };
  }

  async function keeperFor(args: {
    fetchImpl: DeviceFetch;
    timers?: ReturnType<typeof recordingTimers>;
    now?: () => number;
  }) {
    const { store: deviceStore } = store();
    await deviceStore.write(ORIGIN, credential({ credentialId: "acc_old" }));
    const jar = cookieJar();
    const onRevoked = vi.fn();
    const keeper = createDeviceSessionKeeper({
      cookieJar: jar,
      fetchImpl: args.fetchImpl,
      logWarning: () => {},
      now: args.now ?? (() => 0),
      onRevoked,
      origin: ORIGIN,
      schedule: (args.timers ?? recordingTimers()).schedule,
      store: deviceStore,
    });
    return { deviceStore, jar, keeper, onRevoked };
  }

  it("doesn't write the old sign-in's cookie when its mint answers after a new sign-in", async () => {
    const network = waitingRequests();
    const { deviceStore, jar, keeper } = await keeperFor({
      fetchImpl: network.fetchImpl,
    });

    const renewal = keeper.renewBrowserSession();
    await vi.waitFor(() => expect(network.fetchImpl).toHaveBeenCalled());
    await deviceStore.write(ORIGIN, credential({ credentialId: "acc_new" }));
    network.oldest().resolve(mintedCookie());

    expect((await renewal).kind).toBe("failed");
    expect(jar.sets).toEqual([]);
    expect((await deviceStore.read(ORIGIN))?.credentialId).toBe("acc_new");
  });

  it("doesn't report a revocation when the old sign-in's mint is refused after a new sign-in", async () => {
    const network = waitingRequests();
    const { deviceStore, keeper, onRevoked } = await keeperFor({
      fetchImpl: network.fetchImpl,
    });

    const renewal = keeper.renewBrowserSession();
    await vi.waitFor(() => expect(network.fetchImpl).toHaveBeenCalled());
    await deviceStore.write(ORIGIN, credential({ credentialId: "acc_new" }));
    network
      .oldest()
      .resolve(json({ code: "unauthenticated", message: "revoked" }, 401));

    expect((await renewal).kind).toBe("failed");
    expect(onRevoked).not.toHaveBeenCalled();
    expect((await deviceStore.read(ORIGIN))?.credentialId).toBe("acc_new");
  });

  it("cancels the waiting request when the deadline passes", async () => {
    const network = waitingRequests();
    const timers = recordingTimers();
    const { keeper } = await keeperFor({
      fetchImpl: network.fetchImpl,
      timers,
    });

    const renewal = keeper.renewBrowserSession();
    await vi.waitFor(() => expect(network.fetchImpl).toHaveBeenCalled());
    timers.runAll();

    expect((await renewal).kind).toBe("failed");
    expect(network.peek()?.signal?.aborted).toBe(true);
  });

  it("cancels the waiting request and answers right away when the keeper stops", async () => {
    const network = waitingRequests();
    const { keeper } = await keeperFor({ fetchImpl: network.fetchImpl });

    const renewal = keeper.renewBrowserSession();
    await vi.waitFor(() => expect(network.fetchImpl).toHaveBeenCalled());
    keeper.stop();

    expect((await renewal).kind).toBe("failed");
    expect(network.peek()?.signal?.aborted).toBe(true);
  });

  it("sends nothing when something asks a stopped keeper to refresh", async () => {
    const fetchImpl = vi.fn<DeviceFetch>(async () => mintedCookie());
    const { jar, keeper } = await keeperFor({ fetchImpl });
    keeper.stop();

    expect((await keeper.refresh()).kind).toBe("failed");
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(jar.sets).toEqual([]);
  });

  it("passes on the keeper's failed refresh instead of starting a second one", async () => {
    const network = waitingRequests();
    const { keeper } = await keeperFor({ fetchImpl: network.fetchImpl });

    const wakeRefresh = keeper.refresh();
    await vi.waitFor(() => expect(network.fetchImpl).toHaveBeenCalledTimes(1));
    const renewal = keeper.renewBrowserSession();
    network.oldest().reject(new Error("net::ERR_INTERNET_DISCONNECTED"));
    await wakeRefresh;

    expect((await renewal).kind).toBe("failed");
    expect(network.fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("uses the keeper's mint even when the new cookie expires at the same time as the old one", async () => {
    let now = 0;
    const fetchImpl = vi.fn<DeviceFetch>(async () => mintedCookie());
    const { keeper } = await keeperFor({ fetchImpl, now: () => now });
    await keeper.refresh();
    now = 3_600_000 - 10 * 60_000;

    const [wakeRefresh, renewal] = await Promise.all([
      keeper.refresh(),
      keeper.renewBrowserSession(),
    ]);

    expect(wakeRefresh.kind).toBe("active");
    expect(renewal.kind).toBe("active");
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it("stops the keep-alive timer when the server revokes the sign-in", async () => {
    let revoked = false;
    const fetchImpl = vi.fn<DeviceFetch>(async () =>
      revoked
        ? json({ code: "unauthenticated", message: "revoked" }, 401)
        : mintedCookie(),
    );
    const timers = recordingTimers();
    const { keeper } = await keeperFor({ fetchImpl, timers });
    await keeper.refresh();
    expect(timers.pending.size).toBe(1);
    revoked = true;

    expect((await keeper.renewBrowserSession()).kind).toBe("revoked");
    expect(timers.pending.size).toBe(0);
  });

  it("sends the window to the code form and keeps the sign-in when the server needs HTTPS", async () => {
    const fetchImpl = vi.fn<DeviceFetch>(async () =>
      json({ code: "credential_requires_https", message: "needs https" }, 401),
    );
    const timers = recordingTimers();
    const { deviceStore, keeper } = await keeperFor({ fetchImpl, timers });

    const outcome = await keeper.renewBrowserSession();

    expect(serverSessionRenewalResult(outcome)).toEqual({
      outcome: "signed-out",
    });
    expect((await deviceStore.read(ORIGIN))?.credentialId).toBe("acc_old");
    expect(timers.pending.size).toBe(0);
  });
});
