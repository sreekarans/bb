// @vitest-environment jsdom

import type { BbDesktopRenewServerSessionResult } from "@bb/desktop-contract";
import { APP_SHELL_ACCESS_ELEMENT_ID } from "@bb/server-contract";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readAccessStateFromAppShell } from "@/lib/access-state";
import { createQueryClientTestHarness } from "@/test/queryClientTestHarness";
import { PairingScreen } from "./PairingScreen";

type RenewServerSession = () => Promise<BbDesktopRenewServerSessionResult>;

function installDesktopApp(renewServerSession?: RenewServerSession): void {
  Object.defineProperty(window, "bbDesktop", {
    configurable: true,
    value: renewServerSession === undefined ? {} : { renewServerSession },
  });
}

function stubLocation() {
  const replace = vi.fn();
  vi.spyOn(window, "location", "get").mockReturnValue({
    ...window.location,
    pathname: "/threads/thr_1",
    search: "",
    hash: "",
    replace,
  });
  return replace;
}

function renderPairingScreen(): void {
  const { wrapper } = createQueryClientTestHarness();
  render(<PairingScreen reason="unauthenticated" />, { wrapper });
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  Reflect.deleteProperty(window, "bbDesktop");
  window.sessionStorage.clear();
});

describe("PairingScreen in the desktop app", () => {
  it("asks the desktop app to renew the window's session and reloads the same page", async () => {
    const replace = stubLocation();
    const renewServerSession = vi.fn<RenewServerSession>(async () => ({
      outcome: "renewed",
    }));
    installDesktopApp(renewServerSession);

    renderPairingScreen();

    expect(screen.getByText("Reconnecting to bb…")).toBeTruthy();
    expect(screen.queryByLabelText("Pairing code")).toBeNull();
    await waitFor(() => expect(replace).toHaveBeenCalledWith("/threads/thr_1"));
    expect(renewServerSession).toHaveBeenCalledTimes(1);
  });

  it("shows the code form when this computer has no sign-in for the server", async () => {
    const replace = stubLocation();
    installDesktopApp(async () => ({ outcome: "signed-out" }));

    renderPairingScreen();

    expect(await screen.findByLabelText("Pairing code")).toBeTruthy();
    expect(replace).not.toHaveBeenCalled();
  });

  it("keeps reconnecting while the network comes back, then reloads", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const replace = stubLocation();
    const renewServerSession = vi
      .fn<RenewServerSession>()
      .mockResolvedValueOnce({ outcome: "failed" })
      .mockRejectedValueOnce(new Error("IPC channel closed"))
      .mockResolvedValue({ outcome: "renewed" });
    installDesktopApp(renewServerSession);

    renderPairingScreen();
    await act(async () => {});
    expect(screen.getByText("Reconnecting to bb…")).toBeTruthy();
    expect(screen.queryByLabelText("Pairing code")).toBeNull();
    expect(replace).not.toHaveBeenCalled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });

    expect(renewServerSession).toHaveBeenCalledTimes(3);
    expect(replace).toHaveBeenCalledWith("/threads/thr_1");
    expect(screen.queryByLabelText("Pairing code")).toBeNull();
  });

  it("lets the person sign in with a code while it keeps trying", async () => {
    stubLocation();
    installDesktopApp(async () => ({ outcome: "failed" }));

    renderPairingScreen();
    fireEvent.click(
      await screen.findByRole("button", {
        name: "Sign in with a code instead",
      }),
    );

    expect(screen.getByLabelText("Pairing code")).toBeTruthy();
  });

  it("shows the code form in a desktop app that can't renew the window's session", () => {
    stubLocation();
    installDesktopApp();

    renderPairingScreen();

    expect(screen.getByLabelText("Pairing code")).toBeTruthy();
    expect(screen.queryByText("Reconnecting to bb…")).toBeNull();
  });

  it("stops reloading when the window is still signed out right after a renewal", async () => {
    const replace = stubLocation();
    installDesktopApp(async () => ({ outcome: "renewed" }));
    renderPairingScreen();
    await waitFor(() => expect(replace).toHaveBeenCalledTimes(1));
    cleanup();

    renderPairingScreen();

    expect(await screen.findByLabelText("Pairing code")).toBeTruthy();
    expect(replace).toHaveBeenCalledTimes(1);
  });
});

describe("PairingScreen in the desktop app, after a renewal reload", () => {
  function loadSignedInAppShell(): void {
    const element = document.createElement("script");
    element.id = APP_SHELL_ACCESS_ELEMENT_ID;
    element.type = "application/json";
    element.textContent = JSON.stringify({ authenticated: true });
    document.body.append(element);
    expect(readAccessStateFromAppShell(document)).toBe("signed-in");
  }

  it("renews again on a later sign-out once the reload signed the window back in", async () => {
    const replace = stubLocation();
    installDesktopApp(async () => ({ outcome: "renewed" }));
    renderPairingScreen();
    await waitFor(() => expect(replace).toHaveBeenCalledTimes(1));
    cleanup();
    loadSignedInAppShell();

    renderPairingScreen();

    await waitFor(() => expect(replace).toHaveBeenCalledTimes(2));
    expect(screen.queryByLabelText("Pairing code")).toBeNull();
  });

  it("keeps the code form after a reload that didn't sign the window back in, however long ago it was", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const replace = stubLocation();
    installDesktopApp(async () => ({ outcome: "renewed" }));
    renderPairingScreen();
    await waitFor(() => expect(replace).toHaveBeenCalledTimes(1));
    cleanup();
    vi.setSystemTime(Date.now() + 10 * 60_000);

    renderPairingScreen();

    expect(await screen.findByLabelText("Pairing code")).toBeTruthy();
    expect(replace).toHaveBeenCalledTimes(1);
  });

  it("shows the code form instead of reloading when the window can't remember the reload", async () => {
    const replace = stubLocation();
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("full", "QuotaExceededError");
    });
    installDesktopApp(async () => ({ outcome: "renewed" }));

    renderPairingScreen();

    expect(await screen.findByLabelText("Pairing code")).toBeTruthy();
    expect(replace).not.toHaveBeenCalled();
  });

  it("keeps a message link when it reloads", async () => {
    const replace = vi.fn();
    const reload = vi.fn();
    vi.spyOn(window, "location", "get").mockReturnValue({
      ...window.location,
      pathname: "/threads/thr_1",
      search: "",
      hash: "#msg=42",
      reload,
      replace,
    });
    installDesktopApp(async () => ({ outcome: "renewed" }));

    renderPairingScreen();

    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
    expect(replace).not.toHaveBeenCalled();
  });

  it("stops trying once the person chooses to sign in with a code", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    stubLocation();
    const renewServerSession = vi.fn<RenewServerSession>(async () => ({
      outcome: "failed",
    }));
    installDesktopApp(renewServerSession);
    renderPairingScreen();
    await act(async () => {});

    fireEvent.click(
      screen.getByRole("button", { name: "Sign in with a code instead" }),
    );
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5 * 60_000);
    });

    expect(renewServerSession).toHaveBeenCalledTimes(1);
    expect(screen.getByLabelText("Pairing code")).toBeTruthy();
  });
});

describe("PairingScreen in the desktop app, waiting for an answer", () => {
  it("shows the code form only after the desktop app says this computer has no sign-in", async () => {
    stubLocation();
    let answer: (result: BbDesktopRenewServerSessionResult) => void = () => {};
    const renewServerSession = vi.fn<RenewServerSession>(
      () =>
        new Promise((resolve) => {
          answer = resolve;
        }),
    );
    installDesktopApp(renewServerSession);

    renderPairingScreen();

    expect(screen.getByText("Reconnecting to bb…")).toBeTruthy();
    expect(screen.queryByLabelText("Pairing code")).toBeNull();
    await act(async () => answer({ outcome: "signed-out" }));
    expect(screen.getByLabelText("Pairing code")).toBeTruthy();
    expect(renewServerSession).toHaveBeenCalledTimes(1);
  });

  it("explains the HTTPS sign-in right away instead of reconnecting", () => {
    stubLocation();
    const renewServerSession = vi.fn<RenewServerSession>(async () => ({
      outcome: "failed",
    }));
    installDesktopApp(renewServerSession);
    const { wrapper } = createQueryClientTestHarness();

    render(<PairingScreen reason="credential_requires_https" />, { wrapper });

    expect(screen.getByLabelText("Pairing code")).toBeTruthy();
    expect(screen.getByText(/This browser signed in over HTTPS/u)).toBeTruthy();
    expect(screen.queryByText("Reconnecting to bb…")).toBeNull();
    expect(renewServerSession).not.toHaveBeenCalled();
  });
});

describe("PairingScreen in the desktop app, second review round", () => {
  it("doesn't ask the desktop app again after a renewal reload that didn't sign the window back in", async () => {
    const replace = stubLocation();
    const renewServerSession = vi.fn<RenewServerSession>(async () => ({
      outcome: "renewed",
    }));
    installDesktopApp(renewServerSession);
    renderPairingScreen();
    await waitFor(() => expect(replace).toHaveBeenCalledTimes(1));
    cleanup();

    renderPairingScreen();

    expect(screen.getByLabelText("Pairing code")).toBeTruthy();
    expect(renewServerSession).toHaveBeenCalledTimes(1);
  });

  it("doesn't reload when the person chose the code form while a retry was waiting", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const replace = stubLocation();
    let answerRetry: (
      result: BbDesktopRenewServerSessionResult,
    ) => void = () => {};
    const renewServerSession = vi
      .fn<RenewServerSession>()
      .mockResolvedValueOnce({ outcome: "failed" })
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            answerRetry = resolve;
          }),
      );
    installDesktopApp(renewServerSession);
    renderPairingScreen();
    await act(async () => {});
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });
    expect(renewServerSession).toHaveBeenCalledTimes(2);

    fireEvent.click(
      screen.getByRole("button", { name: "Sign in with a code instead" }),
    );
    await act(async () => answerRetry({ outcome: "renewed" }));

    expect(replace).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Pairing code")).toBeTruthy();
  });
});
