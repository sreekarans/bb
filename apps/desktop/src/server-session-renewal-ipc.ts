import type { BbDesktopRenewServerSessionResult } from "@bb/desktop-contract";
import { ipcMain } from "electron";
import {
  serverSessionRenewalResult,
  type DeviceSessionKeeper,
} from "./device-access.js";
import { BB_DESKTOP_RENEW_SERVER_SESSION_CHANNEL } from "./desktop-window-command-ipc.js";

export function registerServerSessionRenewalIpc(args: {
  applicationWindowWebContentsIds: ReadonlySet<number>;
  currentKeeper: () => DeviceSessionKeeper | null;
}): void {
  ipcMain.handle(
    BB_DESKTOP_RENEW_SERVER_SESSION_CHANNEL,
    async (event): Promise<BbDesktopRenewServerSessionResult> => {
      if (
        !args.applicationWindowWebContentsIds.has(event.sender.id) ||
        event.senderFrame !== event.sender.mainFrame
      ) {
        throw new Error("Server sign-in is limited to bb windows");
      }
      const keeper = args.currentKeeper();
      if (keeper === null || event.senderFrame?.origin !== keeper.origin) {
        return serverSessionRenewalResult(null);
      }
      return serverSessionRenewalResult(await keeper.renewBrowserSession());
    },
  );
}
