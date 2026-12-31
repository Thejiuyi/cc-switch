import { beforeEach, describe, expect, it, vi } from "vitest";
import { bridgeApi, type BridgeConfig, type BridgeStatus } from "./bridge";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));

describe("bridgeApi", () => {
  beforeEach(() => {
    invoke.mockReset();
  });

  it("calls get_local_bridge_config when fetching config", async () => {
    const config: BridgeConfig = {
      enabled: false,
      scopes: ["read", "switch"],
      prepareTimeoutMs: 2500,
    };
    invoke.mockResolvedValueOnce(config);

    await expect(bridgeApi.getConfig()).resolves.toEqual(config);
    expect(invoke).toHaveBeenCalledWith("get_local_bridge_config");
  });

  it("calls set_local_bridge_config with { config } when saving config", async () => {
    const config: BridgeConfig = {
      enabled: true,
      scopes: ["read", "switch", "plugins"],
      prepareTimeoutMs: 3000,
    };
    const status: BridgeStatus = {
      enabled: true,
      running: true,
      baseUrl: "http://127.0.0.1:45678",
      scopes: ["read", "switch", "plugins"],
      revision: 2,
      registeredHosts: 1,
    };
    invoke.mockResolvedValueOnce(status);

    await expect(bridgeApi.setConfig(config)).resolves.toEqual(status);
    expect(invoke).toHaveBeenCalledWith("set_local_bridge_config", { config });
  });

  it("calls get_local_bridge_status when fetching status", async () => {
    const status: BridgeStatus = {
      enabled: false,
      running: false,
      baseUrl: null,
      scopes: ["read", "switch"],
      revision: 0,
      registeredHosts: 0,
    };
    invoke.mockResolvedValueOnce(status);

    await expect(bridgeApi.getStatus()).resolves.toEqual(status);
    expect(invoke).toHaveBeenCalledWith("get_local_bridge_status");
  });
});
