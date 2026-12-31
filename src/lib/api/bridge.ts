import { invoke } from "@tauri-apps/api/core";

export type BridgeScope = "read" | "switch" | "plugins";

export interface BridgeConfig {
  enabled: boolean;
  scopes: BridgeScope[];
  prepareTimeoutMs: number;
}

/**
 * Safe runtime status returned by the backend.
 * The bearer token stored in `~/.cc-switch/bridge.json` is never exposed to the frontend.
 */
export interface BridgeStatus {
  enabled: boolean;
  running: boolean;
  baseUrl: string | null;
  scopes: BridgeScope[];
  revision: number;
  registeredHosts: number;
}

export const bridgeApi = {
  async getConfig(): Promise<BridgeConfig> {
    return invoke("get_local_bridge_config");
  },

  async setConfig(config: BridgeConfig): Promise<BridgeStatus> {
    return invoke("set_local_bridge_config", { config });
  },

  async getStatus(): Promise<BridgeStatus> {
    return invoke("get_local_bridge_status");
  },
};
