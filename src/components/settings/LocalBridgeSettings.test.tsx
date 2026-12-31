import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { BridgeConfig, BridgeStatus } from "@/lib/api/bridge";

const { getConfig, setConfig, getStatus, toastError } = vi.hoisted(() => ({
  getConfig: vi.fn(),
  setConfig: vi.fn(),
  getStatus: vi.fn(),
  toastError: vi.fn(),
}));

vi.mock("@/lib/api/bridge", () => ({
  bridgeApi: {
    getConfig,
    setConfig,
    getStatus,
  },
}));

vi.mock("@/lib/toast", () => ({
  toast: {
    error: toastError,
  },
}));

import { LocalBridgeSettings } from "@/components/settings/LocalBridgeSettings";

const DEFAULT_CONFIG: BridgeConfig = {
  enabled: false,
  scopes: ["read", "switch"],
  prepareTimeoutMs: 2500,
};

const STOPPED_STATUS: BridgeStatus = {
  enabled: false,
  running: false,
  baseUrl: null,
  scopes: ["read", "switch"],
  revision: 0,
  registeredHosts: 0,
};

function renderSettings() {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });

  return render(
    <QueryClientProvider client={queryClient}>
      <LocalBridgeSettings />
    </QueryClientProvider>,
  );
}

describe("LocalBridgeSettings", () => {
  beforeEach(() => {
    getConfig.mockReset();
    setConfig.mockReset();
    getStatus.mockReset();
    toastError.mockReset();

    getConfig.mockResolvedValue(DEFAULT_CONFIG);
    getStatus.mockResolvedValue(STOPPED_STATUS);
    setConfig.mockImplementation(
      async (config: BridgeConfig): Promise<BridgeStatus> => ({
        enabled: config.enabled,
        running: config.enabled,
        baseUrl: config.enabled ? "http://127.0.0.1:49152" : null,
        scopes: config.scopes,
        revision: 1,
        registeredHosts: 0,
      }),
    );
  });

  it("renders Stopped state when the bridge is disabled by default", async () => {
    renderSettings();

    expect(await screen.findByText("Stopped")).toBeInTheDocument();
    expect(
      screen.getByText("Not listening (no bridge.json active)"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("switch", { name: "Enable Local Bridge API" }),
    ).not.toBeChecked();
  });

  it("keeps the read scope switch checked and disabled", async () => {
    renderSettings();

    const readSwitch = await screen.findByRole("switch", {
      name: "Read scope (always enabled)",
    });
    expect(readSwitch).toBeChecked();
    expect(readSwitch).toBeDisabled();
  });

  it("calls setConfig preserving read scope when enabling the bridge", async () => {
    const user = userEvent.setup();
    renderSettings();

    const enableSwitch = screen.getByRole("switch", {
      name: "Enable Local Bridge API",
    });
    await waitFor(() => expect(enableSwitch).toBeEnabled());

    await user.click(enableSwitch);

    await waitFor(() =>
      expect(setConfig).toHaveBeenCalledWith({
        enabled: true,
        scopes: ["read", "switch"],
        prepareTimeoutMs: 2500,
      }),
    );
  });

  it("keeps read scope when toggling switch scope off", async () => {
    const user = userEvent.setup();
    renderSettings();

    const switchScope = screen.getByRole("switch", { name: "Switch scope" });
    await waitFor(() => expect(switchScope).toBeEnabled());
    expect(switchScope).toBeChecked();

    await user.click(switchScope);

    await waitFor(() =>
      expect(setConfig).toHaveBeenCalledWith({
        enabled: false,
        scopes: ["read"],
        prepareTimeoutMs: 2500,
      }),
    );
  });

  it("adds plugins scope while keeping read and switch scopes", async () => {
    const user = userEvent.setup();
    renderSettings();

    const pluginsScope = screen.getByRole("switch", { name: "Plugins scope" });
    await waitFor(() => expect(pluginsScope).toBeEnabled());
    expect(pluginsScope).not.toBeChecked();

    await user.click(pluginsScope);

    await waitFor(() =>
      expect(setConfig).toHaveBeenCalledWith({
        enabled: false,
        scopes: ["read", "switch", "plugins"],
        prepareTimeoutMs: 2500,
      }),
    );
  });

  it("renders running status details without ever exposing a bearer token", async () => {
    const secretSentinel = "secret-bearer-sentinel-123";
    getConfig.mockResolvedValueOnce({
      enabled: true,
      scopes: ["read", "switch"],
      prepareTimeoutMs: 2500,
    });
    getStatus.mockResolvedValueOnce({
      enabled: true,
      running: true,
      baseUrl: "http://127.0.0.1:49152",
      scopes: ["read", "switch"],
      revision: 7,
      registeredHosts: 2,
      token: secretSentinel,
    } as BridgeStatus & { token: string });

    renderSettings();

    expect(await screen.findByText("Running")).toBeInTheDocument();
    expect(
      screen.getByText("http://127.0.0.1:49152 · 2 host(s) · rev 7"),
    ).toBeInTheDocument();
    expect(document.body.textContent).not.toContain(secretSentinel);
  });

  it("refreshes status when clicking the refresh button", async () => {
    const user = userEvent.setup();
    renderSettings();

    await waitFor(() => expect(getStatus).toHaveBeenCalledTimes(1));

    const refreshButton = screen.getByRole("button", {
      name: "Refresh bridge status",
    });
    await waitFor(() => expect(refreshButton).toBeEnabled());

    await user.click(refreshButton);

    await waitFor(() => expect(getStatus).toHaveBeenCalledTimes(2));
  });
});
