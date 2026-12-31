import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";
import { toast } from "@/lib/toast";
import {
  bridgeApi,
  type BridgeConfig,
  type BridgeScope,
} from "@/lib/api/bridge";
import { Button } from "@/components/ui/button";
import {
  SettingsBlock,
  SettingsCard,
  SettingsRow,
  SettingsSwitchRow,
} from "@/components/settings/SettingsLayout";

const BRIDGE_CONFIG_QUERY_KEY = ["localBridgeConfig"] as const;
const BRIDGE_STATUS_QUERY_KEY = ["localBridgeStatus"] as const;

const DEFAULT_CONFIG: BridgeConfig = {
  enabled: false,
  scopes: ["read", "switch"],
  prepareTimeoutMs: 2500,
};

function normalizeScopes(scopes: BridgeScope[]): BridgeScope[] {
  const next = new Set<BridgeScope>(scopes);
  next.add("read");
  return (["read", "switch", "plugins"] as BridgeScope[]).filter((s) =>
    next.has(s),
  );
}

/**
 * Settings section for the opt-in CC-Switch Local Bridge API (v1).
 * The bearer token written to `~/.cc-switch/bridge.json` is strictly backend-only
 * and is never fetched, displayed, or logged in the frontend UI.
 */
export function LocalBridgeSettings() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();

  const { data: config = DEFAULT_CONFIG, isLoading: isConfigLoading } =
    useQuery({
      queryKey: BRIDGE_CONFIG_QUERY_KEY,
      queryFn: () => bridgeApi.getConfig(),
    });

  const {
    data: status,
    isFetching: isStatusFetching,
    refetch: refetchStatus,
  } = useQuery({
    queryKey: BRIDGE_STATUS_QUERY_KEY,
    queryFn: () => bridgeApi.getStatus(),
    refetchInterval: config.enabled ? 10000 : false,
  });

  const saveMutation = useMutation({
    mutationFn: (nextConfig: BridgeConfig) => bridgeApi.setConfig(nextConfig),
    onSuccess: (nextStatus, nextConfig) => {
      queryClient.setQueryData(BRIDGE_CONFIG_QUERY_KEY, nextConfig);
      queryClient.setQueryData(BRIDGE_STATUS_QUERY_KEY, nextStatus);
    },
    onError: (err) => {
      toast.error(
        err instanceof Error
          ? err.message
          : t("localBridge.saveFailed", {
              defaultValue: "Failed to update Local Bridge settings.",
            }),
      );
    },
  });

  const updateConfig = (patch: Partial<BridgeConfig>) => {
    const nextConfig: BridgeConfig = {
      enabled: patch.enabled ?? config.enabled,
      scopes: normalizeScopes(patch.scopes ?? config.scopes),
      prepareTimeoutMs: patch.prepareTimeoutMs ?? config.prepareTimeoutMs,
    };
    saveMutation.mutate(nextConfig);
  };

  const toggleScope = (scope: Exclude<BridgeScope, "read">, checked: boolean) => {
    const nextSet = new Set<BridgeScope>(config.scopes);
    if (checked) {
      nextSet.add(scope);
    } else {
      nextSet.delete(scope);
    }
    updateConfig({ scopes: Array.from(nextSet) });
  };

  const busy = isConfigLoading || saveMutation.isPending;
  const isRunning = status?.running ?? false;
  const hasSwitchScope = config.scopes.includes("switch");
  const hasPluginsScope = config.scopes.includes("plugins");

  return (
    <SettingsBlock
      title={t("localBridge.title", {
        defaultValue: "Local Bridge API (v1)",
      })}
      help={{
        title: t("localBridge.title", {
          defaultValue: "Local Bridge API (v1)",
        }),
        body: t("localBridge.help", {
          defaultValue:
            "Opt-in loopback API (127.0.0.1 ephemeral port) for local hosts such as Paseo, Orca, or scripts. Disabled by default. The bearer token stays in ~/.cc-switch/bridge.json and is never shown here.",
        }),
      }}
    >
      <SettingsCard>
        <SettingsSwitchRow
          label={t("localBridge.enableLabel", {
            defaultValue: "Enable Local Bridge API",
          })}
          help={{
            title: t("localBridge.enableLabel", {
              defaultValue: "Enable Local Bridge API",
            }),
            body: t("localBridge.enableHelp", {
              defaultValue:
                "Starts a loopback-only HTTP/SSE server and writes owner-only discovery metadata to ~/.cc-switch/bridge.json. Removing or turning it off shuts down the server and cleans up bridge.json.",
            }),
          }}
          checked={config.enabled}
          disabled={busy}
          onCheckedChange={(checked) => updateConfig({ enabled: checked })}
        />

        <SettingsRow
          label={t("localBridge.statusLabel", {
            defaultValue: "Bridge status",
          })}
          description={
            isRunning && status?.baseUrl
              ? t("localBridge.statusRunningDetail", {
                  defaultValue:
                    "{{url}} · {{hosts}} host(s) · rev {{revision}}",
                  url: status.baseUrl,
                  hosts: status.registeredHosts,
                  revision: status.revision,
                })
              : t("localBridge.statusStoppedDetail", {
                  defaultValue: "Not listening (no bridge.json active)",
                })
          }
          control={
            <div className="flex items-center gap-2">
              <span
                className={
                  isRunning
                    ? "text-caption font-medium text-emerald-600 dark:text-emerald-400"
                    : "text-caption text-fg-2"
                }
              >
                {isRunning
                  ? t("localBridge.running", { defaultValue: "Running" })
                  : t("localBridge.stopped", { defaultValue: "Stopped" })}
              </span>
              <Button
                variant="quiet"
                size="compact"
                disabled={isStatusFetching}
                onClick={() => void refetchStatus()}
                aria-label={t("localBridge.refresh", {
                  defaultValue: "Refresh bridge status",
                })}
              >
                {isStatusFetching ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="h-3.5 w-3.5" />
                )}
              </Button>
            </div>
          }
        />

        <SettingsSwitchRow
          label={t("localBridge.scopeReadLabel", {
            defaultValue: "Read scope (always enabled)",
          })}
          description={t("localBridge.scopeReadDesc", {
            defaultValue:
              "Health, capabilities, sanitized provider lists, mode/stack status, and proxy status.",
          })}
          checked={true}
          disabled={true}
          onCheckedChange={() => {}}
        />

        <SettingsSwitchRow
          label={t("localBridge.scopeSwitchLabel", {
            defaultValue: "Switch scope",
          })}
          description={t("localBridge.scopeSwitchDesc", {
            defaultValue:
              "Allow local hosts to coordinate provider switches, mode/route/stack updates, and ACK prepare events.",
          })}
          checked={hasSwitchScope}
          disabled={busy}
          onCheckedChange={(checked) => toggleScope("switch", checked)}
        />

        <SettingsSwitchRow
          label={t("localBridge.scopePluginsLabel", {
            defaultValue: "Plugins scope",
          })}
          description={t("localBridge.scopePluginsDesc", {
            defaultValue:
              "Allow syncing allowlisted non-UI plugins from DSH desktop (read-only source) into CLI profiles.",
          })}
          checked={hasPluginsScope}
          disabled={busy}
          onCheckedChange={(checked) => toggleScope("plugins", checked)}
        />
      </SettingsCard>
    </SettingsBlock>
  );
}
