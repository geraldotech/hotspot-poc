package com.example.shizuku;

interface ISoftApPrivilegedService {
    String getExecutionIdentity();
    String probeEnvironmentAndCapabilities();
    String getHotspotSnapshot();
    String exportRawSoftApConfigBackup();
    String applyClientPolicy(
        String action,
        String targetMac,
        String desiredAllowedMacsJson,
        String desiredBlockedMacsJson,
        boolean enableClientControlByUser
    );
    String restoreSoftApConfig(String backupJson);
    String inspectNativePauseCapabilities();
    String capturePauseDiagnosticState(String tag);
    String invokeNativePauseSharing(String targetMac, boolean pause, String overrideMethodSpecJson);
    String probePerClientNativeLimit(String targetMac, String limitType, long rawValue);
    String probeGlobalHotspotQuota(String action, long rawLimitValue);
    String probeDomainDnsCapabilities();
    String setTestNetworkTetheringPreference(boolean preferTestNetworks);
    void registerSoftApObservers();
    void unregisterSoftApObservers();
    void destroy();
}
